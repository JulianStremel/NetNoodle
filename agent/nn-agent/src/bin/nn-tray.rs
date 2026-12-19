//! nn-tray: notification-area icon for the netnoodle agent on Windows.
//!
//! Shows whether the agent runs, its version and whether the server offers
//! an update. The menu can check for updates now and stop or start the
//! agent; those three actions need administrator rights and go through UAC.
//! The tray itself runs without rights and reads only the public status file
//! that the SYSTEM updater writes (`%ProgramData%\netnoodle\status`).
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("nn-tray runs on Windows only");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    win::run();
}

#[cfg(windows)]
mod win {
    use nn_agent::tray::{self, Install, PublicStatus};
    use std::cell::RefCell;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO,
        NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const WM_TRAY: u32 = WM_APP + 1;
    const TIMER: usize = 1;
    const ID_CHECK: usize = 10;
    const ID_STOP: usize = 11;
    const ID_START: usize = 12;
    const ID_OPEN: usize = 13;
    const ID_EXIT: usize = 19;

    struct App {
        hwnd: HWND,
        install: Option<Install>,
        status: Option<PublicStatus>,
        running: bool,
        icons: [HICON; 3],
        shown: Option<usize>,
        told: String,
        taskbar_created: u32,
    }

    thread_local! {
        static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn copy(dst: &mut [u16], s: &str) {
        let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
        dst[..w.len()].copy_from_slice(&w);
        dst[w.len()] = 0;
    }

    fn env_path(name: &str, default: &str) -> PathBuf {
        std::env::var_os(name)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(default))
    }

    /// The installation: `--name NAME`, else the first status file.
    fn find_install() -> Option<Install> {
        let pf = env_path("ProgramFiles", r"C:\Program Files");
        let pd = env_path("ProgramData", r"C:\ProgramData");
        let mut args = std::env::args().skip(1);
        let mut name = None;
        while let Some(a) = args.next() {
            if a == "--name" {
                name = args.next();
            }
        }
        if name.is_none() {
            let mut names: Vec<String> = std::fs::read_dir(tray::status_dir(&pd))
                .ok()?
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    e.file_name()
                        .to_str()?
                        .strip_suffix(".json")
                        .map(String::from)
                })
                .filter(|n| tray::valid_name(n))
                .collect();
            names.sort();
            name = names.into_iter().next();
        }
        Install::new(&name?, pf, pd)
    }

    fn read_status(i: &Install) -> Option<PublicStatus> {
        let b = std::fs::read(i.status_file()).ok()?;
        if b.len() > 64 << 10 {
            return None;
        }
        serde_json::from_slice(&b).ok()
    }

    /// True if any nn-agent.exe process runs (the agent's long-running task).
    fn agent_running() -> bool {
        // SAFETY: plain Toolhelp enumeration with a correctly sized struct.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap as isize == -1 {
                return false;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = false;
            let mut ok = Process32FirstW(snap, &mut e);
            while ok != 0 {
                let n = e
                    .szExeFile
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(e.szExeFile.len());
                if String::from_utf16_lossy(&e.szExeFile[..n]).eq_ignore_ascii_case("nn-agent.exe")
                {
                    found = true;
                    break;
                }
                ok = Process32NextW(snap, &mut e);
            }
            windows_sys::Win32::Foundation::CloseHandle(snap);
            found
        }
    }

    /// A 32x32 round icon: green (running), amber (update), grey (stopped).
    fn make_icon(rgb: (u8, u8, u8)) -> HICON {
        const N: usize = 32;
        let mut xor = vec![0u8; N * N * 4];
        let mut and = [0xffu8; N * N / 8];
        for y in 0..N {
            for x in 0..N {
                let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
                let d = (dx * dx + dy * dy).sqrt();
                if d > 15.0 {
                    continue;
                }
                // A light ring inside the disc reads as a "noodle" loop.
                let ring = (d - 8.0).abs() < 2.0;
                let (r, g, b) = if ring { (250, 250, 250) } else { rgb };
                let i = (y * N + x) * 4;
                xor[i..i + 4].copy_from_slice(&[b, g, r, 255]);
                and[(y * N + x) / 8] &= !(0x80 >> (x % 8));
            }
        }
        // SAFETY: buffers match the size, planes and bit depth given.
        unsafe {
            CreateIcon(
                GetModuleHandleW(std::ptr::null()),
                N as i32,
                N as i32,
                1,
                32,
                and.as_ptr(),
                xor.as_ptr(),
            )
        }
    }

    fn notify(app: &App, msg: u32, info: Option<(&str, &str)>) {
        let icon = icon_index(app);
        // SAFETY: zeroed POD struct, filled below.
        let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        d.hWnd = app.hwnd;
        d.uID = 1;
        d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = app.icons[icon];
        copy(
            &mut d.szTip,
            &tray::tooltip(app.status.as_ref(), app.running),
        );
        if let Some((title, text)) = info {
            d.uFlags |= NIF_INFO;
            d.dwInfoFlags = NIIF_INFO;
            copy(&mut d.szInfoTitle, title);
            copy(&mut d.szInfo, text);
        }
        // SAFETY: valid struct pointer.
        unsafe { Shell_NotifyIconW(msg, &d) };
    }

    fn icon_index(app: &App) -> usize {
        match (&app.status, app.running) {
            (_, false) => 2,
            (Some(s), true) if s.update_available() => 1,
            _ => 0,
        }
    }

    fn refresh(app: &mut App, force: bool) {
        if app.install.is_none() {
            // The updater writes the first status a moment after the install.
            app.install = find_install();
        }
        app.running = agent_running();
        app.status = app.install.as_ref().and_then(read_status);
        let index = icon_index(app);
        let changed = force || app.shown != Some(index);
        app.shown = Some(index);
        // Tell once per new release.
        let mut info = None;
        if let Some(s) = &app.status {
            if s.update_available() && app.told != s.target {
                app.told = s.target.clone();
                info = Some(format!(
                    "Version {} is available. Use the tray menu to install it.",
                    s.target
                ));
            }
        }
        if changed || info.is_some() {
            notify(
                app,
                NIM_MODIFY,
                info.as_deref().map(|t| ("netnoodle agent update", t)),
            );
        } else {
            notify(app, NIM_MODIFY, None);
        }
    }

    /// Runs PowerShell elevated (UAC). Returns false if the user cancelled.
    fn elevated(hwnd: HWND, command: &str, visible: bool) -> bool {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = wide(&format!(
            r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"
        ));
        let params = wide(&format!(
            "-NoProfile -ExecutionPolicy Bypass -Command \"{command}\""
        ));
        let verb = wide("runas");
        let show = if visible { SW_SHOWNORMAL } else { SW_HIDE };
        // SAFETY: NUL-terminated wide strings that outlive the call.
        let r = unsafe {
            ShellExecuteW(
                hwnd,
                verb.as_ptr(),
                exe.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                show,
            )
        };
        r as isize > 32
    }

    fn message(hwnd: HWND, text: &str) {
        let (t, c) = (wide(text), wide("netnoodle agent"));
        // SAFETY: valid strings.
        unsafe { MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONINFORMATION) };
    }

    /// What the menu and its commands need; taken out of APP so that no
    /// borrow is held while a modal menu or dialog dispatches messages.
    #[derive(Clone)]
    struct View {
        hwnd: HWND,
        install: Option<Install>,
        status: Option<PublicStatus>,
        running: bool,
    }

    fn show_menu(app: &View) -> usize {
        // SAFETY: standard popup menu sequence on the window's thread.
        unsafe {
            let menu = CreatePopupMenu();
            let mut keep = Vec::new();
            let mut add = |flags: u32, id: usize, text: &str| {
                let w = wide(text);
                AppendMenuW(menu, flags, id, w.as_ptr());
                keep.push(w);
            };
            for line in tray::menu_lines(app.status.as_ref(), app.running) {
                add(MF_STRING | MF_GRAYED, 0, &line);
            }
            add(MF_SEPARATOR, 0, "");
            let has = if app.install.is_some() { 0 } else { MF_GRAYED };
            add(MF_STRING | has, ID_CHECK, "Check for updates now...");
            if app.running {
                add(MF_STRING | has, ID_STOP, "Stop agent...");
            } else {
                add(MF_STRING | has, ID_START, "Start agent...");
            }
            let web = app
                .status
                .as_ref()
                .is_some_and(|s| s.server.starts_with("https://"));
            add(
                MF_STRING | if web { 0 } else { MF_GRAYED },
                ID_OPEN,
                "Open web interface",
            );
            add(MF_SEPARATOR, 0, "");
            add(MF_STRING, ID_EXIT, "Exit tray icon");
            let mut p = POINT { x: 0, y: 0 };
            GetCursorPos(&mut p);
            SetForegroundWindow(app.hwnd);
            let cmd = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
                p.x,
                p.y,
                0,
                app.hwnd,
                std::ptr::null(),
            );
            PostMessageW(app.hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
            drop(keep);
            cmd as usize
        }
    }

    fn command(app: &View, id: usize) {
        let hwnd = app.hwnd;
        let Some(i) = app.install.clone() else { return };
        match id {
            ID_CHECK => match i.check_command() {
                Some(c) => {
                    elevated(hwnd, &c, true);
                }
                None => message(
                    hwnd,
                    "The install paths contain characters the tray cannot pass on.",
                ),
            },
            ID_STOP => {
                elevated(hwnd, &i.stop_command(), false);
            }
            ID_START => {
                elevated(hwnd, &i.start_command(), false);
            }
            ID_OPEN => {
                if let Some(s) = app
                    .status
                    .as_ref()
                    .filter(|s| s.server.starts_with("https://"))
                {
                    let (verb, url) = (wide("open"), wide(&s.server));
                    // SAFETY: valid strings; https URL only.
                    unsafe {
                        ShellExecuteW(
                            hwnd,
                            verb.as_ptr(),
                            url.as_ptr(),
                            std::ptr::null(),
                            std::ptr::null(),
                            SW_SHOWNORMAL,
                        )
                    };
                }
            }
            _ => {}
        }
        // Stop and start take a moment.
        // SAFETY: timer on our own window.
        unsafe { SetTimer(hwnd, TIMER + 1, 3000, None) };
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        if msg == WM_TRAY {
            let event = (lp & 0xffff) as u32;
            if event == WM_RBUTTONUP || event == WM_LBUTTONUP || event == WM_CONTEXTMENU {
                let view = APP.with(|a| {
                    let mut a = a.try_borrow_mut().ok()?;
                    let app = a.as_mut()?;
                    refresh(app, false);
                    Some(View {
                        hwnd: app.hwnd,
                        install: app.install.clone(),
                        status: app.status.clone(),
                        running: app.running,
                    })
                });
                if let Some(view) = view {
                    let id = show_menu(&view);
                    if id == ID_EXIT {
                        APP.with(|a| {
                            if let Some(app) = a.try_borrow().ok().as_ref().and_then(|a| a.as_ref())
                            {
                                notify(app, NIM_DELETE, None);
                            }
                        });
                        // SAFETY: ends the message loop.
                        unsafe { PostQuitMessage(0) };
                    } else if id != 0 {
                        command(&view, id);
                    }
                }
            }
            return 0;
        }
        let handled = APP.with(|a| {
            let mut a = a.try_borrow_mut().ok()?;
            let app = a.as_mut()?;
            match msg {
                WM_TIMER => {
                    if wp == TIMER + 1 {
                        // SAFETY: our own one-shot timer.
                        unsafe { KillTimer(hwnd, TIMER + 1) };
                    }
                    refresh(app, false);
                    Some(0)
                }
                m if m == app.taskbar_created && m != 0 => {
                    // Explorer restarted: add the icon again.
                    notify(app, NIM_ADD, None);
                    refresh(app, true);
                    Some(0)
                }
                _ => None,
            }
        });
        match handled {
            Some(r) => r,
            // SAFETY: default handling.
            None => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
        }
    }

    pub fn run() {
        // One tray per session.
        let mutex = wide("Local\\netnoodle-tray");
        // SAFETY: named mutex; the handle lives until the process ends.
        unsafe {
            CreateMutexW(std::ptr::null(), 0, mutex.as_ptr());
            if GetLastError() == ERROR_ALREADY_EXISTS {
                return;
            }
        }
        let class = wide("netnoodle-tray");
        // SAFETY: standard window class and hidden window setup.
        let hwnd = unsafe {
            let inst = GetModuleHandleW(std::ptr::null());
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(wndproc);
            wc.hInstance = inst;
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&wc);
            CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                inst,
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            return;
        }
        let created = wide("TaskbarCreated");
        let mut app = App {
            hwnd,
            install: find_install(),
            status: None,
            running: false,
            icons: [
                make_icon((46, 160, 67)),
                make_icon((219, 140, 24)),
                make_icon((128, 128, 128)),
            ],
            shown: None,
            told: String::new(),
            // SAFETY: valid string.
            taskbar_created: unsafe { RegisterWindowMessageW(created.as_ptr()) },
        };
        app.running = agent_running();
        app.status = app.install.as_ref().and_then(read_status);
        notify(&app, NIM_ADD, None);
        refresh(&mut app, true);
        APP.with(|a| *a.borrow_mut() = Some(app));
        // SAFETY: message loop on this thread.
        unsafe {
            SetTimer(hwnd, TIMER, 30_000, None);
            let mut m: MSG = std::mem::zeroed();
            while GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
    }
}
