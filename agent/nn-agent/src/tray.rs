//! Shared logic of the Windows tray program (`nn-tray`): the public status
//! file that the updater writes, and the commands the tray runs elevated.
//! Platform independent, so it is tested on every platform.
//!
//! The tray runs in the user's session with no rights. It never reads the
//! agent's credentials or config. It reads only `status\<name>.json`, which
//! the SYSTEM updater writes into a directory that users can read but not
//! change, and it starts commands that need administrator rights through
//! UAC ("runas").

use crate::update::State;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// What the updater publishes for the tray. No secrets.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PublicStatus {
    pub name: String,
    /// The agent version that is installed now.
    pub version: String,
    /// Server URL (to open the web interface).
    pub server: String,
    /// Updater state: idle, swapped, healthy, failed, rolled-back.
    pub state: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub reason: String,
    /// Release the server wants all agents to run.
    #[serde(default)]
    pub target: String,
    /// Why the server offered nothing (for example "up to date").
    #[serde(default)]
    pub server_reason: String,
    /// Result of the last updater run.
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub checked_at: i64,
    #[serde(default)]
    pub written_at: i64,
}

impl PublicStatus {
    pub fn new(
        name: &str,
        server: &str,
        current: &str,
        st: &State,
        message: &str,
        now: i64,
    ) -> Self {
        let version = if st.state == "healthy" && !st.to.is_empty() {
            st.to.clone()
        } else {
            current.to_string()
        };
        PublicStatus {
            name: name.into(),
            version,
            server: server.into(),
            state: st.state.clone(),
            to: st.to.clone(),
            reason: st.reason.clone(),
            target: st.target.clone(),
            server_reason: st.server_reason.clone(),
            message: message.chars().take(300).collect(),
            checked_at: st.checked_at,
            written_at: now,
        }
    }

    /// True if the server's release is newer than the installed one.
    pub fn update_available(&self) -> bool {
        crate::update::newer(&self.target, &self.version)
    }
}

/// Installation names that the installers accept.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Paths of one Windows installation (install.ps1 layout).
#[derive(Debug, Clone, PartialEq)]
pub struct Install {
    pub name: String,
    pub program_files: PathBuf,
    pub program_data: PathBuf,
}

impl Install {
    pub fn new(name: &str, program_files: PathBuf, program_data: PathBuf) -> Option<Self> {
        valid_name(name).then(|| Install {
            name: name.into(),
            program_files,
            program_data,
        })
    }
    pub fn task(&self) -> String {
        format!("nn-{}", self.name)
    }
    pub fn binary(&self) -> PathBuf {
        self.program_files
            .join("netnoodle")
            .join(&self.name)
            .join("nn-agent.exe")
    }
    pub fn config(&self) -> PathBuf {
        self.program_data
            .join("netnoodle")
            .join("install")
            .join(&self.name)
            .join("config.json")
    }
    pub fn status_file(&self) -> PathBuf {
        status_dir(&self.program_data).join(format!("{}.json", self.name))
    }

    /// PowerShell that stops the agent and keeps it off after a restart.
    pub fn stop_command(&self) -> String {
        let t = self.task();
        format!(
            "Stop-ScheduledTask -TaskName '{t}'; Disable-ScheduledTask -TaskName '{t}' | Out-Null"
        )
    }

    /// PowerShell that turns the agent on again.
    pub fn start_command(&self) -> String {
        let t = self.task();
        format!(
            "Enable-ScheduledTask -TaskName '{t}' | Out-Null; Start-ScheduledTask -TaskName '{t}'"
        )
    }

    /// PowerShell that asks the server now and installs an update (shown in
    /// a window, because the health check can take up to 10 minutes).
    pub fn check_command(&self) -> Option<String> {
        let q = |p: PathBuf| -> Option<String> {
            let s = p.to_str()?.to_string();
            (!s.contains(['\'', '\n', '\r', '`', '"'])).then_some(s)
        };
        Some(format!(
            "$Host.UI.RawUI.WindowTitle = 'netnoodle agent update'; & '{}' --config '{}' self-update tick --manual --service '{}' --status-file '{}'; Write-Host ''; Read-Host 'Press Enter to close'",
            q(self.binary())?,
            q(self.config())?,
            self.task(),
            q(self.status_file())?
        ))
    }
}

/// Directory of the public status files: `%ProgramData%\netnoodle\status`.
pub fn status_dir(program_data: &std::path::Path) -> PathBuf {
    program_data.join("netnoodle").join("status")
}

/// Short text for the tray tooltip (at most 127 characters on Windows).
pub fn tooltip(s: Option<&PublicStatus>, running: bool) -> String {
    let run = if running { "running" } else { "stopped" };
    let text = match s {
        None => format!("netnoodle agent: {run}"),
        Some(s) if s.update_available() => {
            format!(
                "netnoodle agent {}: {run}, update {} available",
                s.version, s.target
            )
        }
        Some(s) => format!("netnoodle agent {}: {run}", s.version),
    };
    text.chars().take(127).collect()
}

/// Lines for the top of the tray menu.
pub fn menu_lines(s: Option<&PublicStatus>, running: bool) -> Vec<String> {
    let mut out = vec![format!(
        "Agent: {}",
        if running { "running" } else { "stopped" }
    )];
    let Some(s) = s else {
        out.push("No updater status yet".into());
        return out;
    };
    out.push(format!("Version: {}", s.version));
    if s.update_available() {
        out.push(format!("Update available: {}", s.target));
    } else if !s.target.is_empty() {
        out.push("Up to date".into());
    }
    match s.state.as_str() {
        "swapped" | "swapping" => out.push(format!("Installing {}...", s.to)),
        "failed" | "rolled-back" if !s.reason.is_empty() => {
            let r: String = s.reason.chars().take(80).collect();
            out.push(format!("Last update {}: {r}", s.state));
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(version: &str, target: &str) -> PublicStatus {
        PublicStatus {
            name: "pc1".into(),
            version: version.into(),
            target: target.into(),
            state: "idle".into(),
            ..PublicStatus::default()
        }
    }

    #[test]
    fn names_and_paths() {
        assert!(valid_name("pc-01.lan"));
        assert!(!valid_name("-x"));
        assert!(!valid_name("a'b"));
        assert!(!valid_name(&"a".repeat(64)));
        let i = Install::new("pc1", PathBuf::from("PF"), PathBuf::from("PD")).unwrap();
        assert_eq!(i.task(), "nn-pc1");
        assert!(i.binary().ends_with("netnoodle/pc1/nn-agent.exe"));
        assert!(i.status_file().ends_with("netnoodle/status/pc1.json"));
        let c = i.check_command().unwrap();
        assert!(c.contains("self-update tick --manual --service 'nn-pc1'"));
        assert!(i
            .stop_command()
            .contains("Disable-ScheduledTask -TaskName 'nn-pc1'"));
        assert!(Install::new("x';calc;'", PathBuf::new(), PathBuf::new()).is_none());
        let bad = Install::new("pc1", PathBuf::from("C:/it's"), PathBuf::from("PD")).unwrap();
        assert!(bad.check_command().is_none());
    }

    #[test]
    fn texts() {
        let s = status("v1.2.0", "v1.3.0");
        assert!(s.update_available());
        assert!(tooltip(Some(&s), true).contains("update v1.3.0 available"));
        assert!(menu_lines(Some(&s), false).contains(&"Update available: v1.3.0".to_string()));
        let s = status("v1.3.0", "v1.3.0");
        assert!(!s.update_available());
        assert_eq!(menu_lines(Some(&s), true)[2], "Up to date");
        assert!(tooltip(None, false).ends_with("stopped"));
        let long = status(&"v".repeat(200), "");
        assert!(tooltip(Some(&long), true).chars().count() <= 127);
    }

    #[test]
    fn status_from_state() {
        let st = State {
            state: "healthy".into(),
            from: "v1.2.0".into(),
            to: "v1.3.0".into(),
            target: "v1.3.0".into(),
            ..State::default()
        };
        let p = PublicStatus::new("pc1", "https://s", "v1.2.0", &st, "updated", 5);
        assert_eq!(p.version, "v1.3.0");
        assert!(!p.update_available());
        let st = State {
            state: "rolled-back".into(),
            to: "v1.3.0".into(),
            target: "v1.3.0".into(),
            ..State::default()
        };
        let p = PublicStatus::new("pc1", "https://s", "v1.2.0", &st, &"x".repeat(400), 5);
        assert_eq!(p.version, "v1.2.0");
        assert!(p.update_available());
        assert_eq!(p.message.len(), 300);
    }
}
