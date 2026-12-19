//! Self-update of the agent (docs/design/lifecycle.md section 4, D-076).
//!
//! `nn-agent self-update tick` runs as root (Linux: systemd timer) or SYSTEM
//! (Windows: scheduled task). The agent service itself stays unprivileged and
//! cannot write its binary.
//!
//! A tick asks the pinned server whether an update is due. The server only
//! decides *when* and *which release* (always its own version). The updater
//! installs a binary only if all of these hold:
//!
//! 1. The offer statement (peer, version, asset, SHA-256, expiry) is signed
//!    by the server key whose certificate fingerprint this agent pinned at
//!    enrollment ("local server signature").
//! 2. `SHA256SUMS` of that release carries a valid Ed25519 signature of the
//!    release key that is built into *this* binary ("upstream signature").
//!    A compromised server can therefore not hand out its own code.
//! 3. The archive hash matches both, the version is newer than the running
//!    one, and the asset is the one for this build's platform.
//!
//! The swap keeps the old binary as `nn-agent.prev`, restarts the service
//! and waits up to 10 minutes for the server to see a report from the new
//! version. Otherwise it puts the old binary back. The state is kept on disk
//! (`update/state.json` next to the config) so that an interrupted update is
//! finished or rolled back by the next tick.

use crate::client::{self, Credentials};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Largest release archive the updater downloads.
pub const ASSET_LIMIT: u64 = 128 << 20;
/// Largest extracted binary.
const BINARY_LIMIT: u64 = 96 << 20;
/// Time the new version has to report to the server.
pub const HEALTH_WAIT: u64 = 600;
/// Interval of health checks while waiting.
const POLL: Duration = Duration::from_secs(15);

#[cfg(windows)]
const EXE: &str = ".exe";
#[cfg(not(windows))]
const EXE: &str = "";
/// The Windows tray program, shipped in the same archive.
const TRAY: &str = "nn-tray.exe";

/// Name of the agent binary in release archives.
pub fn binary_name() -> String {
    format!("nn-agent{EXE}")
}

/// The release public key built into this binary (base64 of the raw
/// 32-byte Ed25519 key, from the build environment `NN_RELEASE_PUBKEY`).
/// Without it, self-update is disabled: there is nothing to check the
/// upstream signature against.
pub fn release_key() -> Option<[u8; 32]> {
    parse_key(option_env!("NN_RELEASE_PUBKEY")?)
}

fn parse_key(s: &str) -> Option<[u8; 32]> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()?;
    b.try_into().ok()
}

/// Platform string of this build, as the server and installers use it.
pub fn platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("linux", "arm") => "linux-armv7",
        ("windows", "x86_64") => "windows-x86_64",
        ("windows", "aarch64") => "windows-arm64",
        _ => "unsupported",
    }
}

/// Release asset of the agent for this build's platform (same names as
/// release.yml and the server's `releaseAsset`).
pub fn asset_name(tag: &str) -> Option<String> {
    Some(match platform() {
        "linux-x86_64" => format!("nn-agent_{tag}_linux_x86_64.tar.gz"),
        "linux-aarch64" => format!("nn-agent_{tag}_linux_aarch64.tar.gz"),
        "linux-armv7" => format!("nn-agent_{tag}_linux_armv7.tar.gz"),
        "windows-x86_64" => format!("nn-agent_{tag}_windows_amd64.zip"),
        "windows-arm64" => format!("nn-agent_{tag}_windows_arm64.zip"),
        _ => return None,
    })
}

/// Parses a final release version `vX.Y.Z`. Pre-releases and development
/// builds give None, so they never update by themselves.
pub fn parse_release(v: &str) -> Option<[u64; 3]> {
    let rest = v.strip_prefix('v')?;
    let mut out = [0u64; 3];
    let mut parts = rest.split('.');
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty()
            || p.len() > 9
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        *slot = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// True if `a` is a newer release than `b`. Unknown versions fail closed.
pub fn newer(a: &str, b: &str) -> bool {
    matches!((parse_release(a), parse_release(b)), (Some(x), Some(y)) if x > y)
}

#[derive(Debug, Clone, Deserialize)]
pub struct Offer {
    pub version: String,
    pub asset: String,
    pub sha256: String,
    pub expires: String,
    pub signature: String,
    pub certificate: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PeerStatus {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub to: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Answer {
    #[serde(default)]
    pub target: String,
    pub status: Option<PeerStatus>,
    pub offer: Option<Offer>,
    #[serde(default)]
    pub reason: String,
}

/// The exact text the server signs (Go: offerStatement).
pub fn statement(peer: &str, tag: &str, asset: &str, sum: &str, expires: &str) -> String {
    format!(
        "nn-agent-update-v1\npeer={peer}\nversion={tag}\nasset={asset}\nsha256={sum}\nexpires={expires}\n"
    )
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks the server's offer: fields, expiry and the signature with the
/// pinned server certificate.
pub fn verify_offer(
    o: &Offer,
    peer: &str,
    pin: &[u8; 32],
    current: &str,
    now: i64,
) -> Result<(), String> {
    if parse_release(&o.version).is_none() || !newer(&o.version, current) {
        return Err(format!(
            "offered version {:?} is not newer than {current}",
            o.version
        ));
    }
    if asset_name(&o.version).as_deref() != Some(o.asset.as_str()) {
        return Err(format!(
            "offered file {:?} is not the agent for {}",
            o.asset,
            platform()
        ));
    }
    if !is_hex64(&o.sha256) {
        return Err("invalid SHA-256 in the offer".into());
    }
    let expires = humantime::parse_rfc3339(&o.expires)
        .map_err(|_| "invalid expiry in the offer".to_string())?;
    let exp = unix(expires);
    if exp <= now || exp > now + 3600 {
        return Err("the offer has expired or is valid too long (check the clock)".into());
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let cert = b64
        .decode(&o.certificate)
        .map_err(|_| "invalid certificate in the offer".to_string())?;
    if Sha256::digest(&cert).as_slice() != pin {
        return Err("the offer is not signed with the pinned server certificate".into());
    }
    let sig = b64
        .decode(&o.signature)
        .map_err(|_| "invalid signature encoding".to_string())?;
    let text = statement(peer, &o.version, &o.asset, &o.sha256, &o.expires);
    let der = rustls::pki_types::CertificateDer::from(cert.as_slice());
    let ee =
        webpki::EndEntityCert::try_from(&der).map_err(|e| format!("server certificate: {e:?}"))?;
    ee.verify_signature(webpki::ring::ECDSA_P256_SHA256, text.as_bytes(), &sig)
        .map_err(|_| "the server signature of the offer is invalid".to_string())
}

/// Checks the release signature of SHA256SUMS and returns name -> hash.
pub fn verify_sums(
    sums: &[u8],
    sig: &[u8],
    key: &[u8; 32],
) -> Result<HashMap<String, String>, String> {
    let sig = base64::engine::general_purpose::STANDARD
        .decode(String::from_utf8_lossy(sig).trim())
        .map_err(|_| "invalid release signature encoding".to_string())?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(sums, &sig)
        .map_err(|_| "the release signature of SHA256SUMS is invalid".to_string())?;
    let text = std::str::from_utf8(sums).map_err(|_| "SHA256SUMS is not text".to_string())?;
    let mut out = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        let name = f.get(1).map(|n| n.trim_start_matches('*')).unwrap_or("");
        if f.len() != 2 || !is_hex64(&f[0].to_ascii_lowercase()) || name.contains(['/', '\\']) {
            return Err("invalid line in SHA256SUMS".into());
        }
        if out
            .insert(name.to_string(), f[0].to_ascii_lowercase())
            .is_some()
        {
            return Err("duplicate name in SHA256SUMS".into());
        }
    }
    Ok(out)
}

fn leaf(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// Extracts the one file called `want` (any directory) from a verified
/// release archive (.tar.gz or .zip).
pub fn extract(asset: &str, archive: &[u8], want: &str) -> Result<Vec<u8>, String> {
    if asset.ends_with(".tar.gz") {
        extract_tar_gz(archive, want)
    } else if asset.ends_with(".zip") {
        extract_zip(archive, want)
    } else {
        Err("unknown archive type".into())
    }
}

fn octal(field: &[u8]) -> Result<u64, String> {
    let s: String = field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| *b as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| "invalid tar header".to_string())
}

fn extract_tar_gz(archive: &[u8], want: &str) -> Result<Vec<u8>, String> {
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(archive)
        .take(ASSET_LIMIT * 2 + 1)
        .read_to_end(&mut tar)
        .map_err(|e| format!("archive: {e}"))?;
    if tar.len() as u64 > ASSET_LIMIT * 2 {
        return Err("archive too large".into());
    }
    let mut pos = 0usize;
    let mut found: Option<Vec<u8>> = None;
    while pos + 512 <= tar.len() {
        let h = &tar[pos..pos + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let name: String = String::from_utf8_lossy(&h[..100])
            .trim_end_matches('\0')
            .to_string();
        let size = octal(&h[124..136])?;
        if size > tar.len() as u64 {
            return Err("truncated tar archive".into());
        }
        let kind = h[156];
        let start = pos + 512;
        let end = start
            .checked_add(size as usize)
            .filter(|e| *e <= tar.len())
            .ok_or("truncated tar archive")?;
        if (kind == b'0' || kind == 0) && leaf(&name) == want {
            if found.is_some() {
                return Err(format!("{want} is in the archive twice"));
            }
            if size > BINARY_LIMIT {
                return Err("binary too large".into());
            }
            found = Some(tar[start..end].to_vec());
        }
        pos = start + (size as usize).div_ceil(512) * 512;
    }
    found.ok_or_else(|| format!("{want} is not in the archive"))
}

fn u16le(b: &[u8], at: usize) -> Result<usize, String> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
        .ok_or_else(|| "truncated zip archive".to_string())
}
fn u32le(b: &[u8], at: usize) -> Result<u64, String> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64)
        .ok_or_else(|| "truncated zip archive".to_string())
}

fn extract_zip(z: &[u8], want: &str) -> Result<Vec<u8>, String> {
    // End of central directory: at the end, before a comment of at most 64 KiB.
    let min = z.len().saturating_sub(22 + 65535);
    let eocd = (min..z.len().saturating_sub(21))
        .rev()
        .find(|i| z[*i..].starts_with(&[0x50, 0x4b, 0x05, 0x06]))
        .ok_or("not a zip archive")?;
    let count = u16le(z, eocd + 10)?;
    let mut at = u32le(z, eocd + 16)? as usize;
    let mut found: Option<Vec<u8>> = None;
    for _ in 0..count {
        if u32le(z, at)? != 0x02014b50 {
            return Err("invalid zip directory".into());
        }
        let method = u16le(z, at + 10)?;
        let crc = u32le(z, at + 16)? as u32;
        let csize = u32le(z, at + 20)?;
        let usize_ = u32le(z, at + 24)?;
        let (n, e, c) = (u16le(z, at + 28)?, u16le(z, at + 30)?, u16le(z, at + 32)?);
        let local = u32le(z, at + 42)? as usize;
        let name = z.get(at + 46..at + 46 + n).ok_or("truncated zip archive")?;
        let name = String::from_utf8_lossy(name).to_string();
        at += 46 + n + e + c;
        if leaf(&name) != want || name.ends_with('/') {
            continue;
        }
        if found.is_some() {
            return Err(format!("{want} is in the archive twice"));
        }
        if csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF || usize_ > BINARY_LIMIT {
            return Err("binary too large".into());
        }
        if u32le(z, local)? != 0x04034b50 {
            return Err("invalid zip entry".into());
        }
        let data = local + 30 + u16le(z, local + 26)? + u16le(z, local + 28)?;
        let raw = z
            .get(data..data + csize as usize)
            .ok_or("truncated zip archive")?;
        let out = match method {
            0 => raw.to_vec(),
            8 => {
                let mut v = Vec::new();
                flate2::read::DeflateDecoder::new(raw)
                    .take(usize_ + 1)
                    .read_to_end(&mut v)
                    .map_err(|e| format!("archive: {e}"))?;
                v
            }
            _ => return Err("unsupported zip compression".into()),
        };
        let mut sum = flate2::Crc::new();
        sum.update(&out);
        if out.len() as u64 != usize_ || sum.sum() != crc {
            return Err("zip entry is corrupt".into());
        }
        found = Some(out);
    }
    found.ok_or_else(|| format!("{want} is not in the archive"))
}

/// Why `prepare` stopped: a refused file is a failed update, a network
/// error is retried on the next run.
#[derive(Debug)]
enum Fail {
    Refused(String),
    Transient(String),
}

impl From<String> for Fail {
    fn from(e: String) -> Self {
        Fail::Refused(e)
    }
}

/// The updater's state on disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct State {
    /// idle | swapping | swapped | healthy | failed | rolled-back
    pub state: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    /// Unix time of the last state change.
    #[serde(default)]
    pub at: i64,
    #[serde(default)]
    pub reason: String,
    /// Last answer of the server (for `status` and the tray).
    #[serde(default)]
    pub checked_at: i64,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub server_reason: String,
}

/// What the updater needs from the server.
pub trait Remote {
    fn check(&self, current: &str, manual: bool) -> Result<Answer, String>;
    fn file(&self, name: &str, limit: u64) -> Result<Vec<u8>, String>;
    fn report(&self, state: &str, from: &str, to: &str, reason: &str) -> Result<(), String>;
}

/// What the updater needs from the host.
pub trait Host {
    fn restart(&self) -> Result<(), String>;
    fn now(&self) -> i64;
    fn sleep(&self, d: Duration);
    /// True if the agent service is stopped on purpose (tray "Stop agent").
    /// No update is installed then: the new version could not report.
    fn stopped(&self) -> bool {
        false
    }
}

pub struct Updater<'a> {
    pub remote: &'a dyn Remote,
    pub host: &'a dyn Host,
    /// Directory for state and staging (root only).
    pub work: PathBuf,
    /// The installed binary that is replaced.
    pub target: PathBuf,
    pub key: [u8; 32],
    pub peer: String,
    pub pin: [u8; 32],
    pub current: String,
}

/// Path of the kept previous binary.
pub fn prev_path(target: &Path) -> PathBuf {
    target.with_file_name(format!("nn-agent.prev{EXE}"))
}

impl Updater<'_> {
    /// One updater at a time per installation (timer, tray, rollback).
    pub fn lock(&self) -> Result<std::fs::File, String> {
        create_private_dir(&self.work)?;
        let path = self.work.join("lock");
        let busy = || "another updater run is in progress".to_string();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&path)
                .map_err(|_| busy())
        }
        #[cfg(not(windows))]
        {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                // SAFETY: valid descriptor owned by `f`; the lock ends with it.
                if unsafe {
                    nix::libc::flock(f.as_raw_fd(), nix::libc::LOCK_EX | nix::libc::LOCK_NB)
                } != 0
                {
                    return Err(busy());
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = busy;
            Ok(f)
        }
    }

    fn state_path(&self) -> PathBuf {
        self.work.join("state.json")
    }

    pub fn load(&self) -> State {
        std::fs::read(self.state_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| State {
                state: "idle".into(),
                ..State::default()
            })
    }

    fn save(&self, st: &State) -> Result<(), String> {
        let data = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
        client::write_private(&self.state_path(), &data)
    }

    fn report(&self, st: &State) {
        let state = match st.state.as_str() {
            "swapping" => return,
            s => s,
        };
        if let Err(e) = self.remote.report(state, &st.from, &st.to, &st.reason) {
            eprintln!("nn-agent: could not report the update state: {e}");
        }
    }

    fn set(&self, st: &mut State, state: &str, reason: &str) -> Result<(), String> {
        st.state = state.into();
        st.reason = reason.into();
        st.at = self.host.now();
        self.save(st)
    }

    /// One run of the updater. Returns a one-line summary.
    pub fn tick(&self, manual: bool) -> Result<String, String> {
        create_private_dir(&self.work)?;
        let _lock = self.lock()?;
        let mut st = self.load();
        if st.state == "swapping" {
            return self.rollback(st, "the swap was interrupted");
        }
        if st.state == "swapped" {
            return self.wait_healthy(st);
        }
        let _ = std::fs::remove_dir_all(self.work.join("staging"));
        let ans = self.remote.check(&self.current, manual)?;
        st.checked_at = self.host.now();
        st.target = ans.target.clone();
        st.server_reason = ans.reason.clone();
        let Some(offer) = ans.offer else {
            self.save(&st)?;
            return Ok(if ans.reason.is_empty() {
                "no update".into()
            } else {
                ans.reason
            });
        };
        if self.host.stopped() {
            st.server_reason = format!(
                "{} is available; start the agent to install it",
                offer.version
            );
            self.save(&st)?;
            return Ok(st.server_reason.clone());
        }
        // A release that failed or rolled back here is not installed again
        // automatically, even if the server's note about it got lost.
        if !manual && st.to == offer.version && (st.state == "failed" || st.state == "rolled-back")
        {
            self.save(&st)?;
            return Ok(format!(
                "{} {} here before; use Check for updates or Update now to retry",
                offer.version, st.state
            ));
        }
        st.from = self.current.clone();
        st.to = offer.version.clone();
        let (bin, tray) = match self.prepare(&offer) {
            Ok(b) => b,
            // Network trouble (for example the server is still filling its
            // cache) is not a failed update: try again on the next run.
            Err(Fail::Transient(e)) => {
                self.save(&st)?;
                return Err(format!("download: {e} (will retry)"));
            }
            Err(Fail::Refused(e)) => {
                self.set(&mut st, "failed", &e)?;
                self.report(&st);
                return Err(e);
            }
        };
        if let Err(e) = self.swap_in(&mut st, &bin) {
            // Files may have moved: restore them instead of giving up.
            if self.load().state == "swapping" {
                return self.rollback(st, &format!("swap failed: {e}"));
            }
            self.set(&mut st, "failed", &e)?;
            self.report(&st);
            return Err(e);
        }
        let _ = std::fs::remove_dir_all(self.work.join("staging"));
        self.report(&st);
        if let Err(e) = self.host.restart() {
            return self.rollback(st, &format!("restart failed: {e}"));
        }
        let out = self.wait_healthy(st)?;
        if let Some(tray) = tray {
            self.swap_tray(&tray);
        }
        Ok(out)
    }

    /// Replaces the tray program (Windows) after a healthy update. Best
    /// effort and without rollback: it runs in user sessions with no rights
    /// and is not needed for reports. A running tray keeps the old version
    /// until the next logon.
    fn swap_tray(&self, bin: &[u8]) {
        let tray = self.target.with_file_name(TRAY);
        if !tray.exists() {
            return;
        }
        let old = self.target.with_file_name(format!("nn-tray.old{EXE}"));
        let new = self.target.with_file_name(format!(".nn-tray.new{EXE}"));
        let _ = std::fs::remove_file(&new);
        let result = (|| -> std::io::Result<()> {
            match std::fs::remove_file(&old) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            write_new_file(&new, bin, true)?;
            std::fs::rename(&tray, &old)?;
            if let Err(e) = std::fs::rename(&new, &tray) {
                let _ = std::fs::rename(&old, &tray);
                return Err(e);
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&new);
            eprintln!("nn-agent: tray program not updated: {e}");
        }
    }

    /// Downloads and checks everything; returns the new agent binary and,
    /// on Windows installs with a tray, the new tray program.
    fn prepare(&self, o: &Offer) -> Result<(Vec<u8>, Option<Vec<u8>>), Fail> {
        verify_offer(o, &self.peer, &self.pin, &self.current, self.host.now())?;
        let _ = self
            .remote
            .report("downloading", &self.current, &o.version, "");
        let fetch = |name: &str, limit: u64| self.remote.file(name, limit).map_err(Fail::Transient);
        let sums = fetch("SHA256SUMS", 1 << 20)?;
        let sig = fetch("SHA256SUMS.ed25519", 1024)?;
        let hashes = verify_sums(&sums, &sig, &self.key)?;
        if hashes.get(&o.asset) != Some(&o.sha256) {
            return Err("the offered hash is not the signed release hash"
                .to_string()
                .into());
        }
        let archive = fetch(&o.asset, ASSET_LIMIT)?;
        let got: String = Sha256::digest(&archive)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if got != o.sha256 {
            return Err("SHA-256 of the download does not match".to_string().into());
        }
        let bin = extract(&o.asset, &archive, &binary_name())?;
        if bin.is_empty() {
            return Err("empty binary in the archive".to_string().into());
        }
        if let Some(free) = free_space(self.target.parent().unwrap_or(Path::new("."))) {
            if free < 3 * bin.len() as u64 {
                return Err("not enough free disk space (3 x the binary size)"
                    .to_string()
                    .into());
            }
        }
        let tray = if cfg!(windows) && self.target.with_file_name(TRAY).exists() {
            extract(&o.asset, &archive, TRAY).ok()
        } else {
            None
        };
        Ok((bin, tray))
    }

    /// Writes the new binary next to the old one, keeps the old one as
    /// `.prev`, and renames the new one into place.
    fn swap_in(&self, st: &mut State, bin: &[u8]) -> Result<(), String> {
        let target = &self.target;
        let new = target.with_file_name(format!(".nn-agent.new{EXE}"));
        let prev = prev_path(target);
        let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
        let _ = std::fs::remove_file(&new);
        write_new_file(&new, bin, true).map_err(|e| err(&new, e))?;
        // Same owner, group and mode as the installed binary (the installer
        // gives the service's group execute rights only).
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(target).map_err(|e| err(target, e))?;
            std::os::unix::fs::chown(&new, Some(m.uid()), Some(m.gid()))
                .and_then(|_| std::fs::set_permissions(&new, m.permissions()))
                .map_err(|e| err(&new, e))?;
        }
        match std::fs::remove_file(&prev) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                let _ = std::fs::remove_file(&new);
                return Err(err(&prev, e));
            }
        }
        // Linux: .prev is a hard link, the rename of the new file is atomic.
        #[cfg(not(windows))]
        {
            std::fs::hard_link(target, &prev).map_err(|e| err(&prev, e))?;
            self.set(st, "swapping", "")?;
            std::fs::rename(&new, target).map_err(|e| err(target, e))?;
        }
        // Windows: a running program cannot be replaced, but renamed.
        #[cfg(windows)]
        {
            self.set(st, "swapping", "")?;
            std::fs::rename(target, &prev).map_err(|e| err(target, e))?;
            if let Err(e) = std::fs::rename(&new, target) {
                let mut msg = err(target, e);
                if let Err(back) = std::fs::rename(&prev, target) {
                    msg = format!("{msg}; restoring the old binary failed too: {back}");
                }
                return Err(msg);
            }
        }
        self.set(st, "swapped", "")
    }

    /// Waits until the server has seen a report from the new version, or
    /// rolls back at the deadline.
    fn wait_healthy(&self, mut st: State) -> Result<String, String> {
        let deadline = st.at + HEALTH_WAIT as i64;
        loop {
            match self.remote.check(&st.to, false) {
                Ok(a) => {
                    let s = a.status.unwrap_or_default();
                    if s.state == "healthy" && s.to == st.to {
                        self.set(&mut st, "healthy", "")?;
                        return Ok(format!("updated {} -> {}", st.from, st.to));
                    }
                    // The server marks healthy only after "swapped"; send it
                    // again if it got lost.
                    if s.state != "swapped" || s.to != st.to {
                        self.report(&st);
                    }
                }
                Err(e) => eprintln!("nn-agent: health check: {e}"),
            }
            if self.host.now() >= deadline {
                let reason = format!(
                    "no report from {} within {} minutes",
                    st.to,
                    HEALTH_WAIT / 60
                );
                return self.rollback(st, &reason);
            }
            self.host.sleep(POLL);
        }
    }

    /// Puts the previous binary back and restarts the service.
    pub fn rollback(&self, mut st: State, reason: &str) -> Result<String, String> {
        let target = &self.target;
        let prev = prev_path(target);
        if !prev.exists() {
            // Nothing was replaced (the swap stopped before the rename).
            if target.exists() {
                self.set(&mut st, "failed", reason)?;
                self.report(&st);
                return Err(format!("update stopped: {reason}"));
            }
            self.set(&mut st, "failed", "binary missing; reinstall")?;
            return Err("the binary and its backup are missing; run the installer again".into());
        }
        #[cfg(not(windows))]
        std::fs::rename(&prev, target).map_err(|e| format!("{}: {e}", target.display()))?;
        #[cfg(windows)]
        {
            let bad = target.with_file_name("nn-agent.bad.exe");
            let _ = std::fs::remove_file(&bad);
            if target.exists() {
                std::fs::rename(target, &bad).map_err(|e| format!("{}: {e}", target.display()))?;
            }
            std::fs::rename(&prev, target).map_err(|e| format!("{}: {e}", target.display()))?;
        }
        let restarted = self.host.restart();
        self.set(&mut st, "rolled-back", reason)?;
        self.report(&st);
        if let Err(e) = restarted {
            return Err(format!(
                "rolled back ({reason}), but the restart failed: {e}"
            ));
        }
        Err(format!("rolled back: {reason}"))
    }
}

/// Creates `dir` for root only (Linux 0700; Windows inherits the install
/// directory's ACL: SYSTEM and Administrators).
pub fn create_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

fn write_new_file(path: &Path, data: &[u8], exec: bool) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if exec { 0o755 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = exec;
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Free bytes on the file system of `dir`, if known.
pub fn free_space(dir: &Path) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let s = nix::sys::statvfs::statvfs(dir).ok()?;
        #[allow(clippy::unnecessary_cast)]
        Some(s.blocks_available() as u64 * s.fragment_size() as u64)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut free = 0u64;
        // SAFETY: valid NUL-terminated path and out pointer.
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(free)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = dir;
        None
    }
}

/// The pinned server, for a real tick.
pub struct ServerRemote<'a> {
    pub creds: &'a Credentials,
}

impl ServerRemote<'_> {
    fn url(&self, path: &str) -> Result<String, String> {
        client::require_https(&self.creds.server)?;
        Ok(format!("{}{path}", self.creds.server.trim_end_matches('/')))
    }
    fn auth(&self) -> String {
        format!("Bearer {}", self.creds.token)
    }
}

impl Remote for ServerRemote<'_> {
    fn check(&self, current: &str, manual: bool) -> Result<Answer, String> {
        let url = self.url("/v1/agent/update")?;
        let resp = client::http_agent(&self.creds.fingerprint)?
            .get(&url)
            .query("platform", platform())
            .query(
                "current",
                if parse_release(current).is_some() {
                    current
                } else {
                    ""
                },
            )
            .query("manual", if manual { "1" } else { "0" })
            .set("Authorization", &self.auth())
            .call()
            .map_err(client::error_text)?;
        client::read_json(resp)
    }

    fn file(&self, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        let url = self.url(&format!("/v1/agent/update/files/{name}"))?;
        let resp = client::http_agent(&self.creds.fingerprint)?
            .get(&url)
            .set("Authorization", &self.auth())
            .call()
            .map_err(client::error_text)?;
        let mut buf = Vec::new();
        resp.into_reader()
            .take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("{name}: {e}"))?;
        if buf.len() as u64 > limit {
            return Err(format!("{name} is larger than {limit} bytes"));
        }
        Ok(buf)
    }

    fn report(&self, state: &str, from: &str, to: &str, reason: &str) -> Result<(), String> {
        let url = self.url("/v1/agent/update/status")?;
        let ok = |v: &str| {
            if parse_release(v).is_some() {
                v.to_string()
            } else {
                String::new()
            }
        };
        let reason: String = reason.chars().take(200).collect();
        client::http_agent(&self.creds.fingerprint)?
            .post(&url)
            .set("Authorization", &self.auth())
            .send_json(serde_json::json!({"state": state, "from": ok(from), "to": ok(to), "reason": reason}))
            .map(|_| ())
            .map_err(client::error_text)
    }
}

/// Restarts the agent service of this installation.
pub struct SystemHost {
    pub service: Option<String>,
}

/// Service names that the installers create: `nn-<name>` (Windows task) or
/// `nn-<name>.service` (systemd).
pub fn valid_service(s: &str) -> bool {
    let base = s.strip_suffix(".service").unwrap_or(s);
    base.len() <= 66
        && base.starts_with("nn-")
        && base.len() > 3
        && base[3..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

impl Host for SystemHost {
    fn restart(&self) -> Result<(), String> {
        let Some(service) = &self.service else {
            eprintln!("nn-agent: no --service given; restart the agent yourself");
            return Ok(());
        };
        if !valid_service(service) {
            return Err("invalid service name".into());
        }
        #[cfg(windows)]
        let out = {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            std::process::Command::new(format!(
                r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"
            ))
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Stop-ScheduledTask -TaskName '{service}'; if ((Get-ScheduledTask -TaskName '{service}').State -ne 'Disabled') {{ Start-ScheduledTask -TaskName '{service}' }}"
                ),
            ])
            .output()
        };
        #[cfg(not(windows))]
        let out = std::process::Command::new("systemctl")
            .args(["restart", service])
            .output();
        match out {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "restart of {service} failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Err(format!("restart of {service}: {e}")),
        }
    }
    fn now(&self) -> i64 {
        unix(SystemTime::now())
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d)
    }
    fn stopped(&self) -> bool {
        let Some(service) = self.service.as_deref().filter(|s| valid_service(s)) else {
            return false;
        };
        #[cfg(windows)]
        let out = {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            std::process::Command::new(format!(
                r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"
            ))
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("(Get-ScheduledTask -TaskName '{service}').State"),
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "Disabled")
        };
        #[cfg(not(windows))]
        let out = std::process::Command::new("systemctl")
            .args(["is-enabled", "--quiet", service])
            .status()
            .map(|s| !s.success());
        out.unwrap_or(false)
    }
}

/// Refuses to run unless the updater runs with full rights and its
/// directories cannot be changed by others (Linux).
pub fn check_privileges(dirs: &[&Path]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if !nix::unistd::geteuid().is_root() {
            return Err("self-update must run as root".into());
        }
        for d in dirs {
            let m = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
            if m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Err(format!(
                    "{}: must be owned by root and not writable by others",
                    d.display()
                ));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dirs;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn ed25519() -> (ring::signature::Ed25519KeyPair, [u8; 32]) {
        use ring::signature::KeyPair;
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    struct ServerKey {
        cert: Vec<u8>,
        key: ring::signature::EcdsaKeyPair,
    }

    fn server_key() -> ServerKey {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["nn-server".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let rng = ring::rand::SystemRandom::new();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &kp.serialize_der(),
            &rng,
        )
        .unwrap();
        ServerKey {
            cert: cert.der().to_vec(),
            key,
        }
    }

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    fn sha_hex(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    fn offer(sk: &ServerKey, peer: &str, tag: &str, sum: &str, now: i64) -> Offer {
        let asset = asset_name(tag).unwrap();
        let expires = humantime::format_rfc3339_seconds(
            UNIX_EPOCH + Duration::from_secs((now + 1800) as u64),
        )
        .to_string();
        let text = statement(peer, tag, &asset, sum, &expires);
        let rng = ring::rand::SystemRandom::new();
        let sig = sk.key.sign(&rng, text.as_bytes()).unwrap();
        Offer {
            version: tag.into(),
            asset,
            sha256: sum.into(),
            expires,
            signature: b64(sig.as_ref()),
            certificate: b64(&sk.cert),
        }
    }

    fn pin(sk: &ServerKey) -> [u8; 32] {
        Sha256::digest(&sk.cert).into()
    }

    // Minimal archive writers for the tests.
    fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, data) in files {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..107].copy_from_slice(b"0000755");
            let size = format!("{:011o}", data.len());
            h[124..135].copy_from_slice(size.as_bytes());
            h[156] = b'0';
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|b| *b as u32).sum();
            h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            tar.extend_from_slice(&h);
            tar.extend_from_slice(data);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        }
        tar.extend_from_slice(&[0u8; 1024]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(&mut enc, data).unwrap();
            let comp = enc.finish().unwrap();
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let offset = out.len() as u32;
            let le16 = |v: usize| (v as u16).to_le_bytes();
            let le32 = |v: u64| (v as u32).to_le_bytes();
            out.extend_from_slice(&0x04034b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&crc.sum().to_le_bytes());
            out.extend_from_slice(&le32(comp.len() as u64));
            out.extend_from_slice(&le32(data.len() as u64));
            out.extend_from_slice(&le16(name.len()));
            out.extend_from_slice(&le16(0));
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);
            central.extend_from_slice(&0x02014b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&crc.sum().to_le_bytes());
            central.extend_from_slice(&le32(comp.len() as u64));
            central.extend_from_slice(&le32(data.len() as u64));
            central.extend_from_slice(&le16(name.len()));
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x06054b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn archive_for(tag: &str, bin: &[u8]) -> Vec<u8> {
        let asset = asset_name(tag).unwrap();
        let dir = asset.trim_end_matches(".tar.gz").trim_end_matches(".zip");
        let path = format!("{dir}/{}", binary_name());
        let readme = format!("{dir}/README.md");
        let files: [(&str, &[u8]); 2] = [(&readme, b"docs"), (&path, bin)];
        if asset.ends_with(".zip") {
            zip(&files)
        } else {
            tar_gz(&files)
        }
    }

    #[test]
    fn versions() {
        assert_eq!(parse_release("v1.2.3"), Some([1, 2, 3]));
        for bad in [
            "1.2.3",
            "v1.2",
            "v1.2.3-rc.1",
            "v01.2.3",
            "dev",
            "v1.2.3.4",
            "v1..3",
        ] {
            assert_eq!(parse_release(bad), None, "{bad}");
        }
        assert!(newer("v0.10.0", "v0.9.9"));
        assert!(!newer("v0.1.0", "v0.1.0"));
        assert!(!newer("v0.2.0", "dev"));
        assert!(!newer("v0.1.0", "v0.2.0"));
    }

    #[test]
    fn archives() {
        let bin = b"\x7fELF new agent".repeat(100);
        let t = tar_gz(&[("pkg/README.md", b"x"), ("pkg/nn-agent", &bin)]);
        assert_eq!(extract("a.tar.gz", &t, "nn-agent").unwrap(), bin);
        assert!(extract("a.tar.gz", &t, "nn-agent.exe").is_err());
        let twice = tar_gz(&[("a/nn-agent", b"1"), ("b/nn-agent", b"2")]);
        assert!(extract("a.tar.gz", &twice, "nn-agent").is_err());
        let z = zip(&[("pkg\\README.md", b"x"), ("pkg\\nn-agent.exe", &bin)]);
        assert_eq!(extract("a.zip", &z, "nn-agent.exe").unwrap(), bin);
        let mut corrupt = z.clone();
        // Last byte of the binary's data, just before the central directory.
        let n = corrupt.len();
        let cd = u32::from_le_bytes(corrupt[n - 6..n - 2].try_into().unwrap()) as usize;
        corrupt[cd - 1] ^= 0xff;
        assert!(extract("a.zip", &corrupt, "nn-agent.exe").is_err());
        assert!(extract("a.zip", b"not a zip", "nn-agent.exe").is_err());
    }

    #[test]
    fn offer_checks() {
        let sk = server_key();
        let now = 1_800_000_000;
        let sum = "a".repeat(64);
        let o = offer(&sk, "pc1", "v0.3.0", &sum, now);
        let p = pin(&sk);
        verify_offer(&o, "pc1", &p, "v0.2.0", now).unwrap();
        // Another peer, an older version, a wrong pin, expiry and tampering.
        assert!(verify_offer(&o, "pc2", &p, "v0.2.0", now).is_err());
        assert!(verify_offer(&o, "pc1", &p, "v0.3.0", now).is_err());
        assert!(verify_offer(&o, "pc1", &[0; 32], "v0.2.0", now).is_err());
        assert!(verify_offer(&o, "pc1", &p, "v0.2.0", now + 3600).is_err());
        let mut t = o.clone();
        t.sha256 = "b".repeat(64);
        assert!(verify_offer(&t, "pc1", &p, "v0.2.0", now).is_err());
        let mut t = o.clone();
        t.asset = "nn-agent_v0.3.0_linux_evil.tar.gz".into();
        assert!(verify_offer(&t, "pc1", &p, "v0.2.0", now).is_err());
    }

    #[test]
    fn sums_need_the_release_key() {
        let (kp, pk) = ed25519();
        let sums = format!("{}  nn-agent_v1.0.0_linux_x86_64.tar.gz\n", "c".repeat(64));
        let sig = b64(kp.sign(sums.as_bytes()).as_ref());
        let h = verify_sums(sums.as_bytes(), sig.as_bytes(), &pk).unwrap();
        assert_eq!(h["nn-agent_v1.0.0_linux_x86_64.tar.gz"], "c".repeat(64));
        let (_, other) = ed25519();
        assert!(verify_sums(sums.as_bytes(), sig.as_bytes(), &other).is_err());
        let changed = sums.replace('c', "d");
        assert!(verify_sums(changed.as_bytes(), sig.as_bytes(), &pk).is_err());
        assert_eq!(parse_key(&b64(&pk)), Some(pk));
    }

    // Made with the exact commands of scripts/release-key.sh and release.yml
    // (OpenSSL), with a throwaway key.
    #[test]
    fn openssl_release_signature() {
        let key = parse_key("lyKcg0INZ4MM87jJWubgIZzr5KyaEYLidcSNxuY1qoE=").unwrap();
        let sums = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881  nn-agent_v1.0.0_linux_x86_64.tar.gz\n";
        let sig = "EfjgPA1/yu1GelfnGStR7VReMx6ygWzg3VIwrkIuqwH8Pwa0epDcn6+GsXzWE8Ny4P5pI1VilqqoVDXmP+NRCA==";
        let h = verify_sums(sums.as_bytes(), sig.as_bytes(), &key).unwrap();
        assert_eq!(h.len(), 1);
    }

    struct FakeRemote {
        answer: RefCell<Answer>,
        files: HashMap<String, Vec<u8>>,
        reports: RefCell<Vec<String>>,
        healthy_after: Cell<i32>,
        checks: Cell<i32>,
    }

    impl Remote for FakeRemote {
        fn check(&self, current: &str, _manual: bool) -> Result<Answer, String> {
            self.checks.set(self.checks.get() + 1);
            let mut a = self.answer.borrow().clone();
            if a.offer.as_ref().is_some_and(|o| o.version == current) {
                a.offer = None;
                let left = self.healthy_after.get();
                self.healthy_after.set(left - 1);
                if left <= 0 {
                    a.status = Some(PeerStatus {
                        state: "healthy".into(),
                        to: current.into(),
                    });
                }
            }
            Ok(a)
        }
        fn file(&self, name: &str, limit: u64) -> Result<Vec<u8>, String> {
            let f = self.files.get(name).cloned().ok_or("missing")?;
            if f.len() as u64 > limit {
                return Err("too large".into());
            }
            Ok(f)
        }
        fn report(&self, state: &str, _f: &str, to: &str, _r: &str) -> Result<(), String> {
            self.reports.borrow_mut().push(format!("{state} {to}"));
            Ok(())
        }
    }

    struct FakeHost {
        now: Cell<i64>,
        restarts: Cell<i32>,
    }
    impl Host for FakeHost {
        fn restart(&self) -> Result<(), String> {
            self.restarts.set(self.restarts.get() + 1);
            Ok(())
        }
        fn now(&self) -> i64 {
            self.now.get()
        }
        fn sleep(&self, d: Duration) {
            self.now.set(self.now.get() + d.as_secs() as i64);
        }
    }

    struct Fixture {
        dir: PathBuf,
        remote: FakeRemote,
        host: FakeHost,
        key: [u8; 32],
        pin: [u8; 32],
    }

    fn fixture(name: &str, new_bin: &[u8]) -> Fixture {
        let dir = std::env::temp_dir().join(format!("nn-upd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin").join(binary_name()), b"old agent").unwrap();
        let now = 1_800_000_000;
        let (kp, key) = ed25519();
        let sk = server_key();
        let archive = archive_for("v0.3.0", new_bin);
        let sum = sha_hex(&archive);
        let asset = asset_name("v0.3.0").unwrap();
        let sums = format!("{sum}  {asset}\n{}  other.zip\n", "e".repeat(64));
        let sig = b64(kp.sign(sums.as_bytes()).as_ref());
        let mut files = HashMap::new();
        files.insert("SHA256SUMS".to_string(), sums.into_bytes());
        files.insert("SHA256SUMS.ed25519".to_string(), sig.into_bytes());
        files.insert(asset, archive);
        Fixture {
            remote: FakeRemote {
                answer: RefCell::new(Answer {
                    target: "v0.3.0".into(),
                    offer: Some(offer(&sk, "pc1", "v0.3.0", &sum, now)),
                    ..Answer::default()
                }),
                files,
                reports: RefCell::new(vec![]),
                healthy_after: Cell::new(1),
                checks: Cell::new(0),
            },
            host: FakeHost {
                now: Cell::new(now),
                restarts: Cell::new(0),
            },
            pin: pin(&sk),
            key,
            dir,
        }
    }

    impl Fixture {
        fn updater(&self) -> Updater<'_> {
            Updater {
                remote: &self.remote,
                host: &self.host,
                work: self.dir.join("update"),
                target: self.dir.join("bin").join(binary_name()),
                key: self.key,
                peer: "pc1".into(),
                pin: self.pin,
                current: "v0.2.0".into(),
            }
        }
        fn binary(&self) -> Vec<u8> {
            std::fs::read(self.dir.join("bin").join(binary_name())).unwrap()
        }
    }

    #[test]
    fn update_and_health() {
        let f = fixture("ok", b"new agent");
        let u = f.updater();
        let out = u.tick(false).unwrap();
        assert_eq!(out, "updated v0.2.0 -> v0.3.0");
        assert_eq!(f.binary(), b"new agent");
        assert_eq!(std::fs::read(prev_path(&u.target)).unwrap(), b"old agent");
        assert_eq!(u.load().state, "healthy");
        assert_eq!(f.host.restarts.get(), 1);
        // "swapped" is sent again while the server does not show it.
        assert_eq!(
            *f.remote.reports.borrow(),
            vec!["downloading v0.3.0", "swapped v0.3.0", "swapped v0.3.0"]
        );
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn rollback_without_report() {
        let f = fixture("rb", b"new agent");
        f.remote.healthy_after.set(i32::MAX);
        let u = f.updater();
        let e = u.tick(false).unwrap_err();
        assert!(e.contains("rolled back"), "{e}");
        assert_eq!(f.binary(), b"old agent");
        assert_eq!(u.load().state, "rolled-back");
        assert_eq!(f.host.restarts.get(), 2);
        assert!(f
            .remote
            .reports
            .borrow()
            .last()
            .unwrap()
            .starts_with("rolled-back"));
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn resume_after_interruption() {
        // Interrupted while waiting: the next tick (new binary) finishes.
        let f = fixture("resume", b"new agent");
        let u = f.updater();
        std::fs::create_dir_all(&u.work).unwrap();
        let mut st = State {
            from: "v0.2.0".into(),
            to: "v0.3.0".into(),
            ..State::default()
        };
        u.swap_in(&mut st, b"new agent").unwrap();
        f.remote.healthy_after.set(0);
        assert!(u.tick(false).is_ok());
        assert_eq!(u.load().state, "healthy");
        // Interrupted during the swap: the next tick rolls back.
        let mut st = u.load();
        u.set(&mut st, "swapping", "").unwrap();
        assert!(u.tick(false).is_err());
        assert_eq!(f.binary(), b"old agent");
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn refuses_unsigned_or_wrong_files() {
        let f = fixture("bad", b"new agent");
        let mut files = f.remote.files.clone();
        let sums = String::from_utf8(files["SHA256SUMS"].clone()).unwrap();
        files.insert("SHA256SUMS".into(), sums.replace('e', "f").into_bytes());
        let bad = FakeRemote {
            answer: RefCell::new(f.remote.answer.borrow().clone()),
            files,
            reports: RefCell::new(vec![]),
            healthy_after: Cell::new(0),
            checks: Cell::new(0),
        };
        let u = Updater {
            remote: &bad,
            ..f.updater()
        };
        let e = u.tick(false).unwrap_err();
        assert!(e.contains("release signature"), "{e}");
        assert_eq!(f.binary(), b"old agent");
        assert_eq!(u.load().state, "failed");
        assert_eq!(f.host.restarts.get(), 0);
        // A different archive with the signed name does not pass the hash.
        let f2 = fixture("bad2", b"new agent");
        let asset = asset_name("v0.3.0").unwrap();
        let mut files = f2.remote.files.clone();
        files.insert(asset, archive_for("v0.3.0", b"evil"));
        let bad = FakeRemote {
            answer: RefCell::new(f2.remote.answer.borrow().clone()),
            files,
            reports: RefCell::new(vec![]),
            healthy_after: Cell::new(0),
            checks: Cell::new(0),
        };
        let u = Updater {
            remote: &bad,
            ..f2.updater()
        };
        assert!(u.tick(false).unwrap_err().contains("SHA-256"));
        assert_eq!(f2.binary(), b"old agent");
        let _ = std::fs::remove_dir_all(&f.dir);
        let _ = std::fs::remove_dir_all(&f2.dir);
    }

    #[test]
    fn transient_errors_and_no_automatic_retry() {
        // The server cannot deliver the archive yet: no failed state.
        let f = fixture("transient", b"new agent");
        let asset = asset_name("v0.3.0").unwrap();
        let mut files = f.remote.files.clone();
        files.remove(&asset);
        let flaky = FakeRemote {
            answer: RefCell::new(f.remote.answer.borrow().clone()),
            files,
            reports: RefCell::new(vec![]),
            healthy_after: Cell::new(0),
            checks: Cell::new(0),
        };
        let u = Updater {
            remote: &flaky,
            ..f.updater()
        };
        assert!(u.tick(false).unwrap_err().contains("will retry"));
        assert_ne!(u.load().state, "failed");
        assert!(!flaky
            .reports
            .borrow()
            .iter()
            .any(|r| r.starts_with("failed")));
        // After a rollback the same release is not installed again
        // automatically, only on request.
        f.remote.healthy_after.set(i32::MAX);
        let u = f.updater();
        assert!(u.tick(false).is_err());
        assert_eq!(u.load().state, "rolled-back");
        let out = u.tick(false).unwrap();
        assert!(out.contains("rolled-back here before"), "{out}");
        assert_eq!(f.binary(), b"old agent");
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn one_run_at_a_time() {
        let f = fixture("lock", b"new agent");
        let u = f.updater();
        let held = u.lock().unwrap();
        assert!(u.tick(false).unwrap_err().contains("in progress"));
        drop(held);
        assert!(u.tick(false).is_ok());
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn service_names() {
        assert!(valid_service("nn-pc1"));
        assert!(valid_service("nn-pc1.service"));
        assert!(!valid_service("nn-"));
        assert!(!valid_service("sshd.service"));
        assert!(!valid_service("nn-a'; rm -rf /"));
    }
}
