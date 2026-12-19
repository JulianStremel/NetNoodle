//! nn-agent: collects inventory data with the smallest possible scope and
//! sends it to nn-server as a v1 Observation. The agent listens on a port only
//! in `serve` mode and never executes commands from the server.

use clap::{Parser, Subcommand};
use nn_agent::collector::Collector;
use nn_agent::config::{self, Config};
use nn_agent::{client, collectors, pull, report, update};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "nn-agent",
    version = nn_agent::VERSION,
    about = "netnoodle agent: reports packages, services and interfaces of this host"
)]
struct Cli {
    /// Config file (optional).
    #[arg(long, global = true, default_value = config::DEFAULT_CONFIG)]
    config: PathBuf,
    /// Credentials file. Overrides the config.
    #[arg(long, global = true)]
    creds: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Pair with a server that will pull reports over mutual TLS.
    Pair {
        /// One-time code from the Peers page. Prefer the environment variable.
        #[arg(long, env = "NN_PAIR_CODE", hide_env_values = true)]
        code: String,
        /// SHA-256 fingerprint of the server's pull client certificate.
        #[arg(long)]
        server_fingerprint: String,
        /// Local address and port to listen on, e.g. 0.0.0.0:7444.
        #[arg(long)]
        listen: String,
        /// Replace the existing agent key and certificate.
        #[arg(long)]
        new_key: bool,
        /// Accept connections only from this address or network (CIDR),
        /// for example the server address. Repeat for more. Default: all.
        #[arg(long = "allow-from")]
        allow_from: Vec<String>,
    },
    /// Listen for report requests from the pinned server.
    Serve,
    /// Exchange a join token for credentials.
    Enroll {
        /// Server URL, e.g. https://10.0.0.2:7443
        #[arg(long)]
        server: String,
        /// SHA-256 fingerprint of the server certificate.
        #[arg(long)]
        fingerprint: String,
        /// Join token from the Peers page. Prefer the environment variable,
        /// so the token is not visible in the process list.
        #[arg(long, env = "NN_JOIN_TOKEN", hide_env_values = true)]
        token: String,
        /// Peer name. Default: the host name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Collect and send reports.
    Run {
        /// Send one report and exit.
        #[arg(long)]
        once: bool,
    },
    /// Collect and print the report as JSON. Sends nothing.
    Collect {
        /// Read this directory as the root file system.
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Show the files, sockets and programs each enabled collector uses.
    Scope,
    /// Install the agent release that the server offers (root or SYSTEM;
    /// started by the installer's timer or scheduled task).
    #[command(name = "self-update")]
    SelfUpdate {
        #[command(subcommand)]
        cmd: UpdateCmd,
    },
}

#[derive(Subcommand)]
enum UpdateCmd {
    /// Ask the server once; install, check the health, or roll back.
    Tick {
        /// Agent service to restart: systemd unit or Windows task (nn-NAME).
        #[arg(long)]
        service: Option<String>,
        /// Someone on this device asked (tray, command line): the server
        /// offers the update even if its rollout has not reached this peer.
        #[arg(long)]
        manual: bool,
        /// Also write a status without secrets for the tray program here.
        #[arg(long)]
        status_file: Option<PathBuf>,
    },
    /// Print the updater state as JSON.
    Status,
    /// Put the previous binary (nn-agent.prev) back.
    Rollback {
        #[arg(long)]
        service: Option<String>,
    },
}

/// The updater's directories: the install directory (config) and the
/// installed binary next to the running one.
fn update_paths(config: &std::path::Path) -> Result<(PathBuf, PathBuf), String> {
    let home = config
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or("--config must name the installed config file")?
        .to_path_buf();
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = exe
        .parent()
        .ok_or("cannot find the binary directory")?
        .join(update::binary_name());
    Ok((home, target))
}

fn self_update(cli: &Cli, cfg: &Config, cmd: UpdateCmd) -> Result<(), String> {
    let (home, target) = update_paths(&cli.config)?;
    let work = home.join("update");
    let status = |st: &update::State| {
        let v = serde_json::json!({
            "version": nn_agent::VERSION,
            "platform": update::platform(),
            "release_key": update::release_key().is_some(),
            "state": st,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    };
    let creds_path = cli.creds.clone().unwrap_or_else(|| cfg.credentials());
    let creds = client::load(&creds_path)?;
    let pin = client::parse_fingerprint(&creds.fingerprint)?;
    let remote = update::ServerRemote { creds: &creds };
    let service = match &cmd {
        UpdateCmd::Tick { service, .. } | UpdateCmd::Rollback { service } => service.clone(),
        UpdateCmd::Status => None,
    };
    if service
        .as_deref()
        .is_some_and(|s| !update::valid_service(s))
    {
        return Err("--service must be nn-NAME or nn-NAME.service".into());
    }
    let host = update::SystemHost { service };
    let u = update::Updater {
        remote: &remote,
        host: &host,
        work,
        target: target.clone(),
        key: update::release_key().unwrap_or([0; 32]),
        peer: creds.name.clone(),
        pin,
        current: nn_agent::VERSION.to_string(),
    };
    match cmd {
        UpdateCmd::Status => {
            status(&u.load());
            Ok(())
        }
        UpdateCmd::Rollback { .. } => {
            update::check_privileges(&[&home, target.parent().unwrap_or(&home)])?;
            let _lock = u.lock()?;
            let st = u.load();
            match u.rollback(st, "rolled back by hand") {
                Err(e) if e.starts_with("rolled back:") => {
                    println!("{e}");
                    Ok(())
                }
                other => other.map(|_| ()),
            }
        }
        UpdateCmd::Tick {
            manual,
            status_file,
            ..
        } => {
            let result = if update::release_key().is_none() {
                Err(
                    "self-update is disabled: this build has no release key (NN_RELEASE_PUBKEY)"
                        .to_string(),
                )
            } else {
                update::check_privileges(&[&home, target.parent().unwrap_or(&home)])
                    .and_then(|_| u.tick(manual))
            };
            if let Some(path) = status_file {
                let message = match &result {
                    Ok(m) | Err(m) => m.as_str(),
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let public = nn_agent::tray::PublicStatus::new(
                    &creds.name,
                    &creds.server,
                    nn_agent::VERSION,
                    &u.load(),
                    message,
                    now,
                );
                let data = serde_json::to_vec_pretty(&public).map_err(|e| e.to_string())?;
                if let Err(e) = client::write_private(&path, &data) {
                    eprintln!("nn-agent: status file: {e}");
                }
            }
            println!("{}", result?);
            Ok(())
        }
    }
}

fn enabled(cfg: &Config) -> Result<Vec<Box<dyn Collector>>, String> {
    let all = collectors::all();
    let Some(names) = &cfg.collectors else {
        return Ok(all);
    };
    for n in names {
        if !all.iter().any(|c| c.name() == n) {
            let known: Vec<_> = all.iter().map(|c| c.name()).collect();
            return Err(format!(
                "unknown collector {n:?} (known: {})",
                known.join(", ")
            ));
        }
    }
    Ok(all
        .into_iter()
        .filter(|c| names.iter().any(|n| n == c.name()))
        .collect())
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default()
}

fn send_once(
    cfg: &Config,
    creds: &client::Credentials,
    cols: &[Box<dyn Collector>],
) -> Result<(), String> {
    let ctx = cfg.ctx(None);
    let r = report::collect(&ctx, cols);
    for e in &r.errors {
        eprintln!("nn-agent: collector {e}");
    }
    let (pkgs, svcs) = (r.entity.components.len(), r.entity.services.len());
    let obs = report::observation(r, &creds.name);
    let res = client::post_observation(creds, &obs)?;
    eprintln!("nn-agent: report sent: {pkgs} packages, {svcs} services; server: {res}");
    Ok(())
}

fn run(mut cli: Cli) -> Result<(), String> {
    let cfg = Config::load(&cli.config)?;
    let creds_path = cli.creds.clone().unwrap_or_else(|| cfg.credentials());
    if let Cmd::SelfUpdate { .. } = cli.cmd {
        let Cmd::SelfUpdate { cmd } = std::mem::replace(&mut cli.cmd, Cmd::Scope) else {
            unreachable!()
        };
        return self_update(&cli, &cfg, cmd);
    }
    match cli.cmd {
        Cmd::Pair {
            code,
            server_fingerprint,
            listen,
            new_key,
            allow_from,
        } => pull::pair_allow(
            &cfg.pull_state(),
            &code,
            &server_fingerprint,
            &listen,
            new_key,
            &hostname(),
            &allow_from,
        ),
        Cmd::Serve => pull::serve(&cfg, &enabled(&cfg)?, &hostname()),
        Cmd::Enroll {
            server,
            fingerprint,
            token,
            name,
        } => {
            let name = name.unwrap_or_else(hostname);
            let c = client::enroll(&server, &fingerprint, &token, &name)?;
            client::save(&creds_path, &c)?;
            println!(
                "enrolled as {:?} (role {}); credentials in {}",
                c.name,
                c.role,
                creds_path.display()
            );
            if c.role != "agent" {
                eprintln!(
                    "warning: the join token has role {:?}, not \"agent\"",
                    c.role
                );
            }
            Ok(())
        }
        Cmd::Run { once } => {
            let cols = enabled(&cfg)?;
            let creds = client::load(&creds_path)?;
            let every = cfg.interval()?;
            loop {
                if let Err(e) = send_once(&cfg, &creds, &cols) {
                    if once {
                        return Err(e);
                    }
                    eprintln!("nn-agent: {e}");
                }
                if once {
                    return Ok(());
                }
                std::thread::sleep(every);
            }
        }
        Cmd::Collect { root } => {
            let cols = enabled(&cfg)?;
            let ctx = cfg.ctx(root);
            let r = report::collect(&ctx, &cols);
            let obs = report::observation(r, "local");
            println!(
                "{}",
                serde_json::to_string_pretty(&obs).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Cmd::Scope => {
            for c in enabled(&cfg)? {
                let a = c.access();
                println!("{}", c.name());
                for (label, list) in [
                    ("reads", &a.reads),
                    ("sockets", &a.sockets),
                    ("runs", &a.execs),
                ] {
                    for item in list {
                        println!("  {label:8} {item}");
                    }
                }
                if !a.privileged.is_empty() {
                    println!("  {:8} {}", "root for", a.privileged);
                }
            }
            Ok(())
        }
        Cmd::SelfUpdate { .. } => unreachable!(),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nn-agent: {e}");
            ExitCode::FAILURE
        }
    }
}
