# Design: install, update, roll back, uninstall

Status: partly implemented in v0.1.0 (design D-065, D-067, D-068, D-069; implementation D-070, D-071, D-072, D-074, D-075). User requests: easy deployment, updates of the whole stack, clean recovery when an update fails, and easy uninstall and cleanup.

## 0. State in v0.1.0

| Part | State | Where |
|---|---|---|
| Versions and protocol version, outdated peers in the web interface, too-old actors get no new orders | done (D-070) | `internal/version`, Peers page |
| Server: backup before migrations, transactional migrations, downgrade guard, `nn-server backup`/`restore`/`export` | done (D-070) | `cmd/nn-server/lifecycle.go` |
| Release channels `vX.Y.Z`, `vX.Y`, `latest`, `stable` (promotion with the same digest) | done (D-067, D-072); `edge` not built | `.github/workflows/release.yml`, `promote.yml` |
| Release from a tag on main only, after full CI, behind environment `release`; Sigstore signatures of images and `SHA256SUMS` | done (D-074) | `release.yml` |
| Server update from the web interface, Mode A (host updater, compose and binary mode) | done (D-071, D-072); not yet tested live with a signed release image | `cmd/nn-host-updater`, `internal/updater`, System page |
| Server update, Mode B (updater sidecar) | not started | — |
| Install with one command, journal and rollback, `--uninstall <name>` | done (onboarding, D-075) | `docs/design/onboarding.md`, `internal/installscripts` |
| `nn-agent uninstall`, `nn-actor uninstall` (with revert of actor actions), `--purge`, `--dry-run` | not started (the installer journal covers files, units and users, but not the reverts of an actor) | — |
| Decommission on the Peers page | not started (peers can be disabled and enabled) | — |
| Agent and actor self-update (state machine, two signatures, canary rollout, actor drain) | not started | — |
| Build targets (section 5a) | done | `release.yml` |

Differences between the design below and v0.1.0:

- The installer writes a **journal** (`/var/lib/nn-install/<name>.journal`, Windows under `%ProgramData%\netnoodle\install`), not an `install-manifest.json` per program. Uninstall is `install.sh --uninstall <name>` (section 1, principle 1).
- Program files of agents, actors and scanners come from the GitHub release of exactly the server's version, checked against `SHA256SUMS` over GitHub TLS. They are not in the server image, and they do not have the second signature of the local server (section 4). This is an accepted limitation for now (D-075); Sigstore verification in the server comes later.
- Agents and actors do not follow the server's channel yet. After a server update they keep their version (the Peers page marks them as outdated) until they are installed again (section 2a, "Agents and actors").

## 1. Principles

1. **Every installer writes a manifest.** It lists each file, directory, unit, scheduled task, firewall rule, user and nftables table that it made (`/var/lib/<program>/install-manifest.json`, on Windows `C:\ProgramData\netnoodle\<program>\install-manifest.json`). Uninstall removes exactly these items. Nothing is guessed.
2. **Every step is idempotent.** Install, update, rollback and uninstall can run again after an interruption.
3. **Every destructive step has `--dry-run`.** It shows what the step would change.
4. **State machines on disk.** An update or uninstall records its state in a file. After a crash or power loss, the next start continues or rolls back from that state.
5. **The server knows the state of each peer** and shows it in the web interface.

## 2. Versions and compatibility

- Each program reports its version and the protocol version (`v1`). The web interface shows outdated peers.
- The server accepts peers of the current and the previous release.
- An actor with an incompatible version gets no new orders. Reverts are still sent.

## 2a. Release channels: `latest` and `stable`

| Tag (images) / channel | Points to | Moves when |
|---|---|---|
| `vX.Y.Z`, `vX.Y` | one release | never (`vX.Y` follows the newest patch of X.Y) |
| `latest` | the newest release | each release tag `vX.Y.Z` |
| `stable` | the newest **promoted** release | a promotion (below) |
| `edge` (optional) | the newest build of `main` | each push to `main` |

- **Promotion:** a release is first only `latest`. After it ran without a rollback on the canary environments for a waiting time (default 7 days), a manual workflow (`promote vX.Y.Z`) moves `stable` to it: the git branch `stable` is fast-forwarded to the release tag, and the image tag `stable` gets the SAME image digest (no new build, so the promoted bytes are exactly the tested bytes). The release notes mark it as stable.
- A patch release (`vX.Y.Z+1`) with a security fix can be promoted at once (the waiting time is a default, not a rule).
- **Environments follow a channel:** the server has a setting `update.channel` (`stable`, `latest` or `pinned`) and `update.auto` (on/off, with a time window, for example Sunday 03:00–05:00).
  - Server container: an environment on `stable` uses the image tag `stable` and an updater (Watchtower, `podman auto-update`, or a systemd timer that runs `docker compose pull && up -d`) inside the window. The backup before migrations (section 3) makes this safe; a failed start leaves the old container data untouched and the restore command ready.
  - Agents and actors: the server rolls them out to the version that belongs to its own release (agents are in the server image, section 4), so they follow the server's channel automatically, canary first.
  - `pinned` never updates by itself (production environments that want manual control).
- Downgrades never happen through a channel. If `stable` moves back (a bad promotion is withdrawn), environments stay on their version and show a warning.

## 3. Server update (container)

1. `docker compose pull && docker compose up -d`.
2. Before the server applies database migrations, it copies the database to `data/backups/netnoodle-<old version>-<time>.db` (the last 3 copies are kept, and the free disk space is checked first).
3. A migration runs in one transaction. If it fails, the server stops and does not start with a half-migrated database.
4. A database that is newer than the program (downgrade) is refused.
5. Recovery: `nn-server restore --latest` (or `--file`) puts a backup back.

## 3a. Server update from the web interface

The server container never gets the Docker or Podman socket: whoever has it is root on the host. The server only **asks**; a small updater on the host **does** the update and checks everything itself.

**Mode A — host updater (recommended; Docker host or VM with systemd).** One-time setup: `nn-host-updater` (a small binary plus a systemd path unit and a oneshot service).

1. The web interface shows "Update available: v1.5.0 (channel stable)" with the release notes. An administrator clicks **Update now** (password asked again) or **Update in the next window**.
2. The server writes a request `{id, channel, version}` into a shared directory (`/var/lib/netnoodle/updater/requests/`, a bind mount, read-write for the server only in this directory).
3. The path unit starts the updater (root, on the host). The updater does NOT trust the request content beyond "please update to the channel/version": it resolves the image digest itself from the **image repository configured on the host** (the server cannot name another image), and it verifies the upstream signature of that digest.
4. Same state machine as for agents (section 4): asks the server for a backup (`docker exec … nn-server backup`, which uses the same backup as before migrations), pulls, recreates the container with the unchanged compose file and the new digest, and checks `/v1/health` (new version reported) within 2 minutes.
5. Failure at any step: the old digest is started again (it is still in the local image cache, kept until the next successful update); if the new version already migrated the database, the updater restores the backup first. State and log lines go to `updater/status/<id>.json`, which the web interface shows (progress, result, reason).
6. **Rollback button:** within the retention time (default 7 days) the previous digest and its backup can be put back from the web interface.

On a VM without containers, the same updater replaces the `nn-server` binary instead (download from the release, both signatures, `*.prev`, health check, rollback).

**Trust rules (security review 2026-11-20).** The server is not trusted by the updater:

- Only the channel in the host configuration selects the release. A request for another channel is refused; a requested version must be the version that the channel gives.
- The installed version and digest come from the host (`docker inspect` and the signed version label, or `nn-server version` of the installed binary), never from `/v1/health`. The running image must also be a signed release, because it is the rollback target.
- On `stable`, the digest must also have the signature of `promote.yml` with the annotation `channel=stable`. A moved registry tag alone cannot put an unpromoted release on stable hosts.
- Host state (`/var/lib/netnoodle-updater`, root 0700) is not in the shared directory. The server container mounts only `requests/` (read-write) and `status/` (read-only). Paths of executables and staged files are derived from the configuration and the request ID, never read from a file.
- Only the last update can be rolled back (`current.json`), and only while its digest still runs.
- At most 8 pending requests; other files in `requests/` are deleted. After 3 failed recoveries the request ends with "failed, manual action required". Old state, staged downloads, `*.prev` and status files are deleted after the retention time.

**Mode B — updater sidecar (for hosts without systemd, for example a NAS).** A separate container `nn-updater` with the Docker socket, on an internal network, without a published port. It accepts only authenticated requests from the server (shared secret file) and only the same "update to channel/version" request; the image repository and signature rules are in its own configuration. The socket risk stays with this small container, never with the server. Documented as the less secure mode.

**Common rules:** updates only through a channel (no downgrades, section 2a); the kill switch and open orders are kept (actors drain); the web interface shows who started the update.

## 4. Agent and actor update (self-update, controlled by the server)

> **Implemented for `nn-agent` (D-076).** Deviations from the plan below: the upstream signature is an offline Ed25519 release key (`SHA256SUMS.ed25519`, key built into the agent), not Sigstore, because the agent cannot verify Sigstore bundles without a large dependency. The root updater (`nn-agent self-update tick`) also downloads and checks the files itself (from the server's cache, `/v1/agent/update/files/…`), so there is no staging directory that the unprivileged agent could write. The local server signature is an ECDSA signature of the offer statement with the server's TLS key, which the agent pins. "Healthy" is the first report of the new version after the swap (set by the server); `*.prev` is kept until the next update. The updater waits for health in the same run, with the old code still in memory; a new binary that cannot even start the updater is not rolled back automatically (`nn-agent.prev self-update rollback`). Actors (Go) are not covered yet.

Signatures: each binary has two signatures — the upstream release signature (CI, Sigstore or an offline release key) and the signature of the local server at download time. A peer installs only a binary that has both. A compromised server can thus not distribute its own code.

States in `/var/lib/<program>/update-state.json`:

```
idle → downloading → staged → swapped → healthy → idle
                 ↘ failed ↙        ↘ rolled-back ↗
```

1. **Downloading:** the peer checks the free disk space (at least 3 × the binary size), downloads to `staging/`, and checks size, SHA-256 and both signatures. Any error: delete `staging/`, state `failed`, report the reason.
2. **Staged → swapped:** a root updater (Linux: oneshot unit started by a systemd path unit; Windows: scheduled task as SYSTEM) checks the signatures again, keeps the current binaries as `*.prev`, puts the new ones in place with an atomic rename, and restarts the services.
3. **Healthy:** the new peer reports to the server within 10 minutes (actors: a successful long poll). Then the updater deletes `*.prev` and `staging/` after the next 3 good reports.
4. **Rollback:** no report within 10 minutes, a crash loop (3 restarts in 5 minutes), or a failed start makes the updater put `*.prev` back and restart. State `rolled-back`, reason sent to the server.
5. **Resume after an interruption:** at each start the updater reads the state file. `downloading`/`staged` → delete staging, `idle`. `swapped` without `healthy` → rollback. Thus no half-finished update stays.
6. **Actors** finish their open orders first (drain) and take no new orders during the swap.
7. **Rollout:** peers with the tag `canary` first. If one of them rolls back, the server stops the rollout and shows the reason.

## 5. Uninstall and cleanup

### 5.1 Agent

`nn-agent uninstall [--purge] [--dry-run]` (root or administrator):

1. Tells the server that the peer leaves (the server disables the token).
2. Stops and disables the services and sockets (agent, serve, helper, helper-containers, updater; Windows: scheduled tasks, firewall rule).
3. Removes the files in the manifest. `--purge` also removes configuration, state, keys, credentials and the user `nn-agent`.
4. Removes the manifest last. A second run finds nothing to do.

### 5.2 Actor

`nn-actor uninstall [--keep-actions] [--purge] [--dry-run]`:

1. Stops taking orders.
2. **Reverts everything it did**, from its journal: unblocks UniFi clients, enables guest network links, removes its nftables table `inet netnoodle`, starts stopped services. `--keep-actions` keeps them (for example while a device is still compromised); the command then lists what stays.
3. Reports the result to the server, then continues as for the agent.

### 5.3 Server side: decommission a peer

"Decommission" on the Peers page:

- disables the token or the pull pairing, deletes its join tokens;
- for an actor: shows its active actions and offers to revert them first (default) or to keep them;
- optional: deletes the devices that only this peer reported (default: keep them as history, marked "no source").

### 5.4 Server

- Export first: `nn-server export` writes the database and the keys to one archive.
- `docker compose down` stops; `docker compose down -v` also deletes the data volume.
- The README lists every place where netnoodle keeps data.

## 5a. Build targets

| Program | Linux x86_64 | Linux aarch64 | Linux armv7 | Windows x86_64 | Windows ARM64 |
|---|---|---|---|---|---|
| `nn-agent`, `nn-agent-helper` (Rust; helper Linux only) | yes (musl, static) | yes (musl, static) | yes (musl, static) | yes | yes |
| `nn-actor` (Go) | yes | yes | yes | yes | yes |
| `nn-scan` (Go) | yes | yes | yes | yes | yes |
| `nn-host-updater` (Go) | yes | yes | yes | — | — |
| `nn-server` (Go) | binary, image amd64 | binary, image arm64 | binary, image arm/v7 | — | — |

The Linux agent is built natively (aarch64 on the GitHub arm64 runner). armv7 (Raspberry Pi 2, 32-bit Raspberry Pi OS) is cross-compiled with Ubuntu's `gcc-arm-linux-gnueabihf`; Rust ships the musl libc for the target.

Windows ARM64 of the Rust agent: the `ring` crate compiles C code and needs clang or the MSVC ARM64 build tools. The release CI builds it natively on a Windows ARM64 runner (or with clang on x86_64). The Go programs cross-compile without extra tools.

## 6. Order of work

State: steps 1, 2 and 4 are done; step 5 is replaced by the install one-liner (onboarding) without the local signature; steps 3 and 6 are open (section 0).


1. Versions everywhere; outdated peers in the web interface.
2. Database backup before migrations, downgrade guard, `restore`, `export`.
3. Install manifests and `uninstall` for agent and actor (with revert of actor actions); decommission on the Peers page.
4. Release workflow with upstream signatures.
5. Agents in the server image, download with local signature, install one-liner.
6. Updater with state machine, rollback, canary rollout, actor drain.
