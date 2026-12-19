# Operations

Storage, releases, updates and data locations.

[← Back to the README](../../README.md)

## Releases and channels

Each release `vX.Y.Z` has binaries for Linux (x86_64, aarch64, armv7) and Windows (x86_64, ARM64), and container images on GitHub Container Registry (`ghcr.io/julianstremel/netnoodle-server`, `-scan`, `-actor`, for amd64, arm64 and arm/v7).

| Image tag | Meaning |
|---|---|
| `vX.Y.Z`, `vX.Y` | One release (`vX.Y` follows its newest patch) |
| `latest` | The newest release |
| `stable` | The newest release that was promoted after a waiting time without problems |

Verify a download before you use it. Use cosign 3 (cosign 2.4 or later needs the option `--new-bundle-format` for `verify-blob`). The host updater also needs cosign 3 in binary mode.

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json   --certificate-identity-regexp 'https://github.com/JulianStremel/NetNoodle/'   --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
cosign verify ghcr.io/julianstremel/netnoodle-server:stable   --certificate-identity-regexp 'https://github.com/JulianStremel/NetNoodle/'   --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Update

### Procedure: update the server in Docker by hand

1. Make a backup of the volume:

   ```sh
   docker run --rm -v netnoodle_server-data:/data:ro -v "$PWD":/b alpine tar czf /b/server-data-$(date +%Y%m%d%H%M).tgz -C /data .
   ```

   The volume name starts with the name of the Compose project (the directory name, here `netnoodle`). `docker volume ls` shows it.

2. If `.env` sets `NN_SERVER_IMAGE` to a release tag (for example `...:v0.1.0`), change the tag to the new release. With a channel tag (`stable`, `latest`), do not change it.
3. Get the image and recreate the server:

   ```sh
   docker compose pull server && docker compose up -d server
   ```

4. Make sure that the log has the line `listening` and no `level=ERROR`: `docker compose logs --since 5m server`.
5. Update the agents and actors (refer to the next procedure). The **Peers** page marks peers that are too old.

Use `sudo` only if your user cannot use Docker. `sudo` does not keep exported variables, thus set `NN_SERVER_IMAGE` in `.env`, not with `export`.

To run a server that you built from source, build the image (`docker build --target server -t netnoodle-server:<tag> .`), set `NN_SERVER_IMAGE=netnoodle-server:<tag>` in `.env`, and do step 3 without `pull`.

### Procedure: update an agent on Linux

v0.1.0 has no self-update for agents. Do one of these:

- **Install again:** On **Peers**, use **Add peer** with the same name and run the command. The script finds the install and asks you to type `repair`. It removes the install and installs the new release. The device enrolls again: disable the old peer on the **Peers** page if it stays.
- **Replace the program (one-command install):** the configuration and the credentials stay.

  ```sh
  v=v0.1.0; a=x86_64; name=<name>    # a: x86_64, aarch64 or armv7
  u=https://github.com/JulianStremel/NetNoodle/releases/download/$v
  curl -fsSLO $u/nn-agent_${v}_linux_$a.tar.gz && curl -fsSLO $u/SHA256SUMS
  sha256sum --check --ignore-missing SHA256SUMS
  tar xzf nn-agent_${v}_linux_$a.tar.gz
  b=/var/lib/nn-install/$name/nn-agent
  sudo cp -p $b $b.bak
  sudo install -o root -g "$(stat -c %G $b)" -m 0750 nn-agent_${v}_linux_$a/nn-agent $b
  sudo systemctl restart nn-$name.service
  journalctl -u nn-$name.service -n 5    # expect "report sent"
  ```

  Verify `SHA256SUMS` with cosign first (refer to [Releases and channels](#releases-and-channels)).

### Update from the web interface (host updater)

The server never gets the Docker socket. A small program on the host, `nn-host-updater`, does the update when the server asks for it (refer to [docs/design/lifecycle.md](../design/lifecycle.md), section 3a). It takes images only from the repository in its own configuration, checks the signature, refuses downgrades, makes a database backup, starts the new version, checks it, and goes back to the old version if something fails.

1. Install the program and its directories (Linux with Docker Compose v2 and cosign):

   ```sh
   go build -trimpath -o bin/nn-host-updater ./cmd/nn-host-updater
   sudo install -m 0755 bin/nn-host-updater /usr/local/sbin/nn-host-updater
   sudo install -d -m 0755 /etc/nn-host-updater /var/lib/netnoodle/updater /var/lib/netnoodle/updater/status
   sudo install -d -o 65532 -g 65532 -m 0750 /var/lib/netnoodle/updater/requests
   sudo install -m 0600 deploy/nn-host-updater.example.json /etc/nn-host-updater/config.json
   sudoedit /etc/nn-host-updater/config.json   # compose file, image repository, cosign trust, server fingerprint
   ```

   The updater keeps its private state in `/var/lib/netnoodle-updater` (`state_dir`, root, mode 0700). systemd makes this directory. It must not be in the shared directory: the server container must not see it. On the `stable` channel, the image must also have the signature of the promote workflow (`promote_identity_regexp`). The updater uses only the channel of its own configuration, and it gets the installed version from Docker or from the binary, not from the server. It keeps at most 8 requests and deletes other files in `requests/`. After 3 failed recoveries, it stops and the System page shows "manual action required".

2. Turn on updates in the server configuration and recreate the server with `compose.yaml` (it mounts the shared directory):

   ```json
   { "update": { "enabled": true, "shared_dir": "/var/lib/netnoodle/updater", "channel": "stable", "auto": false, "window": "Sun 03:00-05:00" } }
   ```

3. Install and start the units:

   ```sh
   sudo install -m 0644 deploy/nn-host-updater.path deploy/nn-host-updater.service      deploy/nn-host-updater-check.service deploy/nn-host-updater-check.timer /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo nn-host-updater check
   sudo systemctl enable --now nn-host-updater.path nn-host-updater-check.timer
   ```

The **System** page then shows the version, the channel, an available update, **Update now** (your password is asked again), **Schedule for window**, the history of each step, and **Roll back** for the last update (7 days). The sidebar shows "Update available".

## Backup, restore and export

- Before the server changes the database schema (after an update), it copies the database to `data_dir/backups/` and keeps the last 3 copies. If there is not sufficient free disk space (2 × the database), the server does not start and does not change the schema.
- A database that is newer than the program (after a downgrade) is refused.
- Restore a copy (the server must be stopped; it holds `data_dir/nn-server.lock` while it runs):

  ```sh
  nn-server restore --latest        # or: --file data/backups/<name>.db
  ```

  In Docker: `docker compose stop server && docker compose run --rm server restore --latest; docker compose start server`.

  The current database is kept in `backups/` as `pre-restore-…`.
- Export the database and the keys before you move or remove the server: `nn-server export --out netnoodle-export.tar.gz`. The archive does not contain configuration files with secrets (token files). It contains the private keys: keep it safe. In Docker: `docker compose exec server nn-server export --out /var/lib/netnoodle/data/export.tar.gz`, then `docker compose cp server:/var/lib/netnoodle/data/export.tar.gz .`, then remove the copy from the volume.
- `nn-server version` shows the version (in Docker: `docker compose exec server nn-server version`). The **Peers** page shows the version of each peer and marks peers that are too old; an actor that is too old gets no new orders (reverts still work).

## Where netnoodle keeps data

| Part | Place |
|---|---|
| Server | The data directory (`data_dir`, in Docker the volume `server-data`): database, `tls/` (certificates), `keys/` (order signing key), `backups/` |
| Agent (Linux) | Manual install: `/etc/nn-agent/` (configuration), `/var/lib/nn-agent/` (credentials, pull state). One-command install: `/var/lib/nn-install/<name>/` (program, configuration, credentials), unit `nn-<name>.service` |
| Agent (Windows) | Manual install: `C:\ProgramData\netnoodle\agent\`. One-command install: `C:\ProgramData\netnoodle\install\` (state) and `C:\Program Files\netnoodle\` (programs) |
| Actor | Its credentials file, nonce file, journal and result outbox (paths in its configuration) |
| Scanner | Its credentials file and the `/var/lib/nn-scan` volume |

## Storage

The server keeps all data in one storage backend. The default is SQLite in the data directory (`netnoodle.db`); you do not have to configure it. To set it explicitly:

```json
{ "store": { "type": "sqlite", "settings": { "path": "netnoodle.db" } } }
```

The backend is a plug-in (`internal/store`, registry `store.Register`). A new backend (for example PostgreSQL) must pass the contract test suite in `internal/store/storetest`. The suite checks the guarantees that the safety of netnoodle depends on: one open proposal for each device, vulnerability and action; an approval only from the state "pending"; one order for each proposal; results only from the owning actor; single-use join tokens and pairing codes. Concurrent calls are part of the tests.
