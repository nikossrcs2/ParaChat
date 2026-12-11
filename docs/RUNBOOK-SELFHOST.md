# Self-Hosting ParaChat

## 1. Build

Linux or Windows with Rust stable:

```bash
cargo build --release
```

Binaries: `target/release/parachat-server`, `target/release/parachat`, and
`target/release/parachat-gui`.

The GUI connects to the ParaChat public relay by default. To launch a local
relay from the checkout for testing, use `scripts/run-gui.ps1 -SelfHosted` on
Windows or `scripts/run-gui.sh --self-hosted` on Linux/macOS.

Normal clients keep only passphrase-encrypted profiles locally, in the platform
application-data directory:

- Windows: `%LOCALAPPDATA%\ParaChat\profiles\*.pc`
- Linux: `$XDG_DATA_HOME/parachat/profiles/*.pc`
- macOS: `~/Library/Application Support/ParaChat/profiles/*.pc`

Set `PARACHAT_DATA_DIR` (or `--data-dir`) to override this. Relay databases and
blobs stay on the relay host, never on normal client machines.

## 2. Configure

Copy `config/server.selfhosted.toml` and edit:

```toml
listen = "127.0.0.1:8080"
data_dir = "data"
pow_difficulty = 16
trust_proxy = true    # nginx on loopback; see below

# Optional explicit paths. Defaults are <data_dir>/parachat.db and
# <data_dir>/blobs.
database_path = "data/parachat.db"
blob_dir = "data/blobs"
```

Storage limits are enforced server-side. A self-hosted relay uses one uniform
limit set (`[limits] tiers_enabled = false`) and has no Standard/Premium split.
Tune `[limits.standard]` to your own disk capacity. Storage tiers exist only on
the public relay, where a new account starts on Standard and Premium is
activated by the relay operator or the relay Admin account:

```bash
parachat-server --config config/server.public.toml \
    set-tier <uid> --tier premium

# Or bootstrap the public relay Admin account (password prompted):
parachat admin setup --relay https://parachatrelay.tail1982df.ts.net
parachat admin set-tier <uid> --tier premium
```

Do not expose the relay without TLS.

## 3. TLS

The relay serves plain HTTP. TLS **must** be terminated by a reverse proxy;
bind ParaChat to `127.0.0.1:8080` so it is not reachable directly.

A complete nginx template lives in `deploy/nginx/parachat.conf`. The two
security-critical lines are:

```nginx
access_log off;                         # request paths are metadata
proxy_set_header X-Real-IP $remote_addr;
```

`X-Real-IP` is what `trust_proxy = true` uses for per-client rate limiting.
Never enable `trust_proxy` when the relay is reachable directly, or clients can
spoof the header and bypass rate limits.

Do not enable a second TLS listener in ParaChat itself: keeping TLS in one
place (the proxy) avoids split configuration and makes certificate renewal a
single operation.

### 3.1 Tailscale Funnel (HTTPS without nginx)

If the relay host is already on a tailnet, Funnel can terminate HTTPS and
forward to the loopback relay:

```bash
sudo cp deploy/tailscale/funnel.sh /usr/local/bin/parachat-funnel
sudo chmod +x /usr/local/bin/parachat-funnel
sudo parachat-funnel 8080
```

The public URL is `https://<machine>.<tailnet>.ts.net/`. Enable HTTPS/MagicDNS
in the Tailscale admin console and grant the `funnel` node attribute in the
tailnet policy first. `deploy/systemd/parachat-funnel.service` runs the script
after the relay on boot.

Funnel forwards `X-Forwarded-For`; keep `trust_proxy = true` only when the
relay is bound to loopback and reachable exclusively through Funnel. Do not
combine Funnel with a second public proxy unless both preserve the client IP
header.

## 4. systemd

```bash
sudo useradd --system --home /var/lib/parachat --shell /usr/sbin/nologin parachat
sudo mkdir -p /var/lib/parachat && sudo chown parachat:parachat /var/lib/parachat
sudo cp target/release/parachat-server /usr/local/bin/
sudo cp deploy/systemd/parachat-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now parachat-server
```

The unit uses `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, a
read-only root and an unprivileged user. Install the config at
`/etc/parachat/server.toml` with `data_dir = "/var/lib/parachat"`.

## 5. Docker

`deploy/Dockerfile` builds both binaries into a minimal runtime image and runs
the relay as an unprivileged user. `deploy/docker-compose.yml` adds nginx with
TLS termination:

```bash
mkdir -p deploy/certs
# Put fullchain.pem and privkey.pem under deploy/certs/live/<host>/.
docker compose -f deploy/docker-compose.yml up -d --build
```

The relay is not published to the host; only nginx exposes ports 80/443.

## 6. Backups

Only ciphertext and metadata are on disk. Back up the configured database
(`data/parachat.db` by default) and `data/blobs/` together; a restore missing
blobs is harmless (recipients simply lose undelivered ciphertext). Never add a
plaintext export tool.

## 7. Operations

- Retention sweep runs every 30 s.
- Registration and deposit are proof-of-work gated; raise `pow_difficulty` if
  abused.
- Logs are structured JSON. Client IP logging is **off** by default.
- There is no admin endpoint that can read message bodies, attachments or
  recovery blobs. Operator access is filesystem access, and it yields
  ciphertext only.
- Tier changes can be made locally with `set-tier`, or through the relay Admin
  account (`/v1/admin/*`). The Admin password is prompted on first setup and
  stored as an Argon2id hash; sessions are 12-hour random bearer tokens stored
  hashed. The Admin account cannot read user data.
- Back up `data/parachat.db` and `data/blobs/`. Attachment ciphertext lives in
  `data/attachments/`; include it in the same backup. Expired attachments are
  removed by the retention sweeper on the same schedule as messages.

## 8. 3-device test

On each machine:

```bash
export PARACHAT_PASSPHRASE='...'
parachat --profile <name> init --server https://relay.example.org
parachat --profile <name> whoami          # share this UID
```

Verify in person (same room), then chat. See `docs/ARCHITECTURE.md` §4.2.

## 9. Upgrades

Bundle/format version is `1`. The client refuses unknown versions rather than
guessing. Back up before upgrading; state files are forward-only.
