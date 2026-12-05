# SSH Sentinel

A simple SSH honeypot with its own dashboard. Two containers, local JSONL events, and SQLite. No external database or cloud services. Python 3.15.2 on Debian 13 slim; images target Linux AMD64 and ARM64. The multiarch base image is also pinned by its SHA256 digest.

The sensor records accepted TCP connections, SSH handshakes/banners, password authentication, commands, and session duration. It deliberately accepts any nonempty username with any password (including an empty password) into a **simulated** shell. It never executes commands or downloads files. It cannot see incomplete SYN scans; a disconnected connection is not automatically evidence of an attack.

**As explicitly requested, connecting clients' passwords are stored in plaintext**, displayed to authenticated operators, and included in exports. The administrator password is stored only as a salted scrypt hash. To disable password capture, set `LOG_PASSWORDS=false`; this does not remove existing records.

## Requirements

- Linux AMD64 or ARM64, for example a Raspberry Pi running 64-bit Raspberry Pi OS/Debian.
- Docker Engine with Compose v2. Start with 1 GB RAM and 1 GB free disk space; configured container memory limits are 192 + 256 MB.
- Root access to configure the target host's firewall. An isolated VM/VLAN or dedicated host is appropriate for an internet-facing honeypot.

If Docker is not installed, follow the official instructions for [Debian](https://docs.docker.com/engine/install/debian/) or [Ubuntu](https://docs.docker.com/engine/install/ubuntu/). For Raspberry Pi, use an ARM64 OS and the instructions for its base distribution. Check `docker version` and `docker compose version`. Membership in the `docker` group effectively grants root privileges.

## Quick start

From the project root, with no `.env` file required:

```bash
docker compose up -d --build
docker compose exec web python -m app.web.cli create-admin admin
```

Compose supplies all defaults automatically. You can add `--wait` to the first command to wait for healthy services. `.env.example` is an optional reference for configuration overrides; copying it is not a startup prerequisite.

Enter your own password with at least 12 characters. Open the [dashboard](http://127.0.0.1:8080). Before an account is created, only the setup page is shown; there are no default credentials. The same CLI command changes the account/password and invalidates all logins. An operator session lasts eight hours. Five failed attempts from one IP trigger a five-minute block.

On a remote server, use the existing **administrative SSH server** on a different port from the honeypot:

```bash
ssh -L 8080:127.0.0.1:8080 operator@server
```

The initial configuration binds **both ports to localhost only**. Test the honeypot:

```bash
ssh -p 2222 root@127.0.0.1
# Any password; then: whoami, uname -a, cat /etc/passwd, exit
```

If the client only tries keys, add `-o PreferredAuthentications=password -o PubkeyAuthentication=no`. Events appear in the dashboard within approximately five seconds. Statistics and charts refresh every ten seconds. Times are in UTC. The 24-hour range includes the current hour and 23 preceding hourly buckets; 7/30-day ranges use calendar days, including today.

## Public TCP 2222 on Windows

For an explicit public TCP 2222 deployment on Windows/Docker Desktop, follow [the Windows guide](docs/windows-public.md). Its guarded startup helper applies sensor-specific VM firewall rules and starts a native Windows Python proxy on `0.0.0.0:2222` to preserve real client IPs. The Docker backend binds only to `127.0.0.1:2223`, and the dashboard stays private. This profile needs a Windows Python environment and must be started again after Docker Desktop restarts. A separate administrator command enables the named Windows inbound rule. This profile also needs no `.env` file.

## Dashboard

- Counts of TCP connections, password attempts, unique IPs, and simulated shells.
- Separate count of connections closed without login; time ranges of 24 hours, 7 days, and 30 days.
- Top IPs, usernames, and commands; paginated session history with one row per SSH connection, outcome and activity counts. IP, username and event-type filters select whole sessions, even when matching values occur in different events.
- Open a session for its outcome, whole-session counts and chronological command list. Long input wraps in keyboard-focusable scroll areas. Authentication attempts and captured passwords, virtual forwarding and the complete technical timeline are in expandable sections. The page shows the latest 1,000 retained events and explicitly marks truncation; summary counts and session JSON/CSV exports cover the whole retained session. A missing disconnect is shown explicitly. Disclosure controls organize the view; captured credentials remain sensitive authenticated page content.
- **Commands CSV** and **Commands JSON** in session history export every retained command across all sessions, independently of the history filters and pagination. JSON preserves the original command text; CSV neutralizes formula prefixes. Events already removed by retention cannot be exported.
- JSON/CSV exports respect the selected filters, require authentication, and stream data. CSV neutralizes inputs that could be interpreted as formulas.
- In Sessions, **More than N commands** selects sessions with strictly more than N retained command events (for example, `0` requires at least one command). Leave it blank for any count. It combines with the other session filters and stays active while paging; command export buttons still export all retained commands.
- All frontend libraries are local in `static/vendor`, with no CDN, third-party fonts, or telemetry.

## Country flags and ASN

Session details include **Other activity from this IP**: counts of other sessions, sign-in attempts, commands and virtual tunnel requests, a time diagram, and links to the ten most recent related sessions. The selected session is excluded from all these counts. Switch between 24 hourly UTC buckets, seven daily buckets or thirty daily buckets; periods include the current UTC hour/day. Related sessions are distinct session IDs with any retained activity in the range, including partial sessions whose connection event is missing. Per-session counts in the related list cover only that range. The diagram includes recorded connections as a separate series, which can differ from the session count. **View chart data** provides an accessible table without relying on the canvas.

On the dashboard, **Returning sources** counts IPs with at least two recorded connection events in the selected range. **Connections after the first per IP** is the sum of each IP's connection count minus one; it is not a count of failed logins. **Authentication outcomes** separates accepted, rejected and unrecorded attempt results; acceptance reflects the simulated honeypot's policy. The activity chart also includes commands and virtual tunnel requests, and its legend can toggle individual series. These reports describe retained observations: a source IP may represent multiple clients, and pruned events are unavailable.

Open **Reports** for three on-demand analyses, with the same UTC periods and an optional exact source-IP filter. The session source-context link opens this page scoped to its IP; this analysis includes all sessions in scope, including the selected session if it has activity in the range.

- **Post-login behavior** assigns each session to no commands/tunnels, commands only, forwarding only, or both. Accepted authentication or retained shell/tunnel activity supplies login evidence; sessions without that evidence are counted separately. Categories reflect observations in the time range and may describe partial sessions, not their complete lifetime.
- **Forwarding targets** counts virtual `forward_open` requests by the exact recorded host/port, including a separate missing/invalid-metadata count. It never contacts or resolves a target and does not infer a real destination service from its port.
- **Repeated command sequences** groups identical ordered input after replacing only `check_<32 hex digits>` markers with `check_<id>`. All other text and arguments stay significant. It considers 2–512 retained text commands per session in the range; longer sequences are excluded in full. Results show at most ten patterns, distinct observed source-IP counts, bounded normalized previews and an example session with the original input. Matching input suggests similar tooling, not a confirmed shared operator. Equal timestamps use first-import order, also used by the session detail.

The first start after this upgrade performs an atomic version-2 backfill of compact event/family/target mappings in 64-row batches. Back up the DB first, allow migration time and leave free space for the new tables, indexes and WAL; their size counts against the main-file limit. Retention and event updates maintain these mappings transactionally. Restore the pre-upgrade backup before running an older image whose connections lack the new trigger functions. Report computation is on demand rather than part of ten-second auto-refresh. See the [verification report](docs/audit/2026-12-05-behavior-reports.md).

Source reports use a covering `(ip, session_id, ts, kind)` index, added automatically on startup. It requires additional main-database space and one-time index construction for existing history. Grouped source reports and recent-session selection do not sort captured command/password text; only ten related rows are retained in application memory. A local synthetic 50,000-event test returned exact counts for 9,999 other sessions in about 42 ms with a 16 MiB scratch filesystem; the source index used about 5.2 MiB. This is a development measurement, not a Raspberry Pi latency guarantee.

The dashboard enriches source IPs locally with country flags, country names, AS numbers and network organizations in the top-IP ranking, session history and session detail. Both IPv4 and IPv6 are supported. Existing events are enriched when viewed; their stored IPs and raw JSON/CSV exports remain unchanged.

Published web images include DB-IP Lite country/ASN snapshots and local flag-icons SVGs. No API key, `.env`, extra container or runtime GeoIP request is needed. Private/reserved addresses are labelled **Local / reserved**; unknown country and ASN values are shown independently. Approximate GeoIP identifies an IP/network location, not a person's identity or physical location; VPNs, hosting networks and database errors affect accuracy.

The footer shows the snapshot month and credits [DB-IP](https://db-ip.com). Country and ASN data use [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); flag-icons assets are MIT-licensed with their license and SHA512-verified manifest in `static/flags/`. Builds download only the public bulk datasets, never captured IP addresses. There is no automatic runtime download. To receive refreshed data, pull a web image built with a newer snapshot and recreate only the web service.

For local development without the compiled snapshot, the application stays usable and displays **GeoIP unavailable**. Build the asset explicitly if needed:

```bash
python scripts/build_geoip.py --output geoip.sqlite
```

Maintainers update `geoip-sources.json` with the release, official download URLs and independently checked SHA256 values before rebuilding the web image. The builder rejects checksum mismatches, oversized input, invalid or overlapping ranges. Refresh the pinned local flags using `python scripts/update_flags.py`. Generated databases and source archives are not committed. Advanced deployments may set `SENTINEL_GEOIP_PATH` to a read-only compiled snapshot; the default is the web image's `/opt/sentinel/geoip.sqlite`.

## Country activity map

The dashboard includes a local world map highlighting countries of observed SSH connections. It follows the selected 24-hour/7-day/30-day window and refreshes every ten seconds with the overview. All in-window `connection` events are counted, not only the top ten IPs and not each authentication/command event. Brighter shading indicates more accepted connections on a relative logarithmic scale; country tooltips and the text list show exact counts.

The country list preserves totals for small territories omitted from the simplified map. Unknown, unavailable and local/reserved IP locations are shown separately. These are approximate source-country counts, not proof of an attacker's nationality, identity or physical location. A connection alone does not establish malicious activity.

Map paths are generated from SHA256-pinned [Natural Earth](https://www.naturalearthdata.com/) 5.1.2 public-domain country boundaries at 1:110m scale. The SVG is rendered locally with no tile server, map API, JavaScript map library or external IP lookup. Source/license/checksum metadata is in `static/map/`; maintainers can regenerate the asset with `python scripts/update_world_map.py`. The chart's existing statistics API and raw exports remain unchanged.

## Configuration

No configuration file is required. Override defaults with shell environment variables (the examples below use Bash), an optional `.env` file based on `.env.example`, or an optional Compose override file. Recreate the affected containers to apply changes, for example:

```bash
LOG_PASSWORDS=false docker compose up -d --force-recreate sensor
```

A command-scoped shell override applies only to that invocation. Supply it again on future recreations or updates, export it in the shell used for Compose, or persist the setting in an optional `.env`/Compose override. An override file must configure the corresponding published port or container environment setting; `.env` uses the variable names below.

| Variable | Default | Meaning |
|---|---|---|
| `SSH_BIND` | `127.0.0.1` | Change to `0.0.0.0` for a public sensor only after verifying isolation |
| `SSH_PORT` | `2222` | Host honeypot port; must not conflict with server administration |
| `WEB_BIND` | `127.0.0.1` | Dashboard stays local |
| `WEB_PORT` | `8080` | Host HTTP port |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated allowed HTTP hostnames/IPs without ports |
| `COOKIE_SECURE` | `false` | Set to `true` only when accessing through HTTPS |
| `LOG_PASSWORDS` | `true` | Capture SSH clients' passwords |
| `RETENTION_DAYS` | `30` | Retention for imported events and JSONL |
| `MAX_CONNECTIONS` | `64` | Maximum number of concurrently accepted SSH connections |
| `SESSION_SECONDS` | `300` | Absolute TCP/SSH session duration, including authentication |
| `MAX_COMMANDS` | `200` | Commands per connection |
| `SPOOL_BYTES` | `268435456` | Maximum JSONL spool size, 256 MiB by default |
| `MAX_DB_EVENTS` | `100000` | Maximum SQLite event count, configurable up to 4,194,304; older events are removed even before retention expires |
| `MAX_EVENT_STORAGE_BYTES` | `67108864` | Maximum sum of JSON data plus a conservative 1024-byte allowance per event; configurable up to 4 GiB |
| `MAX_DB_BYTES` | `268435456` | Safety limit for the main SQLite file, configurable up to 8 GiB; must be at least twice the event budget |
| `MAX_SPOOL_FILES` | `4096` | Maximum entries when scanning the spool directory; exceeding this pauses import |
| `SENSOR_SUBNET` | `172.30.222.0/24` | Dedicated IPv4 sensor network; must match the firewall |
| `WEB_SUBNET` | `172.30.223.0/24` | Separate dashboard bridge network |

For a **4 GiB accounted event-data budget**, set all three limits together in the existing web service. Keep the other environment variables and volume mounts unchanged:

```yaml
environment:
  SENTINEL_MAX_DB_EVENTS: "4194304"
  SENTINEL_MAX_EVENT_STORAGE_BYTES: "4294967296"
  SENTINEL_MAX_DB_BYTES: "8589934592"
```

The 8 GiB main-file ceiling preserves the required two-times headroom for SQLite pages/indexes; it does not preallocate an 8 GiB file or reserve that much RAM. The event-count ceiling above cannot prune before the 4 GiB data budget because every stored event is charged at least 1024 bytes. Smaller event-count limits still prune independently. Age retention also applies independently: set `SENTINEL_RETENTION_DAYS` on both services to the desired maximum age. WAL, the JSONL spool, temporary files and backups require additional disk space outside the main-file ceiling. Defaults remain unchanged, and increasing limits does not restore previously pruned events automatically. Deploy a web image containing these expanded limits before applying the values; older images reject them.

Additional limits: 20 seconds for authentication, at most five rejected authentication attempts, one SSH session channel over the entire connection, 4096 characters per line, total input of 1 MiB and output of 64 KiB per session, 64 KiB per event, and file rotation at approximately 4 MiB or on a UTC date change. Longer fields are truncated. Public keys are rejected, but attempts/fingerprints are recorded. SCP, SFTP, agent/X11/Unix forwarding and remote TCP listeners are prohibited. Direct TCP forwarding is simulated by a local capture sink; it never resolves or connects to the requested destination. Unknown commands return a simulated error. Operational Docker logs are limited to 2 × 5 MB per container.

The simulated shell supports `echo OK`, bare `echo` (a newline), and echo-only sequences such as `echo; echo 'check_example_transport_done'`. Quoted text is returned literally; markers are not hardcoded. Sequences are limited to 32 commands and the existing SSH input/output limits still apply. Shell expansion, pipes, redirection and sequences containing other commands are rejected. Captured commands are never executed on the host.

The sensor does not accept client environment variables and allows at most 128 metadata requests per session channel. These requests bypass the regular SSH data window, so they have a separate limit. Exceeding it closes the connection.

Direct TCP forwarding probes are accepted as **virtual tunnels**: `forward_open` records the requested destination and client-claimed origin; `forward_close` records a bounded payload preview, exact base64 sample, byte count, close reason and truncation flag. There are at most 2 simultaneous tunnels and 8 lifetime tunnel opens per SSH connection, with a 32-request admission budget including rejected opens. Each tunnel closes after 10 seconds or 16 KiB of input; only the first 2 KiB are stored. The sample is recorded when the channel closes, not per packet. No HTTP/SMTP/TLS response is fabricated and no bytes are sent to the destination. Session details and exports contain the captured fields; the overview shows "Forwarding simulated" and tunnel counts. Claimed origin fields are untrusted metadata, independent of the observed source IP. Captured samples can contain credentials or other sensitive client data, so protect exports like captured passwords.

SSH compression is completely disabled to prevent packet decompression from bypassing memory limits. The entire transport has a 4 MiB received-network-data limit, including the handshake, global requests, and IGNORE packets. A client that stops reading and fills the output transport buffer above its 64 KiB high watermark is disconnected. Kernel TCP buffers and one current packet add overhead; this watermark is not an absolute limit on all memory used by a connection.

For a LAN dashboard, set a specific address in `WEB_BIND` and `ALLOWED_HOSTS`. Authentication remains mandatory. Use a trusted management network or an HTTPS reverse proxy with `COOKIE_SECURE=true`. `X-Forwarded-*` headers are not trusted by default. The proxy must preserve Host/Origin; configure and test TLS termination and request schemes for your network. Configure HTTP header and request-body receive timeouts on the frontend; Uvicorn's keepalive timeout alone does not limit slow, incomplete requests. The default deployment is intended for loopback access/an administrative SSH tunnel.

## Required isolation before exposing the sensor

**Detailed instructions for the target Linux host:** [Step-by-step firewall setup](docs/firewall.md). Includes persistent rules loaded before Docker, host/LAN/internet tests, post-reboot checks, an iptables alternative, and safe rollback.

A Docker bridge **does not guarantee that LAN or host access is blocked**. The supplied script blocks new outbound IPv4 sensor connections to all destinations while allowing replies on existing inbound connections. Both forwarding rules and host INPUT rules are required. IPv6 is disabled in the Compose networks; sensor DNS points to an unused loopback address because the application does not need it.

On the **Linux Docker host**, while `SSH_BIND` is still local, run:

```bash
sudo sh scripts/firewall.sh 172.30.222.0/24
sudo iptables -nvL DOCKER-USER
sudo iptables -nvL SSENTINEL_FWD
sudo iptables -nvL SSENTINEL_HOST
```

If you change `SENSOR_SUBNET`, pass the same subnet to the script and remove old rules using your firewall manager. The script supports Docker's **iptables backend**, including iptables-nft compatibility; it fails with Docker's native nftables backend when `DOCKER-USER` is unavailable. In that case, create an equivalent policy in your firewall manager before opening the port. Do not run these rules inside the sensor or dashboard. The sensor has no `NET_ADMIN` capability.

Verify actual outbound connections. Replace the targets with **existing, listening** host and LAN services; first verify their availability directly from the host. A test against a closed port does not prove firewall isolation.

```bash
docker compose exec -T sensor python - 172.30.222.1:22 192.168.1.1:80 1.1.1.1:443 < scripts/check-egress.py
```

Every target must be unreachable. Also test the web container's IP and an available LAN service. Then expose the sensor only after isolation passes:

```bash
SSH_BIND=0.0.0.0 docker compose up -d --force-recreate sensor
```

Supply this override again on future container recreations, or persist it in an optional `.env`/Compose override. From another machine, verify that incoming SSH connections to the honeypot still work. Persist the rules using a verified boot/reload procedure (for example, the systemd setup loaded before Docker in the detailed firewall guide) and **repeat verification after host/Docker restarts and network changes**. With iptables-persistent or another firewall manager, also verify rule-loading order and behavior when Docker creates its chains. The application cannot confirm the correctness of another host's firewall.

For native Linux deployments, verify the host firewall on the target Linux machine. Docker Desktop has a separate VM and Windows firewall boundary; use the opt-in [Windows TCP 2222 procedure](docs/windows-public.md) and its live VM isolation checks instead of assuming native Linux systemd rules apply to Windows.

## Router and public port

Only after isolation has been successfully verified, forward your chosen router **TCP** port (for example, 22 or 2222) to the honeypot host's IP and `SSH_PORT=2222`. Do not forward dashboard port 8080. Check that the rule does not target the real administrative SSH server. Port forwarding may not work behind CGNAT. Address IPv6 exposure separately; this project provides an IPv4 sensor network.

## Storage, retention, and updates

Volumes `ssh-sentinel_events`, `ssh-sentinel_sensor-keys`, and `ssh-sentinel_dashboard-data` survive restarts. The dashboard has read-only access to event files. The sensor has neither a database mount nor dashboard credentials.

Import uses UUID deduplication and transactional file positions. Invalid lines are skipped; incomplete lines are completed on the next import. SQLite retention runs during import; JSONL retention runs on writes and every ten seconds. Entire JSONL files are deleted based on their last write; daily rotation limits the difference from the oldest event's age to at most one day. When the quota is reached, the oldest closed spool files are removed even if the dashboard has not imported them yet. A full disk can cause the sensor to drop events and report unhealthy status; this service is not a replacement for a lossless audit system.

SQLite has an event-count quota, a data budget, and a safety limit for the main file. The oldest events are deleted when the budget is exceeded. WAL, index overhead, and backups need additional space; the main-file limit is not a quota for the entire filesystem. Below 64 MiB free space, import pauses and health reports an error. Export reads 100 records at a time and releases its SQLite transaction between batches, so a slow HTTP client does not hold a long-lived WAL snapshot. Concurrent retention may cause an export to omit records deleted in the meantime. Retention does not guarantee forensic erasure from SSDs/backups. Older databases larger than a new limit do not immediately shrink physically; monitor their actual size and free space during recovery or migration.

Dashboard command/username statistics use a normalized label dictionary and hourly counts, maintained in the same transaction as event ingestion, updates and retention. Top lists aggregate compact label IDs rather than sorting every raw command; other counters use indexed ranges. Results still reflect retained events, including retention deletions, and each report reads one database snapshot. Full event payloads remain available for session details and exports. Hashes only narrow dictionary lookups; full values are compared to handle collisions.

On the first start after this upgrade, the web service automatically backfills the statistics tables in bounded batches under one transaction. Back up the database before upgrading and allow extra startup time for a large history. Leave free disk space for the label dictionary, hourly counts, index construction and WAL. The main-file safety limit also covers these derived tables, while the event-data budget continues to count raw events. If migration fails, it rolls back and can retry after the storage problem is resolved. Restore the pre-upgrade backup before running an older image: its database connections do not provide the function required by the new maintenance triggers.

This favors dashboard reads over writes. A synthetic Linux benchmark with 24,000 events reduced observed temporary files from approximately 95 MiB to zero and improved statistics time by about 8–28 times. Inserts were roughly twice as slow. With repeated labels the database grew by less than 1%; with unique long commands it grew from about 61 to 115 MiB. It is not a general database compression feature. See the [dated measurement and verification report](docs/audit/2026-12-05-statistics-performance.md) for the workload and limits.

SQLite still needs temporary disk space for other queries and index construction. The web image and Compose set `SQLITE_TMPDIR=/data` so those files use the private dashboard volume, rather than the 16 MiB `/tmp` tmpfs. Temporary work files need additional free space beyond the configured event/main-database quotas and are removed by SQLite when the operation/connection ends. Do not use memory-only temporary storage as a workaround: it can exceed the web container's memory limit.

If the dashboard reports `sqlite3.OperationalError: database or disk is full` during a SELECT, a full temporary filesystem is one possible cause; the message alone does not establish that the database volume is full. For an existing deployment, add the following under **web.environment** and recreate only the web service (in Portainer, update/redeploy the existing stack without removing its volumes). This also works with older web images:

```yaml
SQLITE_TMPDIR: /data
```

If it still fails, inspect free space and inodes on the filesystem backing `/data`, other container logs, and the effective storage limits. Free unrelated disk space or expand the underlying storage; increasing SQLite quotas does not add physical disk space. Preserve the existing volumes and administrator account.

Before updating, make a backup, obtain the new source version, and run:

```bash
docker compose build --pull
docker compose up -d --wait
docker compose ps
```

Supply any configuration overrides used for the deployment when updating. `docker compose down` preserves data. **`docker compose down -v` deletes data.** Never install damaged or untrusted source code as an update. Dependencies are pinned to exact versions and SHA256 checksums in `requirements.lock`.

## Backup and restore

These commands use Bash on the Linux host. Stopping both services ensures a consistent SQLite and spool backup. Archives contain captured passwords and the private SSH host key; store them with restricted permissions, preferably encrypted.

```bash
docker compose stop
mkdir -p backups
chmod 700 backups
for volume in events sensor-keys dashboard-data; do
  docker run --rm --network none --user 0 --entrypoint python \
    -v "ssh-sentinel_${volume}:/source:ro" -v "$PWD/backups:/backup" \
    ssh-sentinel-web:local -c \
    "import tarfile; t=tarfile.open('/backup/${volume}.tar.gz','w:gz'); t.add('/source',arcname='.'); t.close()"
done
chmod 600 backups/*.tar.gz
docker compose up -d --wait
```

Restore trusted backups of your own into empty volumes (do not merge them with older data):

```bash
docker compose stop
# On a new machine, first create volumes without starting services:
docker compose create
for volume in events sensor-keys dashboard-data; do
  docker run --rm --network none --user 0 --entrypoint python \
    -v "ssh-sentinel_${volume}:/target" -v "$PWD/backups:/backup:ro" \
    ssh-sentinel-web:local -c \
    "import os,tarfile; assert not os.listdir('/target'), 'Target must be empty'; t=tarfile.open('/backup/${volume}.tar.gz'); t.extractall('/target',filter='data'); t.close(); [os.chown(os.path.join(root,name),10001,10001,follow_symlinks=False) for root,dirs,files in os.walk('/target') for name in ['.']+dirs+files]"
done
docker compose up -d --wait
```

If the volumes are not empty, restore into a new project/new volumes or deliberately empty them after making a safe backup. Preserving the host key avoids an unexpected SSH fingerprint change. Include any deployment overrides when recreating services during backup or restore.

## Development and tests

```bash
python3.15 -m venv .venv
. .venv/bin/activate
pip install --require-hashes -r requirements-dev.lock
python -m pytest -q
python -m pip_audit -r requirements.lock -r requirements-bootstrap.lock --require-hashes --disable-pip
docker compose config --quiet
```

Tests create their own temporary directories and SSH ports; they never execute attacker commands. CI tests Python 3.14.10/3.15.2, dependencies, and ARM64/AMD64 builds. Actions are pinned to verified commit SHAs. For a manual ARM64 build: `docker buildx build --platform linux/arm64 -f docker/Dockerfile.sensor .`, and likewise for `Dockerfile.web`. Running ARM64 tests requires an ARM64 host or QEMU; a successful build alone does not prove network behavior.

Update the runtime by rebuilding containers; there is no need to change the host's system Python. `requirements-bootstrap.lock` pins the pip 26.3 installer; Python runtime/test dependencies have their own hash locks. HTMX 2.0.11 and Chart.js 4.6.1 are refreshed with `scripts/update_vendor.py`, which verifies the npm archive's SHA512 checksum and writes file SHA256 checksums to `static/vendor/manifest.json`.

The detailed security audit and unresolved system findings are in the [audit reports](docs/audit/SECURITY-AUDIT-2026-11-07.md). A successful pip audit does not establish the absence of CVEs in Debian packages or vendored build tools.

## GitHub Actions and container publishing

The **Checks and container images** workflow tests the application and dependencies before building both images for `linux/amd64` and `linux/arm64`.

Images are published to GitHub Container Registry:

- `ghcr.io/unlink/ssh-sentinel-sensor`
- `ghcr.io/unlink/ssh-sentinel-web`

Names are derived automatically from the GitHub repository and converted to registry-compatible lowercase names, so forks publish under their own namespace.

| Event | Build | Push to GHCR |
|---|---|---|
| Pull request | Both images after successful tests | Never |
| Push to the repository's default branch | Both images after successful tests | Yes; branch, commit SHA, and `latest` tags |
| Push of a tag starting with `v` | Both images after successful tests | Yes; Git tag and commit SHA; a valid semantic version also gets a version tag such as `1.2.3` |
| Push to another branch | Both images after successful tests | No |
| Manual workflow run | Both images after successful tests | Only when **publish** is checked |

For a manual release, open **Actions → Checks and container images → Run workflow**, select the branch, and check **publish**. Uncheck it for a build-only run. Authentication uses the automatically provided `GITHUB_TOKEN` with job-scoped `packages: write`; no personal access token, Docker Hub secret, or `.env` file is required. Repository/organization policies must permit package publishing.

For a versioned release, push a version tag such as `v1.2.3` after committing the desired source revision. The default-branch `latest` tag is updated only by builds of that branch; publishing an older release tag does not overwrite it. Immutable commit tags use the `sha-<full-commit-sha>` format. Pull requests do not log in to GHCR or push images, including fork PRs.

After a successful publish, the package appears in the repository owner's **Packages** area. New GHCR packages may be private; adjust package visibility if anonymous pulls are required. If a package already exists, grant this repository access in the package's **Manage Actions access** settings. Build output includes the image digest, source labels, provenance and SBOM. Shared build caches are scoped separately for the sensor and web.

Example pull after a default-branch publish (authenticate to GHCR first for private packages):

```bash
docker pull ghcr.io/unlink/ssh-sentinel-sensor:latest
docker pull ghcr.io/unlink/ssh-sentinel-web:latest
```

The default Compose configuration still builds local source. Publishing a package does not deploy or replace running containers automatically. Workflow validation can be run with [actionlint](https://github.com/rhysd/actionlint); actual publishing is verified only after a workflow completes on GitHub.

## AI-assisted development

SSH Sentinel was built with assistance from **ChatGPT AI**, including implementation, documentation, and automated testing. AI-assisted security reviews are recorded in `docs/audit`; they do not replace independent review or verification of the target deployment.

## Troubleshooting

| Problem | Check |
|---|---|
| Container is unhealthy | `docker compose ps`, `docker compose logs --tail=100`; free disk space, volume permissions, and import |
| Dashboard requires an account | Run the `create-admin` CLI; the password is not entered in `.env` |
| HTTP 400 Invalid host | Add the hostname/IP to `ALLOWED_HOSTS` and recreate the container |
| HTTP 403 after login | Refresh the login page, allow cookies, and use consistent hostname/Origin and HTTPS settings |
| HTTP 429 | Wait five minutes after failed attempts |
| SSH inaccessible externally | `SSH_BIND`, port, host firewall, router, CGNAT; verify an internal connection |
| SSH channel refused after the first command | Intentional one-channel-per-connection limit; open a new connection |
| Missing events | Import interval, filters, retention, spool quota, and full disk |
| Permission denied on a volume | New volumes use UID/GID 10001; preserve ownership and permissions on restore |
| Network overlaps VPN/LAN | Change both subnets and the corresponding firewall rules |

Security model and reporting: [SECURITY.md](SECURITY.md). Design and implementation plans are in `docs/superpowers/`.

