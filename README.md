## refunnel

A fast, lightweight DNS sinkhole. Blocks ads, trackers, and malware at the DNS layer, before a single byte of unwanted content reaches your network.

### Features

- **DNS sinkhole:** Blocked A/AAAA queries resolve to `0.0.0.0` / `::`; other blocked query types receive an empty NOERROR response
- **hosts-format blocklists:** Reads the standard `hosts` format used by [StevenBlack/hosts](https://github.com/StevenBlack/hosts); the base list currently contains ~87,000 unique domains
- **LRU answer cache:** Caches up to 10,000 A/AAAA answers (one per domain and record type) in memory, expires them using the upstream TTL, and reports the remaining TTL in cached replies
- **Cloudflare upstream:** Forwards allowed queries to the hardcoded `1.1.1.1:53` resolver with a 2-second timeout
- **Async core:** Built on Tokio; each query is handled in its own task without blocking the receive loop

### How It Works

```
 Client DNS Query
       │
       v
┌──────────────┐    blocked?     ┌───────────────────────┐
│  refunnel    │ ──────────────> │  Sinkhole Response    │
│  (port 53)   │                 │  A: 0.0.0.0 / AAAA :: │
└─────┬────────┘                 └───────────────────────┘
      │ allowed
      v
┌──────────────┐   cache hit?    ┌───────────────────────┐
│  LRU Cache   │ ──────────────> │  Cached Response      │
│ (10k entries)│                 │  (remaining TTL)      │
└─────┬────────┘                 └───────────────────────┘
      │ cache miss
      v
┌──────────────┐                 ┌───────────────────────┐
│  Cloudflare  │ ──────────────> │  Live Response        │
│  1.1.1.1:53  │                 │  (cached for next use)│
└──────────────┘                 └───────────────────────┘
```

The blocklist is loaded from `hosts.txt` once at startup and held entirely in memory as a hash set for average O(1) lookups.

### Building from Source

**Prerequisites:** [Rust toolchain](https://rustup.rs/) (edition 2024 / Rust 1.85+)

```bash
git clone https://github.com/DavidMANZI-093/refunnel-rs.git
cd refunnel-rs
cargo build --release

# Install the binary
sudo cp target/release/refunnel /usr/local/bin/refunnel
```

### Blocklist Setup

`refunnel` reads `hosts.txt` from its working directory at startup. The service definitions below set that directory to `/etc/refunnel`. When running manually, start the binary from the directory that contains `hosts.txt`. The file must exist before the process is started.

#### Create the config directory

```bash
sudo mkdir -p /etc/refunnel
```

#### Download the StevenBlack unified hosts list

The [StevenBlack/hosts](https://github.com/StevenBlack/hosts) project maintains a curated, regularly-updated blocklist aggregated from multiple trusted sources.

**Base list** &mdash; adware + malware (~87,000 unique domains):

```bash
sudo curl -fsS -o /etc/refunnel/hosts.txt \
  https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
```

**Extended variants** &mdash; choose the one that fits your network policy:

| Variant     | Blocks           | Approx. domains | List                                                                                                                                                        |
| ----------- | ---------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Base        | Adware + malware | ~87,000         | [hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts)                                                                                   |
| + Social    | + Social media   | ~92,000         | [alternates/social/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts)                                               |
| + Gambling  | + Gambling sites | ~95,000         | [alternates/gambling/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts)                                           |
| + Porn      | + Adult content  | ~164,000        | [alternates/porn/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts)                                                   |
| + Fake news | + Fake news      | ~90,000         | [alternates/fakenews/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts)                                           |
| Everything  | All of the above | ~177,000        | [alternates/fakenews-gambling-porn-social/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts) |

_Sizes are unique-domain counts from the upstream lists as of December 2026. The lists change over time._

```bash
# Example: base + social media:
sudo curl -fsS -o /etc/refunnel/hosts.txt \
  https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts
```

_The blocklist is loaded **once at startup**. A service restart is required after updating the file._

### Running as a Service

#### systemd (Ubuntu, Debian, Fedora, Arch, and most modern Linux)

##### 1. Create a dedicated service user

Running as a dedicated unprivileged user limits the blast radius if the process is ever compromised. The user is granted only the capability to bind port 53 (nothing else).

```bash
sudo groupadd --system refunnel
sudo useradd --system --gid refunnel --no-create-home --shell /usr/sbin/nologin refunnel
sudo chown root:refunnel /etc/refunnel/hosts.txt
sudo chmod 640 /etc/refunnel/hosts.txt
```

_Skip the `groupadd` / `useradd` commands if the group and user already exist_

##### 2. Create the unit file

Create `/etc/systemd/system/refunnel.service`:

```ini
[Unit]
Description=refunnel DNS Sinkhole
Documentation=https://github.com/DavidMANZI-093/refunnel-rs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=refunnel
Group=refunnel

# hosts.txt is read from the working directory
WorkingDirectory=/etc/refunnel
ExecStart=/usr/local/bin/refunnel

Restart=on-failure
RestartSec=5s

# Grant only the capability required to bind port 53
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# Sandboxing: limits what the process can touch even if compromised
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/etc/refunnel

[Install]
WantedBy=multi-user.target
```

##### 3. Enable and start

```bash
sudo systemctl daemon-reload
sudo systemctl enable refunnel
sudo systemctl start refunnel
sudo systemctl status refunnel
```

#### OpenRC (Alpine Linux, Gentoo, Artix)

_**Note:** On Alpine, `sudo` may not be installed. Use `doas` or run the commands as root._

##### 1. Create the service user

BusyBox `adduser -S` does **not** create a matching group on its own, so create the group explicitly first:

```bash
sudo addgroup -S refunnel
sudo adduser -S -D -H -s /sbin/nologin -G refunnel refunnel
sudo chown root:refunnel /etc/refunnel/hosts.txt
sudo chmod 640 /etc/refunnel/hosts.txt

# OpenRC opens error_log after dropping to this user.
sudo touch /var/log/refunnel.log
sudo chown refunnel:refunnel /var/log/refunnel.log
sudo chmod 640 /var/log/refunnel.log
```

_Skip the `addgroup` / `adduser` commands if the group and user already exist._

##### 2. Create the init script

Create `/etc/init.d/refunnel`:

```sh
#!/sbin/openrc-run

name="refunnel"
description="refunnel DNS Sinkhole"
command="/usr/local/bin/refunnel"
command_user="refunnel:refunnel"
command_background=true
pidfile="/run/${RC_SVCNAME}.pid"
directory="/etc/refunnel"

# Allow the unprivileged service user to bind port 53.
capabilities="^cap_net_bind_service"

# All log output goes to stderr.
error_log="/var/log/refunnel.log"

depend() {
  need net
  after firewall
}
```

##### 3. Enable and start

```bash
sudo chmod +x /etc/init.d/refunnel
sudo rc-update add refunnel default
sudo rc-service refunnel start
```

> **Other init systems (runit, s6, SysV):** The binary is a straightforward long-running process that reads `hosts.txt` from its working directory and writes to stderr. Adapt the above to your init system's service definition format accordingly.

### Logging

`refunnel` uses a small built-in logger rather than a logging framework. Every message is written to stderr, and all levels are always emitted; `debug` and `trace` output can be verbose under load.

#### systemd / journald

```bash
# Live tail
journalctl -u refunnel -f

# Last 100 lines
journalctl -u refunnel -n 100

# Since last boot
journalctl -u refunnel -b

# Filter to blocked domains only
journalctl -u refunnel -f -g "BLOCKED"
```

#### OpenRC

OpenRC services log to the console by default. To persist the output, set `error_log` in `/etc/init.d/refunnel`:

```sh
error_log="/var/log/refunnel.log"
```

The file must stay writable by the `refunnel` user; if you rotate it, recreate it with `refunnel:refunnel` ownership.

Then restart the service and follow the file:

```bash
sudo rc-service refunnel restart
tail -f /var/log/refunnel.log
```

### Updating the Blocklist

The blocklist is loaded once at startup. To apply an updated list:

```bash
# 1. Re-download
sudo curl -fsS -o /etc/refunnel/hosts.txt \
  https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts

# 2. Restart the service
sudo systemctl restart refunnel # systemd
# sudo rc-service refunnel restart  # OpenRC
```

To keep the list fresh automatically, add a cron job or systemd timer:

```bash
# Example cron: update every Sunday at 03:00
sudo crontab -e
# Add:
0 3 * * 0 curl -fsS -o /etc/refunnel/hosts.txt https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts && systemctl restart refunnel
```

### Pointing Devices at refunnel

Once the service is running, direct DNS traffic to it by setting the DNS server to the IP address of the host running `refunnel`. Make sure nothing else (such as `systemd-resolved`) is already listening on port 53.

**Router (recommended):** Set the DNS server in your router's DHCP settings. All devices on the network will use `refunnel` automatically.

**Single host (Linux):**

```bash
# /etc/resolv.conf
nameserver 127.0.0.1
```

**Verify it's working:**

```bash
# Should resolve normally:
dig @127.0.0.1 example.com

# Should return 0.0.0.0 (blocked):
dig @127.0.0.1 doubleclick.net
```

### Limitations

- Listens for DNS over UDP on `0.0.0.0:53` only; TCP and IPv6 transport are not implemented.
- The blocklist is loaded once at startup; changes require a restart.
- Queries whose QTYPE `simple-dns` cannot represent are forwarded to the upstream resolver without blocklist or cache processing.

### License

MIT &mdash; see [LICENSE](LICENSE).
