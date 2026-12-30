# Ubuntu Host Manager

**Production-ready multi-domain web hosting manager for Ubuntu 22.04+**

A set of battle-tested Bash scripts that turn a fresh Ubuntu server into a secure, multi-tenant hosting platform with:

- **Chrooted SFTP** (OpenSSH `internal-sftp`)
- **Systemd-sandboxed Node.js / Express** apps
- **Nginx** reverse proxy + **Let's Encrypt** SSL
- Hardened SSH, Fail2ban, UFW, log isolation
- Comprehensive **read-only security audit**

**Version:** v13  
**License:** MIT

---

## Scripts included

| Script | Purpose |
|--------|---------|
| `01.install.system.sh` | Main installer & domain provisioner |
| `03.audit.system.sh` | Read-only security audit (SSH, SFTP, Nginx, Certbot, Fail2ban, permissions, etc.) |

---

## What it does

### 01.install.system.sh

| Feature | Description |
|---------|-------------|
| **Base infrastructure** | Installs & hardens Nginx, Node.js (26.x LTS), Certbot, Fail2ban, UFW, logrotate, rsyslog |
| **SSH lockdown** | Disables root login + password auth, enforces public-key only |
| **SFTP chroot jails** | Creates isolated `ftp*` users with `Match Group sftponly` |
| **Per-domain Node apps** | Systemd units with strong sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, etc.) |
| **Pretty landing pages** | Generates a beautiful pastel + animated starfield / zodiac landing page + custom 404 |
| **SSL** | Automatic Let's Encrypt certificates (with reuse / expand logic) |
| **Domain registry** | Simple `/etc/hosted-domains/*.conf` records |

### 03.audit.system.sh

A **read-only** security auditor that checks:

- SSH / SFTP configuration and effective settings (`sshd -T`)
- ChrootDirectory ownership and permissions
- Authorized keys and private key permissions
- Nginx security directives (server_tokens, autoindex, TLS protocols, security headers)
- Certbot certificates and private key permissions
- Fail2ban status and jails
- World-writable files/directories under scan roots
- Per-site SRC → WWW/private deployment boundary
- Firewall (UFW) and listening ports
- Available package updates

It produces a colored terminal report **and** a plain-text report file with timestamp.

**This script never changes configuration, users, permissions or services.**

---

## Requirements

- Ubuntu 22.04 LTS (or compatible)
- Root / sudo access
- A public IP and DNS A records pointing to the server (for SSL)

---

## Quick Start

### 1. Install / manage domains

```bash
sudo bash 01.install.system.sh
```

The script is interactive:

1. Shows a quick environment check
2. Offers to install base infrastructure (if missing)
3. Lets you create new domains or run a full security audit (from the installer menu)

### 2. Run a dedicated security audit

```bash
# Basic run (saves report in current directory)
sudo bash 03.audit.system.sh

# Custom scan roots
sudo SCAN_ROOTS="/var/www /home /srv/sftp" bash 03.audit.system.sh

# Optional: also check a specific deployment script
sudo DEPLOY_SCRIPT_PATH="/path/to/your/deploy.sh" bash 03.audit.system.sh
```

---

## Typical workflow

1. **First run** → `01.install.system.sh` → Install base infrastructure  
2. **Create domains** → same script, option 2  
3. **Audit regularly** → `03.audit.system.sh`  
4. **Repair / upgrade** → re-run `01.install.system.sh` option 3

---

## Directory layout (per domain)

```
/home/ftp<domain>/
├── SRC/                  # Clean source / originals (FTP-writable staging)
├── WWW/
│   ├── public/           # Static assets
│   ├── private/api/      # Deployed APIs (should NOT be FTP-writable)
│   ├── server.js
│   └── package.json
├── DATA/                 # Read-write data directory
└── LOG/
    ├── nginx/
    ├── node/
    └── ftp/
```

The home directory itself is owned by `root:root` (required for OpenSSH ChrootDirectory).

---

## Security highlights

- Password authentication disabled globally
- Root SSH login disabled
- SFTP users forced into `internal-sftp` + chroot
- Node processes run under dedicated users with strong systemd sandboxing
- Per-domain log isolation + rsyslog + logrotate
- Fail2ban jails for SSH + Nginx
- UFW default-deny with only 22/80/443 open
- World-writable file detection
- SRC vs WWW/private deployment boundary checks
- Symlink escape detection inside chroots

---

## Notes

- Both scripts are designed to be as **idempotent / safe** as possible.
- The audit script is strictly **read-only**.
- Node.js is installed from NodeSource 26.x (Active LTS).
- Landing page includes an animated starfield with zodiac constellations.
- All configuration is stored under `/etc/hosted-domains/` and standard system paths.

---

## Disclaimer

These are powerful system administration tools. Always:

- Test SSH key access in a second terminal before applying SSH lockdown
- Keep backups of important data
- Review generated systemd units and Nginx configs
- Treat audit findings as indicators, not automatic proof of compromise

Use at your own risk.


## What I would fix first

- Make the npm install step safer (ignore-scripts or install as a different user then harden).
- Document clearly that the SFTP user and the Node process share the same UID — any code the SFTP user can get executed is effectively running as that user.
- Optionally tighten the authorized_keys file mode to 0600/0640.

---

## Contributing

Issues and pull requests are welcome.

---

**Made for people who want secure multi-domain hosting without the complexity of full control panels.**
