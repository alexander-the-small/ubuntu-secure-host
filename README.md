# Ubuntu Host Manager

**Production-ready multi-domain web hosting manager for Ubuntu 22.04+**

A single, battle-tested Bash script that turns a fresh Ubuntu server into a secure, multi-tenant hosting platform with:

- **Chrooted SFTP** (OpenSSH `internal-sftp`)
- **Systemd-sandboxed Node.js / Express** apps
- **Nginx** reverse proxy + **Let's Encrypt** SSL
- Hardened SSH, Fail2ban, UFW, log isolation, and comprehensive security auditing

**Version:** v13  
**License:** MIT

---

## What it does

| Feature | Description |
|---------|-------------|
| **Base infrastructure** | Installs & hardens Nginx, Node.js (26.x LTS), Certbot, Fail2ban, UFW, logrotate, rsyslog |
| **SSH lockdown** | Disables root login + password auth, enforces public-key only |
| **SFTP chroot jails** | Creates isolated `ftp*` users with `Match Group sftponly` |
| **Per-domain Node apps** | Systemd units with strong sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, etc.) |
| **Pretty landing pages** | Generates a beautiful pastel + animated starfield / zodiac landing page + custom 404 |
| **SSL** | Automatic Let's Encrypt certificates (with reuse / expand logic) |
| **Full security audit** | Colored report covering tools, SSH config, SFTP isolation, world-writable files, SSL expiry, etc. |
| **Domain registry** | Simple `/etc/hosted-domains/*.conf` records |

All domains run as separate Linux users with strict directory permissions and isolated logs.

---

## Requirements

- Ubuntu 22.04 LTS (or compatible)
- Root / sudo access
- A public IP and DNS A records pointing to the server (for SSL)

---

## Quick Start

```bash
# Download
curl -fsSL -o 01.install.system.sh https://raw.githubusercontent.com/alexander-the-small/ubuntu-host-manager/main/01.install.system.sh
chmod +x 01.install.system.sh

# Run
sudo ./01.install.system.sh
```

The script is interactive:

1. Shows a quick environment check
2. Offers to install base infrastructure (if missing)
3. Lets you create new domains or run a full security audit

---

## Typical workflow

1. **First run** → Install base infrastructure  
   (OpenSSH hardening, Nginx, Node 26, Certbot, Fail2ban, UFW, etc.)

2. **Create a domain**  
   - Enter domain name  
   - Optionally include `www.`  
   - Paste an SSH public key for the SFTP user  
   - Script creates the user, directories, Express app, systemd service, Nginx vhost, and requests SSL

3. **Later** → Re-run the script any time to:
   - Run a full colored security audit
   - Create additional domains
   - Repair / upgrade base infrastructure

---

## Directory layout (per domain)

```
/home/ftp<domain>/
├── SRC/                  # Clean source / originals
├── WWW/
│   ├── public/           # Static assets (SFTP writable)
│   ├── private/api/      # Deployed APIs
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
- World-writable file detection and reporting
- Symlink escape detection inside chroots

---

## Keyboard / Menu options

When base infrastructure is ready:

```
1) Show full colored security & system audit
2) Create a new hosted domain
3) Re-verify / repair base infrastructure
4) Exit
```

---

## Notes

- The script is designed to be **idempotent** where possible (safe to re-run).
- Node.js is installed from NodeSource 26.x (Active LTS).
- Landing page includes a nice animated starfield with zodiac constellations.
- All configuration is stored under `/etc/hosted-domains/` and standard system paths.

---

## Disclaimer

This is a powerful system administration tool. Always:

- Test SSH key access in a second terminal before applying SSH lockdown
- Keep backups of important data
- Review the generated systemd units and Nginx configs

Use at your own risk.

---

## Contributing

Issues and pull requests are welcome. Useful areas:

- Support for more Ubuntu versions
- Additional hardening options
- Better Node app scaffolding
- Podman / Docker alternatives

---

**Made for people who want secure multi-domain hosting without the complexity of full control panels.**
