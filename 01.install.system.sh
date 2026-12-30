#!/usr/bin/env bash
# ==============================================================================
# 01.install.system.sh (formerly ubuntu-host-manager)
# Ubuntu 22.04 Multi-Domain Web, SFTP & Security Manager (Option 1 Architecture)
# Unified OpenSSH internal-sftp Chroot + systemd-Sandboxed Node/Express + Nginx/Certbot
# Version: v13
# ==============================================================================
set -uo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"

SCRIPT_NAME="01.install.system.sh"
SCRIPT_VERSION="v13"

# --- Colors & Formatting ---
if [[ -t 1 ]]; then
  RED='\033[0;31m'
  GREEN='\033[0;32m'
  YELLOW='\033[1;33m'
  BLUE='\033[0;34m'
  CYAN='\033[0;36m'
  MAGENTA='\033[0;35m'
  BOLD='\033[1m'
  DIM='\033[2m'
  NC='\033[0m'
else
  RED='' GREEN='' YELLOW='' BLUE='' CYAN='' MAGENTA='' BOLD='' DIM='' NC=''
fi

ok()     { echo -e "  ${GREEN}[OK]${NC}    $*"; }
warn()   { echo -e "  ${YELLOW}[WARN]${NC}  $*"; }
err()    { echo -e "  ${RED}[FAIL]${NC}  $*"; }
info()   { echo -e "  ${CYAN}[INFO]${NC}  $*"; }
header() { echo -e "\n${BOLD}${BLUE}=== $* ===${NC}"; }

REGISTRY_DIR="/etc/hosted-domains"
AUTH_KEYS_DIR="/etc/ssh/authorized_keys"
SFTP_GROUP="sftponly"
BASE_NODE_PORT=3001

# --- Root / Sudo Escalation ---
require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo -e "${YELLOW}Root privileges required. Re-running with sudo...${NC}"
    exec sudo -E bash "$0" "$@"
  fi
}

# --- Utility Helpers ---
has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

count_active_keys() {
  local f="$1"
  [[ -f "$f" ]] || { echo 0; return; }
  awk '!/^[[:space:]]*$/ && !/^[[:space:]]*#/{c++} END{print c+0}' "$f" 2>/dev/null || echo 0
}

normalize_ftp_user() {
  local domain="$1"
  local base
  base="$(echo "$domain" | tr '[:upper:]' '[:lower:]')"
  base="${base#www.}"
  if [[ "$base" =~ ^(.+)\.(co|com|org|net|gov|edu)\.[a-z]{2}$ ]]; then
    base="${BASH_REMATCH[1]}"
  elif [[ "$base" =~ ^(.+)\.[a-z0-9-]{2,24}$ ]]; then
    base="${BASH_REMATCH[1]}"
  fi
  base="$(echo "$base" | tr -cd 'a-z0-9')"
  if [[ -z "$base" ]]; then
    base="site$(date +%s)"
  fi
  local username="ftp${base}"
  echo "${username:0:32}"
}

validate_domain() {
  local d="$1"
  [[ "$d" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]]
}

validate_email() {
  local email="$1"
  [[ -n "$email" && "${#email}" -le 254 ]] || return 1
  [[ "$email" =~ ^[a-zA-Z0-9._%+-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$ ]]
}

html_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  s="${s//\'/&#39;}"
  printf '%s' "$s"
}

# Safe data-only parser for /etc/hosted-domains/*.conf (never uses source/eval)
load_registry_conf() {
  local conf_file="$1"
  DOMAIN=""
  SERVER_NAMES=""
  FTP_USER=""
  NODE_PORT=""
  LE_EMAIL=""
  CREATED_AT=""
  [[ -f "$conf_file" ]] || return 1
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* || "$line" != *=* ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    if [[ "$val" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    case "$key" in
      DOMAIN)       DOMAIN="$val" ;;
      SERVER_NAMES) SERVER_NAMES="$val" ;;
      FTP_USER)     FTP_USER="$val" ;;
      NODE_PORT)    NODE_PORT="$val" ;;
      LE_EMAIL)     LE_EMAIL="$val" ;;
      CREATED_AT)   CREATED_AT="$val" ;;
    esac
  done < "$conf_file"
}

validate_ssh_pubkey() {
  local key="$1"
  [[ "$key" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+([[:space:]].*)?$ ]]
}

# Discover all FTP/SFTP users across multiple detection signals:
# 1) SFTP/FTP groups (sftponly, sftp, sftpusers, ftponly, ftp, plus any Match Group in sshd_config)
# 2) Username prefix 'ftp*' (with /home/* or uid >= 1000)
# 3) Explicit 'Match User' in sshd_config / sshd_config.d
# 4) Non-root /home/* users with nologin/false/rssh/scponly shells
# 5) Entries in /etc/vsftpd.userlist or /etc/vsftpd.chroot_list
# Outputs lines of: "<username>|<reasons_csv>"
discover_ftp_users() {
  declare -A reasons=()
  local u g

  add_reason() {
    local user="$1" why="$2"
    [[ -z "$user" ]] && return
    id "$user" >/dev/null 2>&1 || return
    if [[ -z "${reasons[$user]:-}" ]]; then
      reasons["$user"]="$why"
    elif [[ ",${reasons[$user]}," != *",${why},"* ]]; then
      reasons["$user"]="${reasons[$user]},${why}"
    fi
  }

  # 1. Known SFTP/FTP groups + sshd Match Group directives
  local candidate_groups=("$SFTP_GROUP" "sftp" "sftpusers" "ftponly" "ftpusers")
  while read -r g; do
    [[ -n "$g" ]] && candidate_groups+=("$g")
  done < <(grep -hiE '^[[:space:]]*Match[[:space:]]+Group[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sed -E 's/^[[:space:]]*Match[[:space:]]+Group[[:space:]]+//I' | tr ',' ' ' | xargs -n1 2>/dev/null || true)

  for g in "${candidate_groups[@]}"; do
    local gid
    gid="$(getent group "$g" 2>/dev/null | awk -F: '{print $3}' || true)"
    [[ -z "$gid" ]] && continue
    # Members listed in /etc/group
    local members
    members="$(getent group "$g" | awk -F: '{print $4}' | tr ',' ' ')"
    for u in $members; do
      add_reason "$u" "group:${g}"
    done
    # Users whose primary GID matches this group
    while IFS=: read -r uname _ uid ugid _ _ _; do
      if [[ "$ugid" == "$gid" && ( "$uid" -ge 1000 || "$uname" == ftp* ) && "$uname" != "ftp" ]]; then
        add_reason "$uname" "primary-group:${g}"
      fi
    done < /etc/passwd
  done

  # 2. Match User directives in sshd_config
  while read -r u; do
    [[ -n "$u" ]] && add_reason "$u" "sshd:MatchUser"
  done < <(grep -hiE '^[[:space:]]*Match[[:space:]]+User[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sed -E 's/^[[:space:]]*Match[[:space:]]+User[[:space:]]+//I' | tr ',' ' ' | xargs -n1 2>/dev/null || true)

  # 3. /etc/passwd scan: prefix ftp*, or restricted shell in /home/*
  while IFS=: read -r uname _ uid _ _ home ushell; do
    [[ "$uname" == "root" || "$uname" == "nobody" || "$uname" == "ubuntu" || "$uname" == "syslog" ]] && continue
    # Ignore Debian default anonymous ftp account pointing to /srv/ftp unless it has a /home dir
    if [[ "$uname" == "ftp" && "$home" == "/srv/ftp" ]]; then
      continue
    fi
    if [[ "$uname" == ftp* && ( "$uid" -ge 1000 || "$home" == /home/* ) ]]; then
      add_reason "$uname" "prefix:ftp*"
    fi
    if [[ "$uid" -ge 1000 && "$home" == /home/* ]]; then
      case "$ushell" in
        */nologin|*/false|*/rssh|*/scponly|*/sftp-server|*/internal-sftp)
          add_reason "$uname" "shell:$(basename "$ushell")"
          ;;
      esac
    fi
  done < /etc/passwd

  # 4. vsftpd user lists if present
  for vfile in /etc/vsftpd.userlist /etc/vsftpd.chroot_list; do
    if [[ -f "$vfile" ]]; then
      while read -r u; do
        [[ -z "$u" || "$u" == \#* ]] && continue
        add_reason "$u" "vsftpd:$(basename "$vfile")"
      done < "$vfile"
    fi
  done

  for u in $(printf '%s\n' "${!reasons[@]}" | sort); do
    echo "${u}|${reasons[$u]}"
  done
}

print_mac_keygen_instructions() {
  local label="${1:-domain}"
  local email="${2:-contact@example.com}"
  echo -e "\n${CYAN}${BOLD}--- How to generate an SSH Keypair on macOS (copy & paste in Mac Terminal) ---${NC}"
  echo -e "${DIM}# 1. Generate a modern Ed25519 keypair:${NC}"
  echo -e "  ${GREEN}ssh-keygen -t ed25519 -C \"${email}\" -f ~/.ssh/id_ed25519_${label}${NC}"
  echo -e "${DIM}# 2. Copy the PUBLIC key (.pub) to your clipboard:${NC}"
  echo -e "  ${GREEN}pbcopy < ~/.ssh/id_ed25519_${label}.pub && cat ~/.ssh/id_ed25519_${label}.pub${NC}"
  echo -e "${DIM}# 3. Connect later via SFTP using your PRIVATE key:${NC}"
  echo -e "  ${GREEN}sftp -i ~/.ssh/id_ed25519_${label} <ftpuser>@<server-ip>${NC}"
  echo -e "${CYAN}-------------------------------------------------------------------------------${NC}\n"
}

print_letsencrypt_limits() {
  echo -e "\n${YELLOW}${BOLD}--- Let's Encrypt Rate Limits & Prerequisites Reminder ---${NC}"
  echo -e "  • ${BOLD}50 certificates${NC} per registered domain per week (7-day rolling window)."
  echo -e "  • ${BOLD}5 duplicate certificates${NC} (exact same hostname set) per week."
  echo -e "  • ${BOLD}300 new certificate orders${NC} per account every 3 hours."
  echo -e "  • ${BOLD}10 failed validations${NC} per hostname per account per IP per hour."
  echo -e "  • ${BOLD}DNS requirement:${NC} Your domain's A (and AAAA, if any) record MUST already point to this server's public IP before Certbot HTTP-01 validation will succeed."
  echo -e "${YELLOW}------------------------------------------------------------${NC}\n"
}

next_available_port() {
  local port="$BASE_NODE_PORT"
  while ss -tln 2>/dev/null | grep -qE ":${port}\b" || grep -rqE "^NODE_PORT=${port}$" "$REGISTRY_DIR" 2>/dev/null; do
    ((port++))
  done
  echo "$port"
}

base_infra_ready() {
  has_cmd nginx && has_cmd node && has_cmd npm && has_cmd certbot && \
  has_cmd fail2ban-client && has_cmd openssl && has_cmd sshd && \
  has_cmd logrotate && has_cmd rsyslogd && \
  getent group "$SFTP_GROUP" >/dev/null 2>&1 && \
  ( [[ -f /etc/ssh/sshd_config.d/01-hardening.conf ]] || [[ -f /etc/ssh/sshd_config.d/10-hardening.conf ]] )
}

# --- Startup Quick Summary (Runs on every launch) ---
quick_startup_status() {
  header "Quick Environment & Access Check (Ubuntu $(lsb_release -rs 2>/dev/null || echo '22.04')) — Script ${SCRIPT_VERSION}"

  local missing=()
  for tool in sshd nginx node npm python3 certbot fail2ban-client openssl logrotate rsyslogd ufw; do
    if has_cmd "$tool"; then
      ok "$(printf '%-16s installed (%s)' "$tool" "$(command -v "$tool")")"
    else
      err "$(printf '%-16s NOT installed' "$tool")"
      missing+=("$tool")
    fi
  done

  if has_cmd node; then
    local q_node_ver q_node_major
    q_node_ver="$(node -v 2>/dev/null || echo 'unknown')"
    q_node_major="$(echo "$q_node_ver" | sed 's/^v//' | cut -d. -f1)"
    if [[ "$q_node_major" =~ ^[0-9]+$ && "$q_node_major" -lt 26 ]]; then
      warn "Node.js ${q_node_ver} is below 26.x Active LTS (Node.js 20 reached EOL Apr 2026) — run 'Re-verify / repair base infrastructure' to upgrade."
    fi
  fi

  echo ""
  if id ubuntu >/dev/null 2>&1; then
    local shadow_entry
    shadow_entry="$(awk -F: '$1=="ubuntu"{print $2}' /etc/shadow 2>/dev/null || true)"
    local u_keys=0
    u_keys=$(( $(count_active_keys /home/ubuntu/.ssh/authorized_keys) + $(count_active_keys "${AUTH_KEYS_DIR}/ubuntu") ))

    local sshd_pw
    sshd_pw="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2}' || echo "unknown")"

    if [[ "$sshd_pw" == "no" && "$u_keys" -gt 0 ]]; then
      ok "User 'ubuntu': keypair-only SSH enforced (PasswordAuthentication=no, ${u_keys} pubkey(s) present)"
    else
      warn "User 'ubuntu': PasswordAuthentication=${sshd_pw}, pubkeys=${u_keys}, password_hash=${shadow_entry:0:2}"
    fi
  else
    info "User 'ubuntu' does not exist on this system (running as $(whoami))."
  fi

  local discovered
  discovered="$(discover_ftp_users)"
  if [[ -n "$discovered" ]]; then
    while IFS='|' read -r u why; do
      [[ -z "$u" ]] && continue
      local home_dir home_owner home_mode shell key_root key_home
      home_dir="$(getent passwd "$u" | awk -F: '{print $6}')"
      shell="$(getent passwd "$u" | awk -F: '{print $7}')"
      home_owner="$(stat -c '%U:%G' "$home_dir" 2>/dev/null || echo 'missing')"
      home_mode="$(stat -c '%a' "$home_dir" 2>/dev/null || echo '000')"
      key_root="${AUTH_KEYS_DIR}/${u}"
      key_home="${home_dir}/.ssh/authorized_keys"

      local key_status="missing"
      [[ -f "$key_root" ]] && key_status="root-owned:${key_root}"
      [[ -f "$key_home" ]] && key_status="home-ssh:${key_home}"

      if [[ "$home_owner" == "root:root" && ( "$home_mode" == "755" || "$home_mode" == "750" ) && "$shell" == *nologin* && "$key_status" != "missing" ]]; then
        ok "FTP/SFTP user '${u}' [${why}]: home=${home_dir} (${home_owner} ${home_mode}), shell=${shell}, keys=${key_status}"
      else
        warn "FTP/SFTP user '${u}' [${why}]: home=${home_dir} (${home_owner} ${home_mode}), shell=${shell}, keys=${key_status}"
      fi
    done <<< "$discovered"
  else
    info "No FTP/SFTP users detected (checked group '${SFTP_GROUP}', ftp* prefix, sshd Match rules, nologin shells)."
  fi

  if [[ "${#missing[@]}" -gt 0 ]]; then
    echo ""
    warn "Base infrastructure is incomplete (missing: ${missing[*]})."
  fi
}

# --- Full Colored Audit ---
run_full_audit() {
  header "1. Tool & Dependency Versions (with Binary Paths)"
  local tools=(
    "sshd:sshd:sshd -V 2>&1 | head -n1"
    "nginx:nginx:nginx -v 2>&1"
    "node:node:node -v 2>/dev/null"
    "npm:npm:npm -v 2>/dev/null"
    "python3:python3:python3 --version 2>/dev/null"
    "certbot:certbot:certbot --version 2>/dev/null"
    "fail2ban:fail2ban-client:fail2ban-client --version 2>/dev/null | head -n1"
    "openssl:openssl:openssl version 2>/dev/null"
    "logrotate:logrotate:logrotate --version 2>/dev/null | head -n1"
    "rsyslogd:rsyslogd:rsyslogd -v 2>/dev/null | head -n1"
    "ufw:ufw:ufw --version 2>/dev/null | head -n1"
  )
  for entry in "${tools[@]}"; do
    local name="${entry%%:*}"
    local rest="${entry#*:}"
    local bin="${rest%%:*}"
    local cmd="${rest#*:}"
    if has_cmd "$bin"; then
      local bin_path ver
      bin_path="$(command -v "$bin")"
      ver="$(eval "$cmd" || echo "installed (version query failed)")"
      ok "$(printf '%-12s %-48s [path: %s]' "$name" "$ver" "$bin_path")"
    else
      err "$(printf '%-12s %-48s [path: NOT FOUND]' "$name" "NOT INSTALLED")"
    fi
  done

  header "2. Login Methods & SSH Authentication Audit"
  if has_cmd sshd; then
    local pw_auth root_login pubkey_auth kbd_auth
    pw_auth="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2}' || echo '?')"
    root_login="$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2}' || echo '?')"
    pubkey_auth="$(sshd -T 2>/dev/null | awk '$1=="pubkeyauthentication"{print $2}' || echo '?')"
    kbd_auth="$(sshd -T 2>/dev/null | awk '$1=="kbdinteractiveauthentication"{print $2}' || echo '?')"

    [[ "$pw_auth" == "no" ]] && ok "PasswordAuthentication: no" || err "PasswordAuthentication: ${pw_auth} (should be 'no')"

    if [[ "$root_login" == "no" ]]; then
      ok "PermitRootLogin: no"
    elif [[ "$root_login" == "without-password" || "$root_login" == "prohibit-password" ]]; then
      warn "PermitRootLogin: ${root_login} (Ubuntu default 'prohibit-password' disables root passwords, allows root SSH keys if present)"
      local root_src
      root_src="$(grep -rnE '^[[:space:]]*PermitRootLogin' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null | tr '\n' '; ' || true)"
      [[ -n "$root_src" ]] && info "Configured at: ${root_src}" || info "Using OpenSSH compiled-in default (prohibit-password); base install writes 01-hardening.conf to set 'no'."
      if [[ -f /root/.ssh/authorized_keys ]]; then
        local real_root_keys
        real_root_keys="$(awk '!/Please login as the user/ && !/^[[:space:]]*$/ && !/^[[:space:]]*#/{c++} END{print c+0}' /root/.ssh/authorized_keys 2>/dev/null || echo 0)"
        if [[ "${real_root_keys:-0}" -gt 0 ]]; then
          warn "/root/.ssh/authorized_keys contains ${real_root_keys} unrestricted key(s) — root key login IS possible until PermitRootLogin=no!"
        else
          info "/root/.ssh/authorized_keys only has cloud-init's ubuntu redirect stub (no active root key)."
        fi
      else
        info "/root/.ssh/authorized_keys does not exist (no root SSH keys present)."
      fi
    else
      err "PermitRootLogin: ${root_login} (recommended 'no')"
    fi

    [[ "$pubkey_auth" == "yes" ]] && ok "PubkeyAuthentication: yes" || err "PubkeyAuthentication: ${pubkey_auth}"
    [[ "$kbd_auth" == "no" ]] && ok "KbdInteractiveAuthentication: no" || warn "KbdInteractiveAuthentication: ${kbd_auth}"
  fi

  # Check interactive shell users
  while IFS=: read -r uname _ uid _ _ home ushell; do
    if [[ "$uid" -ge 1000 && "$uname" != "nobody" ]] || [[ "$uname" == "ubuntu" ]]; then
      local shadow_pw key_count=0
      shadow_pw="$(awk -F: -v u="$uname" '$1==u{print $2}' /etc/shadow 2>/dev/null || true)"
      key_count=$(( $(count_active_keys "${home}/.ssh/authorized_keys") + $(count_active_keys "${AUTH_KEYS_DIR}/${uname}") ))
      local pw_state="password-set"
      [[ "$shadow_pw" == "!"* || "$shadow_pw" == "*"* ]] && pw_state="password-locked"
      info "User '${uname}' (uid=${uid}): shell=${ushell}, shadow=${pw_state}, ssh_keys=${key_count}"
    fi
  done < /etc/passwd

  header "3. SFTP Configuration & Chroot Paths"
  if [[ -f /etc/ssh/sshd_config ]]; then
    local subsys
    subsys="$(grep -E '^[[:space:]]*Subsystem[[:space:]]+sftp' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true)"
    [[ -n "$subsys" ]] && info "Subsystem: $subsys" || warn "No SFTP Subsystem directive found"

    if grep -qE '^[[:space:]]*Match[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
      ok "OpenSSH Match block(s) found:"
      grep -rnA 8 -E '^[[:space:]]*Match[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sed 's/^/    /'
    else
      warn "No OpenSSH Match Group/User block configured yet"
    fi
  fi
  info "Root-owned authorized keys directory: ${AUTH_KEYS_DIR}"

  header "4. Hosted Domains, Paths & Directory Sizes"
  if [[ -d "$REGISTRY_DIR" ]] && compgen -G "${REGISTRY_DIR}/*.conf" >/dev/null; then
    for conf in "${REGISTRY_DIR}"/*.conf; do
      load_registry_conf "$conf"
      local home_dir="/home/${FTP_USER}"
      local sz_total sz_www sz_src sz_data sz_log svc_state
      sz_total="$(du -sh "$home_dir" 2>/dev/null | awk '{print $1}' || echo '?')"
      sz_www="$(du -sh "${home_dir}/WWW" 2>/dev/null | awk '{print $1}' || echo '?')"
      sz_src="$(du -sh "${home_dir}/SRC" 2>/dev/null | awk '{print $1}' || echo '0')"
      sz_data="$(du -sh "${home_dir}/DATA" 2>/dev/null | awk '{print $1}' || echo '?')"
      sz_log="$(du -sh "${home_dir}/LOG" 2>/dev/null | awk '{print $1}' || echo '?')"
      svc_state="$(systemctl is-active "node-${FTP_USER}.service" 2>/dev/null || echo 'inactive')"
      echo -e "  ${BOLD}${DOMAIN}${NC} -> user=${CYAN}${FTP_USER}${NC}, port=${NODE_PORT}, service=${svc_state}"
      echo -e "    Path: ${home_dir} | Total=${sz_total} (WWW=${sz_www}, SRC=${sz_src}, DATA=${sz_data}, LOG=${sz_log}) [registry: ${conf}]"
      if [[ -n "${LE_EMAIL:-}" ]] && ! validate_email "$LE_EMAIL"; then
        warn "    Registry ${conf} contains non-standard LE_EMAIL value — inspect & sanitize if needed."
      fi
    done
  else
    info "No hosted domains registered in ${REGISTRY_DIR} yet."
  fi

  header "5. SSL Certificate Expiry, Paths & Recommended Actions"
  declare -A seen_certs=()
  local cert_list=()
  if [[ -d /etc/letsencrypt/live ]]; then
    while IFS= read -r c; do
      [[ -n "$c" && -z "${seen_certs[$c]:-}" ]] && seen_certs["$c"]=1 && cert_list+=("$c")
    done < <(find /etc/letsencrypt/live -maxdepth 2 -name 'cert.pem' -o -name 'fullchain.pem' 2>/dev/null | grep '/cert\.pem$' | sort)
  fi
  if [[ -d /etc/nginx/sites-enabled ]]; then
    while IFS= read -r c; do
      c="$(echo "$c" | tr -d ';')"
      [[ -f "$c" && -z "${seen_certs[$c]:-}" ]] && seen_certs["$c"]=1 && cert_list+=("$c")
    done < <(grep -hE '^[[:space:]]*ssl_certificate[[:space:]]+' /etc/nginx/sites-enabled/* 2>/dev/null | awk '{print $2}' || true)
  fi

  if [[ "${#cert_list[@]}" -gt 0 ]]; then
    local now_epoch
    now_epoch="$(date +%s)"
    for cert in "${cert_list[@]}"; do
      local cname end_date end_epoch days_left
      cname="$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | sed -E 's/.*CN[[:space:]]*=[[:space:]]*([^,\/]+).*/\1/' || basename "$(dirname "$cert")")"
      end_date="$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | cut -d= -f2 || echo 'unknown')"
      end_epoch="$(date -d "$end_date" +%s 2>/dev/null || echo 0)"
      days_left=$(( (end_epoch - now_epoch) / 86400 ))
      if [[ "$days_left" -le 7 ]]; then
        err "${cname}: expires ${end_date} (${days_left}d left) -> ACTION: run 'certbot renew --nginx' immediately [path: ${cert}]"
      elif [[ "$days_left" -le 30 ]]; then
        warn "${cname}: expires ${end_date} (${days_left}d left) -> ACTION: verify 'certbot.timer' & run 'certbot renew --dry-run' [path: ${cert}]"
      else
        ok "${cname}: expires ${end_date} (${days_left}d left) -> ACTION: none needed (auto-renew active) [path: ${cert}]"
      fi
    done
  else
    info "No SSL certificates found in /etc/letsencrypt/live or Nginx sites-enabled."
  fi

  header "6. FTP / SFTP User Rights & Directory Isolation"
  info "Detection methods: groups (sftponly/sftp/sftpusers/ftponly), sshd Match rules, ftp* prefix, nologin/false shells in /home/*, vsftpd lists."
  local discovered
  discovered="$(discover_ftp_users)"
  if [[ -n "$discovered" ]]; then
    while IFS='|' read -r u why; do
      [[ -z "$u" ]] && continue
      local hd ushell shadow_pw pw_state
      hd="$(getent passwd "$u" | awk -F: '{print $6}')"
      ushell="$(getent passwd "$u" | awk -F: '{print $7}')"
      shadow_pw="$(awk -F: -v user="$u" '$1==user{print $2}' /etc/shadow 2>/dev/null || true)"
      pw_state="password-SET (risk if sshd allows passwords)"
      [[ "$shadow_pw" == "!"* || "$shadow_pw" == "*"* ]] && pw_state="password-locked"

      echo -e "  ${BOLD}${u}${NC} ${DIM}(detected via: ${why})${NC}"
      info "  shell=${ushell}, shadow=${pw_state}, home=${hd}"

      if [[ -d "$hd" ]]; then
        local h_stat
        h_stat="$(stat -c '%U:%G %a' "$hd")"
        if [[ "$h_stat" == "root:root 755" || "$h_stat" == "root:root 750" ]]; then
          ok "  Chroot base ${hd} -> ${h_stat}"
        else
          warn "  Chroot base ${hd} -> ${h_stat} (OpenSSH ChrootDirectory requires root:root 755/750)"
        fi
      else
        err "  Home directory missing: ${hd}"
      fi

      for sub in "/SRC" "/WWW" "/WWW/public" "/WWW/private" "/WWW/private/api" "/DATA" "/LOG" "/LOG/nginx" "/LOG/node" "/LOG/ftp" "/dev"; do
        local p="${hd}${sub}"
        if [[ -d "$p" ]]; then
          info "$(printf '    %-32s %s' "$p" "$(stat -c '%U:%G %a' "$p")")"
        fi
      done

      local found_key=false
      if [[ -f "${AUTH_KEYS_DIR}/${u}" ]]; then
        found_key=true
        ok "  SSH key file: ${AUTH_KEYS_DIR}/${u} ($(stat -c '%U:%G %a' "${AUTH_KEYS_DIR}/${u}"))"
      fi
      if [[ -f "${hd}/.ssh/authorized_keys" ]]; then
        found_key=true
        warn "  SSH key file inside user home: ${hd}/.ssh/authorized_keys ($(stat -c '%U:%G %a' "${hd}/.ssh/authorized_keys"))"
      fi
      [[ "$found_key" == false ]] && warn "  No SSH public key found in ${AUTH_KEYS_DIR}/${u} or ${hd}/.ssh/authorized_keys"
    done <<< "$discovered"
  else
    info "No FTP/SFTP users detected."
  fi

  header "7. Security Pitfalls & Restricted File Audit"
  # 7a. World-writable files, directories, or sockets in /home (with full paths & remediation)
  local ww_bad_count=0
  local ww_sockets=()
  local ww_items=()
  while IFS= read -r item; do
    [[ -z "$item" ]] && continue
    if [[ -S "$item" && "$item" == /home/*/dev/log ]]; then
      ww_sockets+=("$item")
      continue
    fi
    ((ww_bad_count++))
    local ftype fperm fowner action_msg
    fperm="$(stat -c '%A (%a)' "$item" 2>/dev/null || echo '?')"
    fowner="$(stat -c '%U:%G' "$item" 2>/dev/null || echo '?')"
    if [[ -d "$item" ]]; then
      ftype="directory"
      action_msg="DANGEROUS (any local user/service can write/delete inside; breaks SSH/chroot if in key path) -> FIX: sudo chmod o-w '${item}' (recommended 0750)"
    elif [[ -f "$item" ]]; then
      ftype="file"
      if [[ -x "$item" || "$item" == *.js || "$item" == *.sh || "$item" == *authorized_keys* ]]; then
        action_msg="DANGEROUS (executable/script/key file writable by anyone!) -> FIX: sudo chmod o-w '${item}' (recommended 0640 or 0600)"
      else
        action_msg="UNSAFE (any local user/process can overwrite contents) -> FIX: sudo chmod o-w '${item}' (recommended 0640)"
      fi
    elif [[ -S "$item" ]]; then
      ftype="socket"
      action_msg="CHECK (unexpected world-writable socket outside /home/*/dev/log) -> Inspect owner or remove if stale: sudo ls -la '${item}'"
    else
      ftype="special"
      action_msg="CHECK (unexpected world-writable special file) -> Inspect: sudo ls -la '${item}'"
    fi
    ww_items+=("${ftype}: ${item} | perms=${fperm} | owner=${fowner} | ${action_msg}")
  done < <(find /home -xdev -perm -0002 ! -type l 2>/dev/null || true)

  if [[ "${#ww_sockets[@]}" -gt 0 ]]; then
    for s in "${ww_sockets[@]}"; do
      info "Expected chroot syslog socket: ${s} ($(stat -c '%A %U:%G' "$s" 2>/dev/null || echo 'srw-rw-rw-')) — safe; used by internal-sftp logging"
    done
  fi
  if [[ "$ww_bad_count" -eq 0 ]]; then
    ok "Zero unsafe world-writable files/directories under /home"
  else
    err "Found ${ww_bad_count} unsafe world-writable item(s) under /home:"
    for detail in "${ww_items[@]}"; do
      err "  ${detail}"
    done
  fi

  # 7b. Symlinks inside chrooted ftp* homes (report full path, target, owner, and escape risk)
  local sym_count=0
  local sym_details=()
  if [[ -n "$discovered" ]]; then
    while IFS='|' read -r u _; do
      [[ -z "$u" ]] && continue
      local hd
      hd="$(getent passwd "$u" | awk -F: '{print $6}')"
      [[ -d "$hd" ]] || continue
      while IFS= read -r sym; do
        [[ -z "$sym" ]] && continue
        ((sym_count++))
        local target resolved owner_grp status_note
        target="$(readlink "$sym" 2>/dev/null || echo '?')"
        resolved="$(readlink -f "$sym" 2>/dev/null || echo 'dangling/unresolvable')"
        owner_grp="$(stat -c '%U:%G' "$sym" 2>/dev/null || echo '?')"
        if [[ "$resolved" == "dangling/unresolvable" ]]; then
          status_note="DANGLING"
        elif [[ "$resolved" != "${hd}"/* && "$resolved" != "$hd" ]]; then
          status_note="ESCAPES-CHROOT (${resolved})"
        elif [[ "$sym" == */node_modules/* ]]; then
          status_note="inside-chroot (npm package link)"
        else
          status_note="inside-chroot (${resolved})"
        fi
        sym_details+=("user=${u} | path=${sym} -> ${target} | owner=${owner_grp} | ${status_note}")
      done < <(find "$hd" -type l 2>/dev/null || true)
    done <<< "$discovered"
  fi
  if [[ "$sym_count" -eq 0 ]]; then
    ok "Zero symlinks inside discovered FTP/SFTP user directories"
  else
    warn "Found ${sym_count} symlink(s) inside discovered FTP/SFTP user directories:"
    for detail in "${sym_details[@]}"; do
      if [[ "$detail" == *"ESCAPES-CHROOT"* ]]; then
        err "  ${detail}"
      else
        info "  ${detail}"
      fi
    done
  fi

  # 7c. User-writable .ssh inside chrooted home
  local bad_ssh=0
  if [[ -n "$discovered" ]]; then
    while IFS='|' read -r u _; do
      [[ -z "$u" ]] && continue
      local hd
      hd="$(getent passwd "$u" | awk -F: '{print $6}')"
      [[ -e "${hd}/.ssh" ]] && ((bad_ssh++))
    done <<< "$discovered"
  fi
  [[ "$bad_ssh" -eq 0 ]] && ok "No .ssh folders inside discovered FTP/SFTP user homes (keys stored in ${AUTH_KEYS_DIR})" || warn "Found .ssh folder inside ${bad_ssh} FTP/SFTP user home(s)"

  # 7d. Node processes running as root
  local root_node
  root_node="$(ps -eo user,comm 2>/dev/null | awk '$1=="root" && $2=="node"{print}' | wc -l || echo 0)"
  [[ "$root_node" -eq 0 ]] && ok "Zero Node.js processes running as root" || err "Found ${root_node} Node.js process(es) running as root!"

  # 7e. Fail2ban, Certbot timer, UFW, Unattended-upgrades
  systemctl is-active --quiet fail2ban && ok "fail2ban active (jails: $(fail2ban-client status 2>/dev/null | awk -F: '/Jail list/{print $2}' | xargs))" || err "fail2ban is NOT running"
  systemctl is-active --quiet certbot.timer && ok "certbot.timer active (auto-renewal scheduled)" || warn "certbot.timer is NOT active"
  if has_cmd ufw; then
    ufw status | grep -q "Status: active" && ok "UFW firewall active" || warn "UFW firewall is inactive"
  fi
  [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] && ok "unattended-upgrades configured (/etc/apt/apt.conf.d/20auto-upgrades)" || warn "unattended-upgrades not configured"
  [[ -f /etc/logrotate.d/hosted-domains ]] && ok "logrotate rule present (/etc/logrotate.d/hosted-domains)" || warn "logrotate rule /etc/logrotate.d/hosted-domains missing"

  # 7f. Logging pipeline health (AppArmor rsyslog override + per-domain LOG/ftp, LOG/nginx, LOG/node)
  if [[ -f /etc/apparmor.d/usr.sbin.rsyslogd ]]; then
    if grep -q '/home/\*/LOG/ftp/' /etc/apparmor.d/local/usr.sbin.rsyslogd 2>/dev/null; then
      ok "AppArmor local override for rsyslogd /home/*/LOG/ftp present"
    else
      err "AppArmor blocks rsyslogd writing to /home/*/LOG/ftp (missing /etc/apparmor.d/local/usr.sbin.rsyslogd — run repair base infra!)"
    fi
  fi
  if [[ -d "$REGISTRY_DIR" ]] && compgen -G "${REGISTRY_DIR}/*.conf" >/dev/null; then
    for conf in "${REGISTRY_DIR}"/*.conf; do
      load_registry_conf "$conf"
      local hd="/home/${FTP_USER}"
      if getfacl -p "${hd}/LOG" 2>/dev/null | grep -q '^user:syslog:r-x'; then
        ok "${FTP_USER}: syslog traverse ACL active on ${hd}/LOG"
      else
        err "${FTP_USER}: syslog lacks traverse ACL on ${hd}/LOG (rsyslog cannot write LOG/ftp/sftp.log!)"
      fi
      for lf in "${hd}/LOG/ftp/sftp.log" "${hd}/LOG/nginx/access.log" "${hd}/LOG/node/app.log"; do
        if [[ -f "$lf" ]]; then
          info "  Log file ${lf}: $(stat -c '%U:%G %a %s bytes' "$lf")"
        else
          warn "  Missing log file: ${lf}"
        fi
      done
    done
  fi
}

harden_domain_dirs() {
  local ftp_user="$1"
  local home_dir="$2"

  # 1. SRC/: FTP user uploads clean API originals; deployment user ('ubuntu') gets read/traverse ACL only (no write)
  install -d -m 0750 -o "$ftp_user" -g "$ftp_user" "${home_dir}/SRC"
  chown "${ftp_user}:${ftp_user}" "${home_dir}/SRC"
  chmod 0750 "${home_dir}/SRC"
  if has_cmd setfacl && id ubuntu >/dev/null 2>&1; then
    setfacl -m u:ubuntu:rx "${home_dir}/SRC"
    setfacl -d -m u:ubuntu:rX "${home_dir}/SRC"
    setfacl -RP -m u:ubuntu:rX "${home_dir}/SRC"
  fi

  # 2. WWW/: owned by root:www-data (0750) + u:<ftp_user>:rx ACL so FTP/Node can traverse into WWW/public/
  #    without being able to rename WWW/private/ or overwrite WWW/server.js
  install -d -m 0750 -o root -g www-data "${home_dir}/WWW"
  chown root:www-data "${home_dir}/WWW"
  chmod 0750 "${home_dir}/WWW"
  if has_cmd setfacl; then
    setfacl -b "${home_dir}/WWW"
    setfacl -m "u:${ftp_user}:rx" "${home_dir}/WWW"
  fi

  # 3. WWW/public/: SFTP-writable static assets served by Nginx
  install -d -m 0750 -o "$ftp_user" -g www-data "${home_dir}/WWW/public"

  # 4. WWW/private/ & WWW/private/api/: root-owned, group <ftp_user> read/traverse only, zero ACL write
  install -d -m 0750 -o root -g "$ftp_user" "${home_dir}/WWW/private" "${home_dir}/WWW/private/api"
  chown -hR "root:${ftp_user}" "${home_dir}/WWW/private"
  has_cmd setfacl && setfacl -RPb "${home_dir}/WWW/private" || true
  chmod -R u=rwX,g=rX,o= "${home_dir}/WWW/private"

  # 5. Core runtime entrypoint & dependencies: root:<ftp_user> read-only (no FTP write)
  for f in "${home_dir}/WWW/server.js" "${home_dir}/WWW/package.json" "${home_dir}/WWW/package-lock.json"; do
    if [[ -f "$f" ]]; then
      chown "root:${ftp_user}" "$f"
      has_cmd setfacl && setfacl -b "$f" || true
      chmod 0640 "$f"
    fi
  done
  if [[ -d "${home_dir}/WWW/node_modules" ]]; then
    chown -hR "root:${ftp_user}" "${home_dir}/WWW/node_modules"
    has_cmd setfacl && setfacl -RPb "${home_dir}/WWW/node_modules" || true
    chmod -R u=rwX,g=rX,o= "${home_dir}/WWW/node_modules"
  fi

  # 6. DATA/: persistent read-write app data owned by <ftp_user>
  install -d -m 0750 -o "$ftp_user" -g "$ftp_user" "${home_dir}/DATA"
  chown "${ftp_user}:${ftp_user}" "${home_dir}/DATA"
  chmod 0750 "${home_dir}/DATA"
}

ensure_domain_index() {
  local domain="$1"
  local ftp_user="$2"
  local home_dir="$3"
  local page_path="${home_dir}/WWW/public/index.html"
  local safe_domain
  safe_domain="$(html_escape "$domain")"

  local should_write=false
  if [[ ! -f "$page_path" ]]; then
    should_write=true
  elif grep -q 'astral-wave-home' "$page_path" 2>/dev/null; then
    should_write=true
  elif grep -q -- '--bg-top: #fdf2f8;' "$page_path" 2>/dev/null && grep -q 'Terms &amp; Welcome' "$page_path" 2>/dev/null; then
    should_write=true
  fi

  if [[ "$should_write" == true ]]; then
    install -d -m 0750 -o "$ftp_user" -g www-data "${home_dir}/WWW/public"
    cat > "$page_path" <<EOF
<!DOCTYPE html>
<!-- Managed by 01.install.system.sh: astral-wave-home -->
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${safe_domain}</title>
  <style>
    :root {
      --bg-deep: #030914;
      --bg-mid: #071930;
      --ice: #f0f9ff;
      --cyan: #22d3ee;
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      width: 100%;
      height: 100%;
      overflow: hidden;
      background: radial-gradient(circle at 50% 50%, #0b2644 0%, var(--bg-mid) 38%, var(--bg-deep) 80%);
      color: var(--ice);
      font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    canvas#astral {
      position: fixed;
      inset: 0;
      width: 100%;
      height: 100%;
      display: block;
    }
    .caption {
      position: fixed;
      left: 50%;
      bottom: clamp(1.75rem, 6vh, 3.5rem);
      transform: translateX(-50%);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: clamp(0.76rem, 1.4vw, 0.9rem);
      letter-spacing: 0.24em;
      text-transform: uppercase;
      color: rgba(224, 242, 254, 0.82);
      text-shadow: 0 2px 18px rgba(3, 9, 20, 0.95);
      white-space: nowrap;
      pointer-events: none;
      user-select: none;
    }
  </style>
</head>
<body>
  <canvas id="astral" aria-label="${safe_domain}"></canvas>
  <div class="caption">${safe_domain}</div>
  <script>
    (() => {
      const canvas = document.getElementById('astral');
      if (!canvas || !canvas.getContext) return;
      const ctx = canvas.getContext('2d');
      const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

      let w = 0, h = 0, dpr = 1, t = 0;
      const pointer = { x: 0, y: 0, tx: 0, ty: 0 };

      // Calm orbital starlight particles framing the nebula and wave rings
      const orbiters = Array.from({ length: 95 }, (_, i) => ({
        angle: (i / 95) * Math.PI * 2 + Math.random() * 0.25,
        shell: 0.26 + (i % 5) * 0.1 + Math.random() * 0.04,
        speed: (0.0014 + Math.random() * 0.0024) * (i % 2 === 0 ? 1 : -0.75),
        tilt: (i % 3) * 0.28 - 0.28,
        size: 0.75 + Math.random() * 1.65,
        hue: [172, 192, 265][i % 3],
        alpha: 0.32 + Math.random() * 0.52,
      }));

      const stars = Array.from({ length: 135 }, () => ({
        x: Math.random(),
        y: Math.random(),
        r: 0.4 + Math.random() * 1.15,
        a: 0.16 + Math.random() * 0.5,
        tw: Math.random() * Math.PI * 2,
      }));

      // Deterministic pseudo-random generator for a sculpted, repeatable nebula
      let seed = 73129;
      const rand = () => {
        seed = (seed * 16807) % 2147483647;
        return (seed - 1) / 2147483646;
      };

      // Winged, strongly asymmetric nebula cloud banks using normal blending
      // (avoids additive clipping to white so blues, teals, violets & magenta stay vivid)
      const cloudSpecs = [
        // Wide deep indigo/violet outer backdrop aura
        { ox: -0.45, oy: -0.25, rx: 0.92, ry: 0.52, rot: -0.42, rgb: [67, 56, 202],  a: 0.34 },
        { ox:  0.42, oy:  0.22, rx: 0.86, ry: 0.48, rot:  0.34, rgb: [14, 116, 144], a: 0.34 },
        { ox:  0.52, oy: -0.30, rx: 0.68, ry: 0.38, rot: -0.28, rgb: [126, 34, 206], a: 0.26 },
        { ox: -0.58, oy:  0.32, rx: 0.64, ry: 0.34, rot:  0.22, rgb: [29, 78, 216],  a: 0.28 },

        // Sculpted upper-left magenta/orchid & violet billowing plume
        { ox: -0.78, oy: -0.44, rx: 0.52, ry: 0.24, rot: -0.56, rgb: [168, 85, 247], a: 0.28 },
        { ox: -0.46, oy: -0.36, rx: 0.48, ry: 0.22, rot: -0.32, rgb: [217, 70, 239], a: 0.22 },
        { ox: -0.96, oy: -0.18, rx: 0.38, ry: 0.16, rot:  0.18, rgb: [124, 58, 237], a: 0.22 },

        // Sweeping lower-right electric cyan & seafoam teal nebula tail
        { ox:  0.72, oy:  0.32, rx: 0.58, ry: 0.24, rot:  0.38, rgb: [6, 182, 212],  a: 0.32 },
        { ox:  0.94, oy:  0.08, rx: 0.42, ry: 0.17, rot: -0.14, rgb: [20, 184, 166], a: 0.26 },
        { ox:  0.34, oy:  0.54, rx: 0.46, ry: 0.19, rot:  0.52, rgb: [14, 165, 233], a: 0.24 },

        // Upper-right sweeping rose-orchid wisp
        { ox:  0.36, oy: -0.46, rx: 0.44, ry: 0.17, rot: -0.48, rgb: [236, 72, 153], a: 0.20 },
        { ox:  0.66, oy: -0.52, rx: 0.36, ry: 0.14, rot: -0.22, rgb: [139, 92, 246], a: 0.22 },

        // Lower-left deep cerulean & emerald drift
        { ox: -0.32, oy:  0.48, rx: 0.46, ry: 0.18, rot: -0.26, rgb: [2, 132, 199],  a: 0.26 },
        { ox: -0.74, oy:  0.18, rx: 0.42, ry: 0.19, rot:  0.44, rgb: [45, 212, 191], a: 0.22 },

        // Brighter colored inner ridge pockets flanking the dark dust canyon
        { ox: -0.24, oy: -0.16, rx: 0.34, ry: 0.16, rot: -0.45, rgb: [56, 189, 248], a: 0.34 },
        { ox:  0.22, oy:  0.12, rx: 0.36, ry: 0.16, rot:  0.32, rgb: [34, 211, 238], a: 0.34 },
        { ox: -0.06, oy: -0.28, rx: 0.28, ry: 0.12, rot: -0.12, rgb: [192, 132, 252],a: 0.28 },
        { ox:  0.04, oy:  0.26, rx: 0.30, ry: 0.12, rot:  0.18, rgb: [94, 234, 212], a: 0.26 },
      ].map((c) => ({
        ...c,
        phase: rand() * Math.PI * 2,
        speed: 0.16 + rand() * 0.22,
        rotDrift: (rand() - 0.5) * 0.04,
      }));

      // Delicate dark cosmic dust rifts that carve crisp organic valleys inside the gas
      const dustRifts = [
        { ox: -0.02, oy:  0.02, rx: 0.42, ry: 0.09, rot: -0.36, a: 0.62 },
        { ox:  0.34, oy: -0.06, rx: 0.36, ry: 0.08, rot:  0.24, a: 0.52 },
        { ox: -0.42, oy:  0.04, rx: 0.32, ry: 0.08, rot:  0.32, a: 0.50 },
        { ox:  0.18, oy: -0.24, rx: 0.28, ry: 0.07, rot: -0.52, a: 0.44 },
        { ox: -0.24, oy:  0.24, rx: 0.30, ry: 0.07, rot: -0.20, a: 0.46 },
        { ox:  0.56, oy:  0.14, rx: 0.24, ry: 0.06, rot:  0.46, a: 0.40 },
        { ox: -0.62, oy: -0.22, rx: 0.26, ry: 0.06, rot: -0.44, a: 0.38 },
      ].map((d) => ({
        ...d,
        phase: rand() * Math.PI * 2,
        speed: 0.1 + rand() * 0.12,
      }));

      // Soft colored ionization wisps peeking along the edges of the dust rifts
      const wispyRidges = [
        { ox: -0.18, oy: -0.08, rx: 0.26, ry: 0.055, rot: -0.38, rgb: [103, 232, 249], a: 0.36 },
        { ox:  0.16, oy:  0.06, rx: 0.24, ry: 0.050, rot: -0.34, rgb: [244, 114, 182], a: 0.28 },
        { ox:  0.44, oy:  0.22, rx: 0.28, ry: 0.055, rot:  0.36, rgb: [45, 212, 191],  a: 0.32 },
        { ox: -0.48, oy: -0.28, rx: 0.26, ry: 0.050, rot: -0.30, rgb: [167, 139, 250], a: 0.30 },
        { ox:  0.02, oy: -0.04, rx: 0.16, ry: 0.095, rot: -0.22, rgb: [186, 230, 253], a: 0.42 },
      ].map((r) => ({
        ...r,
        phase: rand() * Math.PI * 2,
        speed: 0.22 + rand() * 0.24,
      }));

      // Young stars embedded inside the colored nebula clouds
      const nebulaStars = Array.from({ length: 240 }, () => {
        const host = cloudSpecs[Math.floor(rand() * cloudSpecs.length)];
        const a = rand() * Math.PI * 2;
        const d = Math.pow(rand(), 0.7);
        return {
          ox: host.ox + Math.cos(a) * host.rx * d * 0.85,
          oy: host.oy + Math.sin(a) * host.ry * d * 1.15,
          size: rand() > 0.92 ? 1.45 + rand() * 1.1 : 0.45 + rand() * 1.05,
          hue: rand() > 0.7 ? 295 : rand() > 0.4 ? 190 : 172,
          sat: rand() > 0.5 ? 88 : 55,
          light: 82 + rand() * 18,
          alpha: 0.25 + rand() * 0.65,
          tw: rand() * Math.PI * 2,
          twSpeed: 0.9 + rand() * 1.8,
        };
      });

      // 6 iconic zodiac constellations anchored in fixed sky positions
      // Varied sizes with gentle slow-motion breathing, sway & twinkling (no drift)
      const zodiac = [
        {
          name: 'ARIES',
          x: 0.11, y: 0.19, scale: 60, rot: -0.18, phase: 0.0,
          stars: [[-0.9, -0.3], [-0.25, -0.08], [0.45, 0.14], [0.85, 0.45]],
          edges: [[0, 1], [1, 2], [2, 3]],
          lead: 1,
        },
        {
          name: 'TAURUS',
          x: 0.85, y: 0.22, scale: 108, rot: 0.12, phase: 1.1,
          stars: [[-0.85, -0.58], [-0.18, -0.18], [0.1, 0.02], [-0.25, 0.2], [-0.72, 0.42], [0.68, -0.45], [0.82, 0.34]],
          edges: [[0, 1], [1, 2], [2, 3], [3, 4], [1, 5], [2, 6]],
          lead: 2,
        },
        {
          name: 'GEMINI',
          x: 0.14, y: 0.72, scale: 94, rot: 0.24, phase: 2.3,
          stars: [[-0.42, -0.82], [0.32, -0.76], [-0.36, -0.18], [0.22, -0.1], [-0.55, 0.55], [0.15, 0.62], [0.58, 0.82]],
          edges: [[0, 1], [0, 2], [2, 4], [1, 3], [3, 5], [5, 6]],
          lead: 0,
        },
        {
          name: 'LEO',
          x: 0.82, y: 0.73, scale: 124, rot: -0.12, phase: 3.5,
          stars: [[-0.78, -0.25], [-0.62, -0.62], [-0.26, -0.68], [-0.1, -0.36], [-0.24, 0.12], [0.38, -0.04], [0.46, 0.34], [0.92, 0.22]],
          edges: [[0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 6], [6, 7], [7, 5]],
          lead: 4,
        },
        {
          name: 'SCORPIUS',
          x: 0.48, y: 0.14, scale: 138, rot: -0.06, phase: 4.4,
          stars: [[-0.78, -0.58], [-0.52, -0.32], [-0.68, -0.04], [-0.26, -0.16], [0.02, 0.06], [0.22, 0.38], [0.48, 0.54], [0.76, 0.42], [0.84, 0.16]],
          edges: [[0, 1], [1, 2], [1, 3], [3, 4], [4, 5], [5, 6], [6, 7], [7, 8]],
          lead: 3,
        },
        {
          name: 'SAGITTARIUS',
          x: 0.51, y: 0.84, scale: 74, rot: 0.08, phase: 5.2,
          stars: [[-0.68, 0.18], [-0.24, -0.36], [0.22, -0.24], [0.36, 0.22], [-0.18, 0.38], [0.72, -0.12], [0.78, 0.28], [-0.58, -0.18]],
          edges: [[0, 1], [1, 2], [2, 3], [3, 4], [4, 0], [0, 7], [7, 1], [2, 5], [5, 6], [6, 3]],
          lead: 1,
        },
      ];

      function resize() {
        dpr = Math.min(window.devicePixelRatio || 1, 2);
        w = window.innerWidth;
        h = window.innerHeight;
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }

      window.addEventListener('resize', resize);
      window.addEventListener('pointermove', (e) => {
        if (!w || !h) return;
        pointer.tx = ((e.clientX / w) - 0.5) * 28;
        pointer.ty = ((e.clientY / h) - 0.5) * 22;
      }, { passive: true });

      function drawZodiacConstellations() {
        const sizeScale = Math.max(0.62, Math.min(1.18, Math.min(w, h) / 760));
        ctx.save();
        ctx.textAlign = 'center';
        ctx.font = '500 10px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

        for (const c of zodiac) {
          // Stay anchored in place with very gentle slow-motion breathing & sway
          const bobX = Math.sin(t * 0.18 + c.phase) * 4.5;
          const bobY = Math.cos(t * 0.14 + c.phase * 1.3) * 5.0;
          const ox = c.x * w + bobX - pointer.x * 0.24;
          const oy = c.y * h + bobY - pointer.y * 0.24;
          const breathe = 1 + Math.sin(t * 0.22 + c.phase) * 0.025;
          const sc = c.scale * sizeScale * breathe;
          const starScale = 0.86 + (c.scale / 138) * 0.36;
          const rot = c.rot + Math.sin(t * 0.16 + c.phase) * 0.042;
          const cosR = Math.cos(rot);
          const sinR = Math.sin(rot);

          const pts = c.stars.map(([sx, sy]) => [
            ox + (sx * cosR - sy * sinR) * sc,
            oy + (sx * sinR + sy * cosR) * sc,
          ]);

          // Gently breathing constellation lines
          const lineAlpha = 0.21 + Math.sin(t * 0.35 + c.phase) * 0.06;
          ctx.strokeStyle = \`rgba(125, 211, 252, \${lineAlpha.toFixed(3)})\`;
          ctx.lineWidth = 1.0;
          ctx.beginPath();
          for (const [a, b] of c.edges) {
            ctx.moveTo(pts[a][0], pts[a][1]);
            ctx.lineTo(pts[b][0], pts[b][1]);
          }
          ctx.stroke();

          // Constellation star nodes with slow propagating shimmer wave
          for (let i = 0; i < pts.length; i++) {
            const [px, py] = pts[i];
            const isLead = i === c.lead;
            const pulse = 0.72 + Math.sin(t * 0.95 - i * 0.7 + c.phase) * 0.28;
            const r = (isLead ? 3.0 : 1.75) * starScale;

            const sg = ctx.createRadialGradient(px, py, 0, px, py, r * 4.6);
            sg.addColorStop(0, isLead ? \`rgba(240, 249, 255, \${(0.95 * pulse).toFixed(3)})\` : \`rgba(186, 230, 253, \${(0.78 * pulse).toFixed(3)})\`);
            sg.addColorStop(0.35, \`rgba(56, 189, 248, \${(0.34 * pulse).toFixed(3)})\`);
            sg.addColorStop(1, 'rgba(3, 9, 20, 0)');
            ctx.fillStyle = sg;
            ctx.beginPath();
            ctx.arc(px, py, r * 4.6, 0, Math.PI * 2);
            ctx.fill();

            ctx.fillStyle = isLead ? '#f0f9ff' : '#bae6fd';
            ctx.beginPath();
            ctx.arc(px, py, r, 0, Math.PI * 2);
            ctx.fill();
          }

          // Subtle monogram label beneath the constellation
          ctx.fillStyle = 'rgba(186, 230, 253, 0.40)';
          ctx.fillText(c.name, ox, oy + sc * 0.92 + 18);
        }
        ctx.restore();
      }

      function drawSoftEllipse(x, y, rx, ry, rot, c0, c1) {
        ctx.save();
        ctx.translate(x, y);
        ctx.rotate(rot);
        ctx.scale(rx, ry);
        const g = ctx.createRadialGradient(0, 0, 0, 0, 0, 1);
        g.addColorStop(0, c0);
        if (c1) g.addColorStop(0.5, c1);
        g.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(0, 0, 1, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      function drawNebula(cx, cy, r) {
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(Math.sin(t * 0.06) * 0.045);

        // 1) Rich multi-hue gas clouds using source-over so colors never clip to white
        ctx.globalCompositeOperation = 'source-over';
        for (const c of cloudSpecs) {
          const breathe = 1 + Math.sin(t * c.speed + c.phase) * 0.07;
          const x = (c.ox + Math.sin(t * c.speed * 0.65 + c.phase) * 0.028) * r;
          const y = (c.oy + Math.cos(t * c.speed * 0.6 + c.phase) * 0.022) * r;
          const [rr, gg, bb] = c.rgb;
          drawSoftEllipse(
            x, y,
            c.rx * r * breathe,
            c.ry * r * breathe,
            c.rot + Math.sin(t * 0.1 + c.phase) * c.rotDrift,
            \`rgba(\${rr}, \${gg}, \${bb}, \${c.a.toFixed(3)})\`,
            \`rgba(\${rr}, \${gg}, \${bb}, \${(c.a * 0.44).toFixed(3)})\`
          );
        }

        // 2) Sculpted dark dust canyons slicing softly through the gas wings
        for (const d of dustRifts) {
          const x = (d.ox + Math.sin(t * d.speed + d.phase) * 0.02) * r;
          const y = (d.oy + Math.cos(t * d.speed * 0.8 + d.phase) * 0.018) * r;
          drawSoftEllipse(
            x, y,
            d.rx * r,
            d.ry * r,
            d.rot + Math.sin(t * 0.05 + d.phase) * 0.04,
            \`rgba(3, 9, 20, \${d.a.toFixed(3)})\`,
            \`rgba(4, 12, 26, \${(d.a * 0.45).toFixed(3)})\`
          );
        }

        // 3) Vivid translucent ionized ridges along the dark rift edges
        for (const wv of wispyRidges) {
          const pulse = 0.86 + Math.sin(t * wv.speed + wv.phase) * 0.14;
          const x = (wv.ox + Math.cos(t * wv.speed * 0.5 + wv.phase) * 0.018) * r;
          const y = (wv.oy + Math.sin(t * wv.speed * 0.45 + wv.phase) * 0.015) * r;
          const [rr, gg, bb] = wv.rgb;
          drawSoftEllipse(
            x, y,
            wv.rx * r * pulse,
            wv.ry * r * pulse,
            wv.rot,
            \`rgba(\${rr}, \${gg}, \${bb}, \${(wv.a * pulse).toFixed(3)})\`,
            \`rgba(\${rr}, \${gg}, \${bb}, \${(wv.a * 0.35 * pulse).toFixed(3)})\`
          );
        }

        // 4) Young twinkling stars gleaming inside the nebula
        for (const s of nebulaStars) {
          const px = s.ox * r;
          const py = s.oy * r;
          const tw = 0.72 + Math.sin(t * s.twSpeed + s.tw) * 0.28;
          ctx.fillStyle = \`hsla(\${s.hue}, \${s.sat}%, \${s.light}%, \${(s.alpha * tw).toFixed(3)})\`;
          ctx.beginPath();
          ctx.arc(px, py, s.size, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.restore();
      }

      function drawFrame() {
        pointer.x += (pointer.tx - pointer.x) * 0.055;
        pointer.y += (pointer.ty - pointer.y) * 0.055;

        const cx = w * 0.5 + pointer.x;
        const cy = h * 0.5 + pointer.y;
        const minDim = Math.min(w, h);
        const coreR = Math.max(76, Math.min(156, minDim * 0.175));

        ctx.clearRect(0, 0, w, h);

        // Background starfield with subtle twinkle
        for (const s of stars) {
          const sx = s.x * w - pointer.x * 0.18;
          const sy = s.y * h - pointer.y * 0.18;
          const a = s.a * (0.78 + Math.sin(t * 1.1 + s.tw) * 0.22);
          ctx.fillStyle = \`rgba(224, 242, 254, \${a.toFixed(3)})\`;
          ctx.beginPath();
          ctx.arc(sx, sy, s.r, 0, Math.PI * 2);
          ctx.fill();
        }

        // Stationary, variably sized zodiac constellations in slow motion
        drawZodiacConstellations();

        // Subtle outer calibration ring with radial ticks
        const calR = coreR * 2.38;
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(t * 0.032);
        ctx.strokeStyle = 'rgba(125, 211, 252, 0.11)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(0, 0, calR, 0, Math.PI * 2);
        ctx.stroke();
        for (let i = 0; i < 48; i++) {
          const a = (i / 48) * Math.PI * 2;
          const len = i % 6 === 0 ? 11 : 4.5;
          ctx.beginPath();
          ctx.moveTo(Math.cos(a) * (calR - len * 0.5), Math.sin(a) * (calR - len * 0.5));
          ctx.lineTo(Math.cos(a) * (calR + len * 0.5), Math.sin(a) * (calR + len * 0.5));
          ctx.strokeStyle = i % 6 === 0 ? 'rgba(103, 232, 249, 0.34)' : 'rgba(125, 211, 252, 0.12)';
          ctx.stroke();
        }
        ctx.restore();

        // Pulsating harmonic circle wave rings around the nebula
        const ringCount = 9;
        for (let i = 0; i < ringCount; i++) {
          const norm = i / (ringCount - 1);
          const pulse = Math.sin(t * 0.72 - i * 0.62) * (6 + norm * 8);
          const baseR = coreR * (1.22 + norm * 1.85) + pulse;
          const phase = t * (0.48 - norm * 0.18) + i * 0.65;
          const alpha = (1 - norm * 0.72) * 0.38;
          ctx.beginPath();
          const steps = 128;
          for (let j = 0; j <= steps; j++) {
            const a = (j / steps) * Math.PI * 2;
            const wave =
              Math.sin(a * 3 + phase) * (4 + norm * 9) +
              Math.cos(a * 6 - phase * 1.15) * (2 + norm * 4.5);
            const rr = baseR + wave;
            const px = cx + Math.cos(a) * rr;
            const py = cy + Math.sin(a) * rr;
            if (j === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
          }
          ctx.closePath();
          ctx.strokeStyle = i % 3 === 0
            ? \`rgba(45, 212, 191, \${(alpha * 0.92).toFixed(3)})\`
            : i % 2 === 0
              ? \`rgba(34, 211, 238, \${alpha.toFixed(3)})\`
              : \`rgba(129, 140, 248, \${(alpha * 0.85).toFixed(3)})\`;
          ctx.lineWidth = i < 2 ? 1.45 : 0.95;
          ctx.stroke();
        }

        // Calm orbital starlight particles framing the nebula
        for (const p of orbiters) {
          if (!reduced) p.angle += p.speed;
          const dist = coreR * (p.shell * 3.85);
          const lx = Math.cos(p.angle) * dist;
          const ly = Math.sin(p.angle) * dist * 0.72;
          const cosT = Math.cos(p.tilt);
          const sinT = Math.sin(p.tilt);
          const px = cx + lx * cosT - ly * sinT;
          const py = cy + lx * sinT + ly * cosT;
          ctx.fillStyle = \`hsla(\${p.hue}, 92%, 78%, \${(p.alpha * 0.8).toFixed(3)})\`;
          ctx.beginPath();
          ctx.arc(px, py, p.size, 0, Math.PI * 2);
          ctx.fill();
        }

        // Vivid sculpted irregular nebula centerpiece
        drawNebula(cx, cy, coreR * 1.48);

        if (!reduced) {
          t += 0.016;
          requestAnimationFrame(drawFrame);
        }
      }

      resize();
      drawFrame();
    })();
  </script>
</body>
</html>
EOF
    chown "${ftp_user}:www-data" "$page_path"
    chmod 0640 "$page_path"
  fi
}

ensure_domain_404() {
  local domain="$1"
  local ftp_user="$2"
  local home_dir="$3"
  local restart_if_changed="${4:-false}"
  local page_path="${home_dir}/WWW/public/404.html"
  local server_js="${home_dir}/WWW/server.js"
  local safe_domain
  safe_domain="$(html_escape "$domain")"

  # Write/refresh the managed astral wave gravity hole 404 page (never overwrite a user-customized 404.html)
  if [[ ! -f "$page_path" ]] || grep -q 'astral-wave-404' "$page_path" 2>/dev/null; then
    install -d -m 0750 -o "$ftp_user" -g www-data "${home_dir}/WWW/public"
    cat > "$page_path" <<EOF
<!DOCTYPE html>
<!-- Managed by 01.install.system.sh: astral-wave-404 -->
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>404 — Beyond the Horizon | ${safe_domain}</title>
  <style>
    :root {
      --bg-deep: #030914;
      --bg-mid: #07172b;
      --cyan: #22d3ee;
      --glacier: #38bdf8;
      --teal: #2dd4bf;
      --ice: #f0f9ff;
      --muted: #94b1c9;
      --line: rgba(56, 189, 248, 0.28);
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      width: 100%;
      height: 100%;
      overflow-x: hidden;
      background: radial-gradient(circle at 50% 50%, #0b2440 0%, var(--bg-mid) 36%, var(--bg-deep) 78%);
      color: var(--ice);
      font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    canvas#astral {
      position: fixed;
      inset: 0;
      width: 100%;
      height: 100%;
      display: block;
      z-index: 0;
    }
    .scrim {
      position: fixed;
      inset: 0;
      background:
        radial-gradient(circle at 50% 50%, rgba(3, 9, 20, 0.62) 0%, rgba(3, 9, 20, 0.26) 36%, rgba(3, 9, 20, 0.55) 100%);
      pointer-events: none;
      z-index: 1;
    }
    main {
      position: relative;
      z-index: 2;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      text-align: center;
      padding: 2rem 1.5rem;
    }
    .meta {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.78rem;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: #7dd3fc;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: center;
      gap: 0.65rem;
      margin-bottom: 1rem;
      text-shadow: 0 2px 14px rgba(3, 9, 20, 0.9);
    }
    .sep { color: rgba(125, 211, 252, 0.45); }
    .code {
      font-size: clamp(5.5rem, 17vw, 10.5rem);
      font-weight: 800;
      line-height: 0.92;
      letter-spacing: -0.05em;
      background: linear-gradient(180deg, #f0f9ff 10%, #7dd3fc 58%, #22d3ee 100%);
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
      filter: drop-shadow(0 0 28px rgba(34, 211, 238, 0.35));
      margin-bottom: 1.15rem;
    }
    h1 {
      font-size: clamp(1.45rem, 3.2vw, 2.15rem);
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--ice);
      text-shadow: 0 2px 18px rgba(3, 9, 20, 0.95);
      margin-bottom: 0.75rem;
    }
    p {
      max-width: 31rem;
      font-size: 1rem;
      line-height: 1.6;
      color: #c8def0;
      text-shadow: 0 2px 14px rgba(3, 9, 20, 0.95);
      margin-bottom: 2rem;
    }
    .path-hint {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      color: #67e8f9;
      word-break: break-all;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: center;
      gap: 0.85rem;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      padding: 0.7rem 1.55rem;
      border-radius: 999px;
      font-size: 0.92rem;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
      transition: transform 160ms ease, background-color 160ms ease, box-shadow 160ms ease, border-color 160ms ease;
    }
    .btn:focus-visible {
      outline: 2px solid #e0f2fe;
      outline-offset: 3px;
    }
    .btn-primary {
      background: linear-gradient(135deg, #38bdf8 0%, #22d3ee 55%, #2dd4bf 100%);
      color: #03131f;
      border: 1px solid rgba(240, 249, 255, 0.4);
      box-shadow: 0 0 24px rgba(34, 211, 238, 0.35);
    }
    .btn-primary:hover {
      transform: translateY(-1px);
      box-shadow: 0 0 34px rgba(34, 211, 238, 0.55);
    }
    .btn-ghost {
      background: rgba(7, 23, 43, 0.65);
      color: #e0f2fe;
      border: 1px solid var(--line);
      backdrop-filter: blur(8px);
    }
    .btn-ghost:hover {
      transform: translateY(-1px);
      background: rgba(14, 38, 66, 0.85);
      border-color: rgba(34, 211, 238, 0.6);
    }
    @media (prefers-reduced-motion: reduce) {
      .btn { transition: none; }
    }
  </style>
</head>
<body>
  <canvas id="astral" aria-hidden="true"></canvas>
  <div class="scrim" aria-hidden="true"></div>
  <main>
    <div class="meta">
      <span>HTTP 404</span>
      <span class="sep" aria-hidden="true">·</span>
      <span>Unmapped Coordinate</span>
      <span class="sep" aria-hidden="true">·</span>
      <span>${safe_domain}</span>
    </div>
    <div class="code" aria-label="404">404</div>
    <h1>Beyond the Event Horizon</h1>
    <p>
      The path <span class="path-hint" id="bad-path">you requested</span> does not exist on this server or drifted out of orbit.
    </p>
    <div class="actions">
      <a class="btn btn-primary" href="/">Return Home</a>
      <button class="btn btn-ghost" type="button" id="go-back">Go Back</button>
    </div>
  </main>
  <script>
    (() => {
      const pathEl = document.getElementById('bad-path');
      if (pathEl && window.location && window.location.pathname) {
        pathEl.textContent = window.location.pathname;
      }
      const backBtn = document.getElementById('go-back');
      if (backBtn) {
        backBtn.addEventListener('click', () => {
          if (window.history.length > 1) window.history.back();
          else window.location.href = '/';
        });
      }

      const canvas = document.getElementById('astral');
      if (!canvas || !canvas.getContext) return;
      const ctx = canvas.getContext('2d');
      const reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

      let w = 0, h = 0, dpr = 1, t = 0;
      const pointer = { x: 0, y: 0, tx: 0, ty: 0 };

      const particles = Array.from({ length: 140 }, (_, i) => ({
        angle: (i / 140) * Math.PI * 2 + Math.random() * 0.4,
        radius: 0.14 + Math.random() * 0.56,
        speed: 0.002 + Math.random() * 0.0045,
        pull: 0.00055 + Math.random() * 0.0009,
        size: 0.8 + Math.random() * 1.9,
        hue: Math.random() > 0.4 ? 190 : 172,
        alpha: 0.35 + Math.random() * 0.6,
      }));

      const stars = Array.from({ length: 95 }, () => ({
        x: Math.random(),
        y: Math.random(),
        r: 0.5 + Math.random() * 1.2,
        a: 0.2 + Math.random() * 0.55,
      }));

      function resize() {
        dpr = Math.min(window.devicePixelRatio || 1, 2);
        w = window.innerWidth;
        h = window.innerHeight;
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }

      window.addEventListener('resize', resize);
      window.addEventListener('pointermove', (e) => {
        if (!w || !h) return;
        pointer.tx = ((e.clientX / w) - 0.5) * 34;
        pointer.ty = ((e.clientY / h) - 0.5) * 26;
      }, { passive: true });

      function drawFrame() {
        pointer.x += (pointer.tx - pointer.x) * 0.06;
        pointer.y += (pointer.ty - pointer.y) * 0.06;

        const cx = w * 0.5 + pointer.x;
        const cy = h * 0.5 + pointer.y;
        const minDim = Math.min(w, h);
        const holeR = Math.max(76, Math.min(158, minDim * 0.16));

        ctx.clearRect(0, 0, w, h);

        // Background starfield
        for (const s of stars) {
          const sx = s.x * w - pointer.x * 0.25;
          const sy = s.y * h - pointer.y * 0.25;
          ctx.fillStyle = \`rgba(224, 242, 254, \${s.a})\`;
          ctx.beginPath();
          ctx.arc(sx, sy, s.r, 0, Math.PI * 2);
          ctx.fill();
        }

        // Outer astral nebula bloom (cool cyan & glacier blue)
        const bloom = ctx.createRadialGradient(cx, cy, holeR * 0.85, cx, cy, minDim * 0.62);
        bloom.addColorStop(0, 'rgba(34, 211, 238, 0.26)');
        bloom.addColorStop(0.28, 'rgba(56, 189, 248, 0.12)');
        bloom.addColorStop(0.58, 'rgba(45, 212, 191, 0.05)');
        bloom.addColorStop(1, 'rgba(3, 9, 20, 0)');
        ctx.fillStyle = bloom;
        ctx.fillRect(0, 0, w, h);

        // Fine polar coordinate hairlines
        ctx.save();
        ctx.translate(cx, cy);
        ctx.strokeStyle = 'rgba(125, 211, 252, 0.08)';
        ctx.lineWidth = 1;
        for (let i = 0; i < 12; i++) {
          const ang = (i / 12) * Math.PI * 2 + t * 0.03;
          ctx.beginPath();
          ctx.moveTo(Math.cos(ang) * holeR * 1.12, Math.sin(ang) * holeR * 1.12);
          ctx.lineTo(Math.cos(ang) * minDim * 0.72, Math.sin(ang) * minDim * 0.72);
          ctx.stroke();
        }
        ctx.restore();

        // Concentric astral gravity wave rings
        const ringCount = 11;
        for (let i = 0; i < ringCount; i++) {
          const norm = i / (ringCount - 1);
          const baseR = holeR * (1.16 + norm * 2.45);
          const phase = t * (0.9 - norm * 0.35) + i * 0.55;
          const alpha = (1 - norm * 0.78) * 0.48;
          ctx.beginPath();
          const steps = 128;
          for (let j = 0; j <= steps; j++) {
            const a = (j / steps) * Math.PI * 2;
            const wave =
              Math.sin(a * 4 + phase) * (5 + norm * 14) +
              Math.cos(a * 7 - phase * 1.3) * (3 + norm * 7);
            const r = baseR + wave;
            const px = cx + Math.cos(a) * r;
            const py = cy + Math.sin(a) * r * (0.96 - norm * 0.06);
            if (j === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
          }
          ctx.closePath();
          ctx.strokeStyle = i % 2 === 0
            ? \`rgba(34, 211, 238, \${alpha.toFixed(3)})\`
            : \`rgba(96, 165, 250, \${(alpha * 0.85).toFixed(3)})\`;
          ctx.lineWidth = i < 2 ? 1.8 : 1.05;
          ctx.stroke();
        }

        // Curved accretion light arcs
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(-0.24 + Math.sin(t * 0.4) * 0.04);
        for (let k = 0; k < 3; k++) {
          const rx = holeR * (1.42 + k * 0.24);
          const ry = holeR * (0.42 + k * 0.08);
          ctx.beginPath();
          ctx.ellipse(0, 0, rx, ry, 0, t * (0.5 - k * 0.12), t * (0.5 - k * 0.12) + Math.PI * 1.25);
          ctx.strokeStyle = k === 0
            ? 'rgba(224, 242, 254, 0.72)'
            : k === 1
              ? 'rgba(34, 211, 238, 0.55)'
              : 'rgba(45, 212, 191, 0.35)';
          ctx.lineWidth = k === 0 ? 2.4 : 1.4;
          ctx.stroke();
        }
        ctx.restore();

        // Inward spiraling starlight particles
        for (const p of particles) {
          if (!reduced) {
            p.angle += p.speed * (0.45 / Math.max(0.14, p.radius));
            p.radius -= p.pull;
            if (p.radius <= 0.11) {
              p.radius = 0.52 + Math.random() * 0.2;
              p.angle = Math.random() * Math.PI * 2;
            }
          }
          const dist = holeR * (p.radius * 7.6);
          const px = cx + Math.cos(p.angle) * dist;
          const py = cy + Math.sin(p.angle) * dist * 0.92;
          const fade = Math.min(1, (p.radius - 0.1) * 6) * p.alpha;
          ctx.fillStyle = \`hsla(\${p.hue}, 96%, 76%, \${fade.toFixed(3)})\`;
          ctx.beginPath();
          ctx.arc(px, py, p.size, 0, Math.PI * 2);
          ctx.fill();
        }

        // Event horizon obsidian core + razor cyan halo
        const halo = ctx.createRadialGradient(cx, cy, holeR * 0.92, cx, cy, holeR * 1.24);
        halo.addColorStop(0, 'rgba(240, 249, 255, 0.92)');
        halo.addColorStop(0.22, 'rgba(34, 211, 238, 0.72)');
        halo.addColorStop(0.55, 'rgba(56, 189, 248, 0.22)');
        halo.addColorStop(1, 'rgba(3, 9, 20, 0)');
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(cx, cy, holeR * 1.24, 0, Math.PI * 2);
        ctx.fill();

        const core = ctx.createRadialGradient(cx, cy, holeR * 0.15, cx, cy, holeR);
        core.addColorStop(0, '#01040a');
        core.addColorStop(0.84, '#020712');
        core.addColorStop(1, '#082038');
        ctx.fillStyle = core;
        ctx.beginPath();
        ctx.arc(cx, cy, holeR, 0, Math.PI * 2);
        ctx.fill();

        ctx.strokeStyle = 'rgba(186, 230, 253, 0.65)';
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(cx, cy, holeR + 1, 0, Math.PI * 2);
        ctx.stroke();

        if (!reduced) {
          t += 0.016;
          requestAnimationFrame(drawFrame);
        }
      }

      resize();
      drawFrame();
    })();
  </script>
</body>
</html>
EOF
    chown "${ftp_user}:www-data" "$page_path"
    chmod 0640 "$page_path"
  fi

  # Inject custom 404 handler into existing WWW/server.js if not present yet
  if [[ -f "$server_js" ]] && ! grep -q '// BEGIN CUSTOM 404 HANDLER' "$server_js" 2>/dev/null; then
    local bak_dir="/var/backups/hosted-domains/${domain}"
    install -d -m 0750 -o root -g root "$bak_dir"
    local bak_file="${bak_dir}/server.js.404-$(date -u +%Y%m%dT%H%M%SZ).bak"
    cp -p "$server_js" "$bak_file"

    if SERVER_JS="$server_js" node -e '
const fs = require("fs");
const p = process.env.SERVER_JS;
let src = fs.readFileSync(p, "utf8");
const block = `// BEGIN CUSTOM 404 HANDLER
app.use((req, res) => {
  const accepts = req.headers.accept || "";
  if (req.path === "/api" || req.path.startsWith("/api/") || (accepts.includes("application/json") && !accepts.includes("text/html"))) {
    return res.status(404).json({ ok: false, error: "Not Found", path: req.originalUrl });
  }
  const custom404 = path.join(__dirname, "public", "404.html");
  if (fs.existsSync(custom404)) {
    return res.status(404).sendFile(custom404);
  }
  return res.status(404).send("404 Not Found");
});
// END CUSTOM 404 HANDLER\n`;
if (src.includes("app.use((err, _req, res, _next)")) {
  src = src.replace("app.use((err, _req, res, _next)", block + "\napp.use((err, _req, res, _next)");
} else if (src.includes("app.listen(")) {
  src = src.replace("app.listen(", block + "\napp.listen(");
} else {
  src += "\n" + block;
}
fs.writeFileSync(p, src, "utf8");
' && node --check "$server_js"; then
      chown "root:${ftp_user}" "$server_js"
      has_cmd setfacl && setfacl -b "$server_js" || true
      chmod 0640 "$server_js"
      if [[ "$restart_if_changed" == "true" ]]; then
        if ! systemctl restart "node-${ftp_user}.service"; then
          cp -p "$bak_file" "$server_js"
          chown "root:${ftp_user}" "$server_js"
          has_cmd setfacl && setfacl -b "$server_js" || true
          chmod 0640 "$server_js"
          systemctl restart "node-${ftp_user}.service" || true
          warn "Failed restarting node-${ftp_user}.service after 404 handler injection — restored backup."
        fi
      fi
    else
      cp -p "$bak_file" "$server_js"
      chown "root:${ftp_user}" "$server_js"
      has_cmd setfacl && setfacl -b "$server_js" || true
      chmod 0640 "$server_js"
      warn "Could not safely inject custom 404 handler into ${server_js} — restored backup."
    fi
  fi
}

configure_domain_logging() {
  local ftp_user="$1"
  local home_dir="$2"

  install -d -m 0750 -o root -g "$ftp_user" "${home_dir}/LOG"
  # Grant syslog traverse (+rx) on LOG/ without opening it to other users
  setfacl -m "u:syslog:rx" "${home_dir}/LOG" 2>/dev/null || chmod 0751 "${home_dir}/LOG"

  install -d -m 2750 -o www-data -g "$ftp_user" "${home_dir}/LOG/nginx"
  install -d -m 0750 -o "$ftp_user" -g "$ftp_user" "${home_dir}/LOG/node"
  install -d -m 0750 -o syslog -g "$ftp_user" "${home_dir}/LOG/ftp"
  install -d -m 0775 -o root -g syslog "${home_dir}/dev"

  # Pre-create log files with exact ownership so systemd/nginx/rsyslog never create root-owned files
  touch "${home_dir}/LOG/ftp/sftp.log"
  chown syslog:"$ftp_user" "${home_dir}/LOG/ftp/sftp.log"
  chmod 0640 "${home_dir}/LOG/ftp/sftp.log"

  touch "${home_dir}/LOG/nginx/access.log" "${home_dir}/LOG/nginx/error.log"
  chown www-data:"$ftp_user" "${home_dir}/LOG/nginx/access.log" "${home_dir}/LOG/nginx/error.log"
  chmod 0640 "${home_dir}/LOG/nginx/access.log" "${home_dir}/LOG/nginx/error.log"

  touch "${home_dir}/LOG/node/app.log" "${home_dir}/LOG/node/error.log"
  chown "${ftp_user}:${ftp_user}" "${home_dir}/LOG/node/app.log" "${home_dir}/LOG/node/error.log"
  chmod 0640 "${home_dir}/LOG/node/app.log" "${home_dir}/LOG/node/error.log"

  # Capture BOTH chrooted internal-sftp (/dev/log socket) AND parent sshd auth/session events for this user
  cat > "/etc/rsyslog.d/30-sftp-${ftp_user}.conf" <<EOF
input(type="imuxsock" Socket="${home_dir}/dev/log" CreatePath="on" Ruleset="sftp_${ftp_user}")

ruleset(name="sftp_${ftp_user}") {
    action(
        type="omfile"
        file="${home_dir}/LOG/ftp/sftp.log"
        fileOwner="syslog"
        fileGroup="${ftp_user}"
        fileCreateMode="0640"
    )
}

if (\$programname == 'sshd' or \$programname == 'internal-sftp' or \$syslogfacility-text == 'local6') and (\$msg contains '${ftp_user}') then {
    action(
        type="omfile"
        file="${home_dir}/LOG/ftp/sftp.log"
        fileOwner="syslog"
        fileGroup="${ftp_user}"
        fileCreateMode="0640"
    )
}
EOF
}

# --- Ensure 'ubuntu' User Keypair-Only SSH ---
ensure_ubuntu_keypair() {
  header "Checking 'ubuntu' User SSH Keypair Security"
  if ! id ubuntu >/dev/null 2>&1; then
    info "User 'ubuntu' not present; skipping ubuntu keypair check."
    return 0
  fi

  local u_auth="/home/ubuntu/.ssh/authorized_keys"
  local existing_keys=0
  existing_keys="$(count_active_keys "$u_auth")"

  if [[ "$existing_keys" -eq 0 ]]; then
    warn "No SSH public key found for 'ubuntu' in ${u_auth}!"
    echo "Before disabling password SSH logins, you MUST install an SSH public key for 'ubuntu'."
    print_mac_keygen_instructions "ubuntu" "ubuntu@$(hostname -f 2>/dev/null || echo server)"
    local pubkey=""
    while true; do
      read -r -p "Paste the public SSH key for 'ubuntu': " pubkey
      if validate_ssh_pubkey "$pubkey"; then
        break
      fi
      err "Invalid SSH public key format (expected ssh-ed25519 / ssh-rsa / ecdsa-sha2-*)."
    done
    install -d -m 0700 -o ubuntu -g ubuntu /home/ubuntu/.ssh
    echo "$pubkey" >> "$u_auth"
    chown ubuntu:ubuntu "$u_auth"
    chmod 0600 "$u_auth"
    ok "Added SSH public key for 'ubuntu'."
  else
    install -d -m 0700 -o ubuntu -g ubuntu /home/ubuntu/.ssh
    chown ubuntu:ubuntu "$u_auth"
    chmod 0600 "$u_auth"
    ok "Verified 'ubuntu' has ${existing_keys} SSH public key(s) in ${u_auth}."
  fi

  # Lock ubuntu password so password login is impossible even outside sshd
  passwd -l ubuntu >/dev/null 2>&1 || true
  ok "Locked password authentication on 'ubuntu' account."
}

# --- Base Infrastructure Installation ---
setup_base_infrastructure() {
  header "Installing & Hardening Base Infrastructure (Option 1 — ${SCRIPT_VERSION})"

  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y \
    openssh-server nginx fail2ban certbot python3-certbot-nginx \
    openssl libssl-dev ca-certificates logrotate rsyslog ufw \
    curl gnupg acl unattended-upgrades lsb-release libatomic1

  # Install or upgrade to Node.js 26.x Active LTS (supported until Apr 2029)
  local install_node=false
  local prev_node_major=""
  if ! has_cmd node; then
    install_node=true
  else
    prev_node_major="$(node -v | sed 's/^v//' | cut -d. -f1)"
    if [[ "$prev_node_major" =~ ^[0-9]+$ && "$prev_node_major" -lt 26 ]]; then
      install_node=true
    fi
  fi
  if [[ "$install_node" == true ]]; then
    if [[ -n "$prev_node_major" ]]; then
      info "Upgrading Node.js v${prev_node_major}.x -> 26.x Active LTS from NodeSource..."
    else
      info "Installing Node.js 26.x Active LTS from NodeSource..."
    fi
    curl -fsSL https://deb.nodesource.com/setup_26.x | bash -
    apt-get install -y nodejs
    hash -r
    if [[ -n "$prev_node_major" ]]; then
      # Restart existing per-domain Node services so they pick up the upgraded runtime
      while IFS= read -r unit; do
        [[ -n "$unit" ]] || continue
        systemctl restart "$unit" && ok "Restarted ${unit} on Node.js $(node -v)." || warn "Failed restarting ${unit} — check: journalctl -u ${unit} -n 30"
      done < <(systemctl list-units --type=service --state=active --no-legend 'node-*.service' 2>/dev/null | awk '{print $1}')
      info "If any deployed API uses native C++ npm addons (e.g. bcrypt, better-sqlite3), run 'npm rebuild' inside that folder (or re-run 04.add.service.sh)."
    fi
  fi
  ok "Node.js $(node -v) & npm $(npm -v) ready."

  # Create SFTP group & root-owned AuthorizedKeysFile directory
  groupadd -f "$SFTP_GROUP"
  install -d -m 0755 -o root -g root "$AUTH_KEYS_DIR"
  install -d -m 0755 -o root -g root "$REGISTRY_DIR"

  # Ensure ubuntu user has a valid keypair before locking down SSH passwords
  ensure_ubuntu_keypair

  # Backup /etc/ssh/sshd_config so any failure restores the previous working config
  local sshd_bak
  sshd_bak="$(mktemp /tmp/sshd_config.bak.XXXXXX)"
  cp -p /etc/ssh/sshd_config "$sshd_bak"

  # Check if SSH lockdown is already written AND actively enforced by sshd -T
  local cur_root_login cur_pw_auth cur_auth_methods ssh_already_hardened=false
  cur_root_login="$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2; exit}' || true)"
  cur_pw_auth="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2; exit}' || true)"
  cur_auth_methods="$(sshd -T 2>/dev/null | awk '$1=="authenticationmethods"{print $2; exit}' || true)"
  if [[ -f /etc/ssh/sshd_config.d/01-hardening.conf ]] && \
     [[ "$cur_root_login" == "no" && "$cur_pw_auth" == "no" && "$cur_auth_methods" == "publickey" ]]; then
    ssh_already_hardened=true
  fi

  local confirm_ssh_lock="n"
  if [[ "$ssh_already_hardened" == true ]]; then
    rm -f /etc/ssh/sshd_config.d/10-hardening.conf
    ok "SSH lockdown already active (/etc/ssh/sshd_config.d/01-hardening.conf: PermitRootLogin=no, PasswordAuthentication=no, AuthenticationMethods=publickey) — skipping prompt."
  else
    # If 01-hardening.conf already exists on disk but sshd -T is not enforcing it, show why
    if [[ -f /etc/ssh/sshd_config.d/01-hardening.conf ]]; then
      warn "/etc/ssh/sshd_config.d/01-hardening.conf exists, but effective sshd -T differs:"
      info "Current sshd -T: PermitRootLogin=${cur_root_login:-?}, PasswordAuthentication=${cur_pw_auth:-?}, AuthenticationMethods=${cur_auth_methods:-?}"
      if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config 2>/dev/null; then
        warn "/etc/ssh/sshd_config is missing 'Include /etc/ssh/sshd_config.d/*.conf' — drop-in rules are ignored!"
      fi
      local conflicts
      conflicts="$(grep -rnE '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|AuthenticationMethods)\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null | grep -v '/01-hardening.conf:' || true)"
      if [[ -n "$conflicts" ]]; then
        info "Other matching directives (OpenSSH uses first match):"
        echo "$conflicts" | sed 's/^/    /'
      fi
    fi

    # Warn explicitly and ask confirmation before writing global SSH lockdown (PermitRootLogin no + PasswordAuthentication no)
    echo -e "\n${YELLOW}${BOLD}--- WARNING: SSH Lockdown Configuration (/etc/ssh/sshd_config.d/01-hardening.conf) ---${NC}"
    echo -e "  This step will write the following rules and reload ${BOLD}ssh${NC}:"
    echo -e "    • ${BOLD}PermitRootLogin no${NC}           -> blocks 'root' from ALL direct SSH and SFTP logins."
    echo -e "    • ${BOLD}PasswordAuthentication no${NC}    -> disables password SSH/SFTP logins for ALL users."
    echo -e "    • ${BOLD}AuthenticationMethods publickey${NC} -> requires an SSH keypair for every login."
    if ! id ubuntu >/dev/null 2>&1; then
      echo -e "  ${RED}${BOLD}CRITICAL:${NC} User 'ubuntu' does NOT exist on this server. Make sure another sudo-capable user has a working SSH keypair before blocking root!${NC}"
    else
      echo -e "  ${CYAN}Safety check:${NC} Keep this terminal open! Before closing it, test your 'ubuntu' keypair login in a SECOND terminal:"
      echo -e "    ${GREEN}ssh -i ~/.ssh/<your_ubuntu_key> ubuntu@<server_ip>${NC}"
    fi
    echo -e "${YELLOW}------------------------------------------------------------------------------------------${NC}"

    read -r -p "Apply PermitRootLogin no + PasswordAuthentication no now? [y/N]: " confirm_ssh_lock
    if [[ "$confirm_ssh_lock" =~ ^[Yy]$ ]]; then
      # Ensure Include /etc/ssh/sshd_config.d/*.conf sits at the top before any overriding directive (first-match-wins)
      if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config 2>/dev/null; then
        { echo "Include /etc/ssh/sshd_config.d/*.conf"; cat "$sshd_bak"; } > /etc/ssh/sshd_config
        info "Added 'Include /etc/ssh/sshd_config.d/*.conf' to top of /etc/ssh/sshd_config."
      else
        local first_inc first_dir
        first_inc="$(grep -nE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config | head -n1 | cut -d: -f1)"
        first_dir="$(grep -nE '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|AuthenticationMethods)\b' /etc/ssh/sshd_config | head -n1 | cut -d: -f1 || true)"
        if [[ -n "$first_inc" && -n "$first_dir" && "$first_dir" -lt "$first_inc" ]]; then
          { echo "Include /etc/ssh/sshd_config.d/*.conf"; grep -vE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$sshd_bak"; } > /etc/ssh/sshd_config
          info "Moved 'Include /etc/ssh/sshd_config.d/*.conf' to top of /etc/ssh/sshd_config (first-match-wins)."
        fi
      fi

      # Harden SSH globally via 01-hardening.conf so it wins BEFORE 50-cloud-init.conf (OpenSSH first-match-wins)
      rm -f /etc/ssh/sshd_config.d/10-hardening.conf
      cat > /etc/ssh/sshd_config.d/01-hardening.conf <<EOF
# Managed by 01.install.system.sh (${SCRIPT_VERSION})
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys ${AUTH_KEYS_DIR}/%u
AllowAgentForwarding no
X11Forwarding no
LogLevel INFO
EOF
      ok "Wrote /etc/ssh/sshd_config.d/01-hardening.conf (PermitRootLogin no, PasswordAuthentication no)."
    else
      warn "Skipped writing /etc/ssh/sshd_config.d/01-hardening.conf — root/password SSH rules left unchanged."
      warn "You will be prompted again on base install/repair until SSH lockdown is applied."
    fi
  fi

  # Normalize Subsystem sftp in main /etc/ssh/sshd_config to internal-sftp
  if grep -qE '^[[:space:]]*Subsystem[[:space:]]+sftp' /etc/ssh/sshd_config; then
    sed -i -E 's|^[[:space:]]*Subsystem[[:space:]]+sftp.*|Subsystem sftp internal-sftp -l INFO -f LOCAL6|' /etc/ssh/sshd_config
  else
    echo "Subsystem sftp internal-sftp -l INFO -f LOCAL6" >> /etc/ssh/sshd_config
  fi

  # Place Match Group sftponly cleanly at the very end of /etc/ssh/sshd_config
  sed -i '/# BEGIN MANAGED SFTP CHROOT/,/# END MANAGED SFTP CHROOT/d' /etc/ssh/sshd_config
  cat >> /etc/ssh/sshd_config <<EOF

# BEGIN MANAGED SFTP CHROOT
Match Group ${SFTP_GROUP}
    ChrootDirectory /home/%u
    ForceCommand internal-sftp -P symlink -u 0027 -l INFO -f LOCAL6
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitTTY no
    PasswordAuthentication no
# END MANAGED SFTP CHROOT
EOF

  if sshd -t; then
    rm -f "$sshd_bak"
    systemctl reload ssh || systemctl restart ssh
    ok "OpenSSH configuration validated (sshd -t) and ssh reloaded."
    if [[ "$confirm_ssh_lock" =~ ^[Yy]$ ]]; then
      local post_root post_pw post_am
      post_root="$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2; exit}' || true)"
      post_pw="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2; exit}' || true)"
      post_am="$(sshd -T 2>/dev/null | awk '$1=="authenticationmethods"{print $2; exit}' || true)"
      if [[ "$post_root" == "no" && "$post_pw" == "no" && "$post_am" == "publickey" ]]; then
        ok "Verified effective sshd -T: PermitRootLogin=no, PasswordAuthentication=no, AuthenticationMethods=publickey."
      else
        err "Effective sshd -T still differs after reload (PermitRootLogin=${post_root:-?}, PasswordAuthentication=${post_pw:-?}, AuthenticationMethods=${post_am:-?})!"
        grep -rnE '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|AuthenticationMethods)\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null | sed 's/^/    /' || true
      fi
      info "REMINDER: Test 'ssh ubuntu@<server_ip>' in a second terminal BEFORE closing this session!"
    fi
  else
    cp -p "$sshd_bak" /etc/ssh/sshd_config
    rm -f "$sshd_bak"
    err "sshd -t failed! Restored previous /etc/ssh/sshd_config — inspect before disconnecting."
    return 1
  fi

  # Allow rsyslogd through Ubuntu AppArmor to bind /home/*/dev/log and write /home/*/LOG/ftp/*.log
  if [[ -d /etc/apparmor.d/local ]]; then
    cat > /etc/apparmor.d/local/usr.sbin.rsyslogd <<'EOF'
# Managed by 01.install.system.sh: allow per-domain chroot SFTP sockets and logs
/home/*/dev/log rwl,
/home/*/LOG/ftp/ r,
/home/*/LOG/ftp/*.log rw,
EOF
    if has_cmd apparmor_parser && [[ -f /etc/apparmor.d/usr.sbin.rsyslogd ]]; then
      apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd 2>/dev/null || true
    fi
    ok "Configured AppArmor local override for rsyslogd (/etc/apparmor.d/local/usr.sbin.rsyslogd)."
  fi

  # Ensure rsyslog imuxsock module is loaded for chroot /dev/log sockets
  cat > /etc/rsyslog.d/10-sftp-imuxsock.conf <<'EOF'
# Allow per-domain chrooted /home/<user>/dev/log listeners
module(load="imuxsock")
EOF

  # Repair logging permissions, rsyslog rules & hardened SRC/WWW/private/api layout for existing domains
  if [[ -d "$REGISTRY_DIR" ]] && compgen -G "${REGISTRY_DIR}/*.conf" >/dev/null; then
    for conf in "${REGISTRY_DIR}"/*.conf; do
      load_registry_conf "$conf"
      if [[ -n "${FTP_USER:-}" && -d "/home/${FTP_USER}" ]]; then
        harden_domain_dirs "$FTP_USER" "/home/${FTP_USER}"
        ensure_domain_index "${DOMAIN:-$FTP_USER}" "$FTP_USER" "/home/${FTP_USER}"
        ensure_domain_404 "${DOMAIN:-$FTP_USER}" "$FTP_USER" "/home/${FTP_USER}" "true"
        configure_domain_logging "$FTP_USER" "/home/${FTP_USER}"
        info "Repaired hardened SRC/WWW/private/api permissions, astral landing & 404 pages, logging & rsyslog rules for ${DOMAIN:-$FTP_USER} (${FTP_USER})."
      fi
    done
  fi

  systemctl enable --now rsyslog
  systemctl restart rsyslog
  ok "rsyslog imuxsock configured for per-domain chroot SFTP logging."

  # Fail2ban configuration
  cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled = true
port    = ssh

[nginx-http-auth]
enabled = true

[nginx-botsearch]
enabled = true
EOF
  systemctl enable --now fail2ban
  systemctl restart fail2ban
  ok "Fail2ban configured with sshd, nginx-http-auth, and nginx-botsearch jails."

  # Logrotate configuration for all hosted domains (copytruncate keeps user/group ownership intact)
  cat > /etc/logrotate.d/hosted-domains <<'EOF'
/home/*/LOG/nginx/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    copytruncate
}

/home/*/LOG/node/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    copytruncate
}

/home/*/LOG/ftp/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    copytruncate
}
EOF
  ok "Logrotate configured at /etc/logrotate.d/hosted-domains."

  # Unattended security upgrades
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

  # UFW Firewall
  ufw allow 22/tcp >/dev/null
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw --force enable >/dev/null
  ok "UFW firewall enabled (ports 22, 80, 443 open)."

  systemctl enable --now nginx
  systemctl enable --now certbot.timer >/dev/null 2>&1 || true
  ok "Base infrastructure installation complete."
}

# --- Create New Domain + SFTP User + Express Pastel Landing Page + SSL ---
create_domain() {
  header "Provision New Hosted Domain"

  local domain=""
  while true; do
    read -r -p "Enter domain name (e.g. example.com): " domain
    domain="$(echo "$domain" | tr '[:upper:]' '[:lower:]' | xargs)"
    if validate_domain "$domain"; then
      if [[ -f "${REGISTRY_DIR}/${domain}.conf" ]]; then
        err "Domain '${domain}' is already registered in ${REGISTRY_DIR}."
        return 1
      fi
      break
    fi
    err "Invalid domain name format."
  done

  local include_www="n"
  if [[ "$domain" != www.* ]]; then
    read -r -p "Also include www.${domain} in Nginx & SSL certificate? [y/N]: " include_www
  fi

  local default_ftp_user
  default_ftp_user="$(normalize_ftp_user "$domain")"
  local ftp_user=""
  read -r -p "SFTP username [default: ${default_ftp_user}]: " ftp_user
  ftp_user="${ftp_user:-$default_ftp_user}"
  ftp_user="$(echo "$ftp_user" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  [[ -z "$ftp_user" ]] && ftp_user="$default_ftp_user"

  if [[ "$ftp_user" != ftp* ]]; then
    ftp_user="ftp${ftp_user}"
  fi
  ftp_user="${ftp_user:0:32}"
  if id "$ftp_user" >/dev/null 2>&1; then
    err "Linux user '${ftp_user}' already exists. Choose a unique SFTP username."
    return 1
  fi

  print_letsencrypt_limits
  local default_email="contact@${domain#www.}"
  local le_email=""
  while true; do
    read -r -p "Let's Encrypt email [default: ${default_email}]: " le_email
    le_email="$(echo "${le_email:-$default_email}" | xargs)"
    if validate_email "$le_email"; then
      break
    fi
    err "Invalid email address format (use letters, numbers, . _ % + - @ domain.tld; no spaces or shell/HTML characters)."
  done

  print_mac_keygen_instructions "$ftp_user" "$le_email"
  local pubkey=""
  while true; do
    read -r -p "Paste the SSH public key for '${ftp_user}': " pubkey
    if validate_ssh_pubkey "$pubkey"; then
      break
    fi
    err "Invalid SSH public key format. Paste the full contents of your .pub file."
  done

  local node_port
  node_port="$(next_available_port)"
  info "Allocating Node/Express port 127.0.0.1:${node_port} for ${domain}..."

  # 1. Create restricted SFTP/Node user (no shell, locked password)
  useradd --system --create-home --home-dir "/home/${ftp_user}" --shell /usr/sbin/nologin --groups "$SFTP_GROUP" "$ftp_user"
  passwd -l "$ftp_user" >/dev/null 2>&1 || true

  # 2. Chroot ownership & strict directory rights
  local home_dir="/home/${ftp_user}"
  chown root:root "$home_dir"
  chmod 0755 "$home_dir"

  harden_domain_dirs "$ftp_user" "$home_dir"

  # 3. Install root-owned SSH public key outside chroot writable path
  echo "$pubkey" > "${AUTH_KEYS_DIR}/${ftp_user}"
  chown root:root "${AUTH_KEYS_DIR}/${ftp_user}"
  chmod 0644 "${AUTH_KEYS_DIR}/${ftp_user}"
  ok "Created user '${ftp_user}' with chrooted home and root-owned SSH key."

  # 4. Configure LOG/{nginx,node,ftp} permissions, pre-created files, ACLs, and rsyslog routing
  configure_domain_logging "$ftp_user" "$home_dir"
  systemctl restart rsyslog
  ok "Configured isolated SFTP, Nginx, and Node logging under ${home_dir}/LOG/."

  # 5. Create Node + Express Pastel Landing Page with Logo & Protective TOS Card
  cat > "${home_dir}/WWW/package.json" <<EOF
{
  "name": "${ftp_user}-site",
  "version": "1.0.0",
  "private": true,
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "dependencies": {
    "express": "^4.21.2",
    "helmet": "^8.0.0"
  }
}
EOF

  ensure_domain_index "$domain" "$ftp_user" "$home_dir"

  cat > "${home_dir}/WWW/server.js" <<EOF
const fs = require('fs');
const path = require('path');
const express = require('express');
const helmet = require('helmet');

const app = express();
const PORT = Number(process.env.PORT) || ${node_port};
const DATA_DIR = path.resolve(__dirname, '..', 'DATA');

fs.mkdirSync(DATA_DIR, { recursive: true });

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use((req, res, next) => {
  res.on('finish', () => {
    console.log(\`[\${new Date().toISOString()}] \${req.method} \${req.originalUrl} -> \${res.statusCode}\`);
  });
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', domain: '${domain}' });
});

// BEGIN CUSTOM 404 HANDLER
app.use((req, res) => {
  const accepts = req.headers.accept || '';
  if (req.path === '/api' || req.path.startsWith('/api/') || (accepts.includes('application/json') && !accepts.includes('text/html'))) {
    return res.status(404).json({ ok: false, error: 'Not Found', path: req.originalUrl });
  }
  const custom404 = path.join(__dirname, 'public', '404.html');
  if (fs.existsSync(custom404)) {
    return res.status(404).sendFile(custom404);
  }
  return res.status(404).send('404 Not Found');
});
// END CUSTOM 404 HANDLER

app.use((err, _req, res, _next) => {
  console.error(\`[\${new Date().toISOString()}] ERROR: \${err.stack || err.message}\`);
  res.status(500).send('Internal Server Error');
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(\`[\${new Date().toISOString()}] Listening on 127.0.0.1:\${PORT}\`);
});
EOF

  ensure_domain_404 "$domain" "$ftp_user" "$home_dir" "false"

  chown "${ftp_user}:www-data" "${home_dir}/WWW" "${home_dir}/WWW/public"
  chmod 0750 "${home_dir}/WWW" "${home_dir}/WWW/public"
  chown "${ftp_user}:www-data" "${home_dir}/WWW/package.json" "${home_dir}/WWW/server.js" "${home_dir}/WWW/public/index.html" "${home_dir}/WWW/public/404.html"
  chmod 0640 "${home_dir}/WWW/package.json" "${home_dir}/WWW/server.js" "${home_dir}/WWW/public/index.html" "${home_dir}/WWW/public/404.html"

  info "Installing Express dependencies inside ${home_dir}/WWW..."
  local npm_cache="/tmp/npm-cache-${ftp_user}"
  rm -rf "$npm_cache"
  su -s /bin/bash "$ftp_user" -c "cd '${home_dir}/WWW' && npm install --omit=dev --silent --cache '${npm_cache}'"
  rm -rf "$npm_cache"
  # Lock down WWW/, WWW/private, server.js, package*.json, and node_modules to root:<ftp_user> (no FTP write)
  harden_domain_dirs "$ftp_user" "$home_dir"
  chown -R "${ftp_user}:www-data" "${home_dir}/WWW/public"
  chmod -R u=rwX,g=rX,o= "${home_dir}/WWW/public"
  ok "Express pastel landing page, protective TOS & astral wave 404 page installed."

  # 6. Hardened systemd unit
  cat > "/etc/systemd/system/node-${ftp_user}.service" <<EOF
[Unit]
Description=Node.js Express Service for ${domain} (${ftp_user})
After=network.target

[Service]
Type=simple
User=${ftp_user}
Group=${ftp_user}
WorkingDirectory=${home_dir}/WWW
Environment=NODE_ENV=production
Environment=PORT=${node_port}
ExecStart=/usr/bin/node ${home_dir}/WWW/server.js
Restart=always
RestartSec=3
StandardOutput=append:${home_dir}/LOG/node/app.log
StandardError=append:${home_dir}/LOG/node/error.log

# Sandboxing
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${home_dir}/DATA ${home_dir}/LOG/node
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now "node-${ftp_user}.service"
  ok "Started systemd service node-${ftp_user}.service on 127.0.0.1:${node_port}."

  # 7. Nginx virtual host
  local server_names="${domain}"
  local certbot_domains=(-d "$domain")
  if [[ "$include_www" =~ ^[Yy]$ ]]; then
    server_names="${domain} www.${domain}"
    certbot_domains+=(-d "www.${domain}")
  fi

  cat > "/etc/nginx/sites-available/${domain}" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${server_names};

    access_log ${home_dir}/LOG/nginx/access.log;
    error_log  ${home_dir}/LOG/nginx/error.log warn;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    location / {
        proxy_pass http://127.0.0.1:${node_port};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF

  ln -sf "/etc/nginx/sites-available/${domain}" "/etc/nginx/sites-enabled/${domain}"
  if nginx -t; then
    systemctl reload nginx
    ok "Nginx vhost enabled for ${server_names}."
  else
    err "nginx -t failed! Check /etc/nginx/sites-available/${domain}."
    return 1
  fi

  # 8. Save registry record (safely quoted data values; parsed without source/eval)
  cat > "${REGISTRY_DIR}/${domain}.conf" <<EOF
DOMAIN="${domain}"
SERVER_NAMES="${server_names}"
FTP_USER="${ftp_user}"
NODE_PORT="${node_port}"
LE_EMAIL="${le_email}"
CREATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
EOF

  # 9. Let's Encrypt Certbot SSL (reuse existing valid cert if present)
  echo ""
  local existing_cert="/etc/letsencrypt/live/${domain}/cert.pem"
  if [[ -f "$existing_cert" ]] && openssl x509 -checkend 2592000 -noout -in "$existing_cert" >/dev/null 2>&1; then
    local existing_sans san_ok=true
    existing_sans="$(openssl x509 -in "$existing_cert" -noout -ext subjectAltName 2>/dev/null || true)"
    for req_d in "$domain" $([[ "$include_www" =~ ^[Yy]$ ]] && echo "www.${domain}"); do
      if ! echo "$existing_sans" | grep -qiE "DNS:${req_d}(,|$|[[:space:]])"; then
        san_ok=false
      fi
    done

    if [[ "$san_ok" == true ]]; then
      ok "Found valid existing SSL certificate at ${existing_cert} covering ${server_names}."
      local reuse_cert="Y"
      read -r -p "Reuse existing certificate without requesting a new one from Let's Encrypt? [Y/n]: " reuse_cert
      reuse_cert="${reuse_cert:-Y}"
      if [[ "$reuse_cert" =~ ^[Yy]$ ]]; then
        if certbot install --nginx --non-interactive --cert-name "$domain" --redirect; then
          ok "Existing SSL certificate reinstalled onto Nginx vhost (0 Let's Encrypt quota used)!"
        else
          warn "certbot install failed; falling back to certbot --nginx --keep-until-expiring..."
          certbot --nginx --non-interactive --agree-tos --keep-until-expiring -m "$le_email" "${certbot_domains[@]}" --redirect || true
        fi
      else
        certbot --nginx --non-interactive --agree-tos --keep-until-expiring -m "$le_email" "${certbot_domains[@]}" --redirect || \
          warn "Certbot failed (check DNS / rate limits)."
      fi
    else
      warn "Existing certificate at ${existing_cert} does not cover all requested domains (${server_names})."
      local run_certbot="Y"
      read -r -p "Expand/issue Let's Encrypt SSL certificate now for ${server_names}? [Y/n]: " run_certbot
      run_certbot="${run_certbot:-Y}"
      if [[ "$run_certbot" =~ ^[Yy]$ ]]; then
        certbot --nginx --non-interactive --agree-tos --expand -m "$le_email" "${certbot_domains[@]}" --redirect || \
          warn "Certbot failed (commonly because DNS A/AAAA is not yet propagated to this server's IP)."
      fi
    fi
  else
    local run_certbot="Y"
    read -r -p "Attempt Let's Encrypt SSL provisioning now for ${server_names}? [Y/n]: " run_certbot
    run_certbot="${run_certbot:-Y}"
    if [[ "$run_certbot" =~ ^[Yy]$ ]]; then
      if certbot --nginx --non-interactive --agree-tos --keep-until-expiring -m "$le_email" "${certbot_domains[@]}" --redirect; then
        ok "Let's Encrypt SSL certificate issued and HTTPS redirect configured!"
      else
        warn "Certbot failed (commonly because DNS A/AAAA is not yet propagated to this server's IP)."
        info "Once DNS points here, run: sudo certbot --nginx -m ${le_email} ${certbot_domains[*]} --redirect"
      fi
    else
      info "Skipped Certbot for now. Run later: sudo certbot --nginx -m ${le_email} ${certbot_domains[*]} --redirect"
    fi
  fi

  echo ""
  ok "Domain '${domain}' provisioned!"
  info "SFTP command: sftp -i <your_private_key> ${ftp_user}@<server_ip>"
  info "Directories inside SFTP chroot: /SRC (clean API originals), /WWW/public (browser assets), /WWW/private/api (deployed APIs), /DATA (read-write), /LOG (nginx, node, ftp)"
}

# --- Main Interactive Entrypoint ---
main() {
  require_root "$@"
  quick_startup_status

  echo ""
  if base_infra_ready; then
    ok "Base infrastructure is installed."
    echo -e "\n${BOLD}Select an action:${NC}"
    echo "  1) Show full colored security & system audit"
    echo "  2) Create a new hosted domain (SFTP user + Express pastel landing page + SSL)"
    echo "  3) Re-verify / repair base infrastructure"
    echo "  4) Exit"
    read -r -p "Choice [1-4]: " choice
    case "$choice" in
      1) run_full_audit ;;
      2) create_domain ;;
      3) setup_base_infrastructure ;;
      4) ;;
      *) err "Invalid choice." ; exit 1 ;;
    esac
  else
    warn "Base infrastructure is NOT yet fully installed."
    echo -e "\n${BOLD}Select an action:${NC}"
    echo "  1) Show full colored audit of current system"
    echo "  2) Install base infrastructure now (OpenSSH SFTP chroot, Nginx, Node, Certbot, Fail2ban, Logrotate, UFW)"
    echo "  3) Install base infrastructure AND create the first domain"
    echo "  4) Exit"
    read -r -p "Choice [1-4]: " choice
    case "$choice" in
      1) run_full_audit ;;
      2) setup_base_infrastructure ;;
      3) setup_base_infrastructure && create_domain ;;
      4) ;;
      *) err "Invalid choice." ; exit 1 ;;
    esac
  fi

  echo -e "\n${DIM}${SCRIPT_NAME} ${SCRIPT_VERSION} finished.${NC}"
}

main "$@"
