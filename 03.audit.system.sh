#!/usr/bin/env bash
#
# Ubuntu 22.04 read-only security audit
# SSH/SFTP, Nginx, Certbot, Fail2ban, firewall, users and website files.
#
# Run:
#   sudo bash ./03.audit.system.sh
#
# Optional scan roots:
#   sudo SCAN_ROOTS="/var/www /home /srv/sftp /data/websites" \
#       bash ./03.audit.system.sh
#
# The report is saved in the directory from which the script is launched.
# This script does not change configuration, users, permissions or services.

set -uo pipefail
export LC_ALL=C

LAUNCH_DIR="$(pwd -P)"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
REPORT="$LAUNCH_DIR/security_audit_$TIMESTAMP.txt"
SCAN_ROOTS="${SCAN_ROOTS:-/var/www /home /srv/sftp}"
# Optional deployment identity and script path for the SRC -> WWW/private workflow.
DEPLOY_USER="${DEPLOY_USER:-ubuntu}"
DEPLOY_SCRIPT_PATH="${DEPLOY_SCRIPT_PATH:-}"

CRITICAL=0
HIGH=0
WARNINGS=0
SUCCESS=0

declare -a CRITICAL_FINDINGS=()
declare -a HIGH_FINDINGS=()
declare -a WARNING_FINDINGS=()

RED=$'\033[0;31m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[0;33m'
BLUE=$'\033[0;34m'
CYAN=$'\033[0;36m'
RESET=$'\033[0m'

if [[ ! -t 1 || -n "${NO_COLOR:-}" ]]; then
    RED='' GREEN='' YELLOW='' BLUE='' CYAN='' RESET=''
fi

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run with sudo: sudo bash $0"
    exit 1
fi

if ! touch "$REPORT" 2>/dev/null; then
    echo "ERROR: Cannot write report in launch directory: $LAUNCH_DIR"
    exit 1
fi
chmod 600 "$REPORT"

# Show colored output in the terminal and write plain text to the report.
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    exec > >(tee >(sed -u $'s/\033\\[[0-9;]*m//g' >> "$REPORT")) 2>&1
else
    exec > >(tee -a "$REPORT") 2>&1
fi

section() {
    echo
    echo -e "${CYAN}============================================================${RESET}"
    echo -e "${CYAN} $1${RESET}"
    echo -e "${CYAN}============================================================${RESET}"
}

info() {
    echo -e "${BLUE}[INFO]${RESET} $*"
}

ok() {
    echo -e "${GREEN}[OK]${RESET} $*"
    ((SUCCESS+=1))
}

record_finding() {
    local severity="$1" message="$2" source="$3" detail="$4" fix="$5"
    echo
    case "$severity" in
        CRITICAL)
            echo -e "${RED}[CRITICAL]${RESET} $message"
            ((CRITICAL+=1))
            CRITICAL_FINDINGS+=("$message | Source: $source | Detail: $detail | Fix: $fix")
            ;;
        HIGH)
            echo -e "${RED}[HIGH RISK]${RESET} $message"
            ((HIGH+=1))
            HIGH_FINDINGS+=("$message | Source: $source | Detail: $detail | Fix: $fix")
            ;;
        WARNING)
            echo -e "${YELLOW}[WARNING]${RESET} $message"
            ((WARNINGS+=1))
            WARNING_FINDINGS+=("$message | Source: $source | Detail: $detail | Fix: $fix")
            ;;
    esac
    echo "  Responsible file/path: $source"
    [[ -n "$detail" ]] && echo "  Directive / evidence: $detail"
    echo "  Recommended action: $fix"
}

# Find the first file/line containing a directive. This is a locator,
# not proof that the directive wins after Include/Match processing.
find_config_source() {
    local pattern="$1"
    shift
    local files=("$@")
    local result=""
    local f
    for f in "${files[@]}"; do
        [[ -f "$f" ]] || continue
        result="$(grep -nEi "$pattern" "$f" 2>/dev/null | head -n 1 || true)"
        if [[ -n "$result" ]]; then
            printf '%s:%s' "$f" "$result"
            return
        fi
    done
    printf '%s' "Not found in inspected files; check included files and defaults"
}

check_command() {
    command -v "$1" >/dev/null 2>&1
}

section "UBUNTU SERVER SECURITY AUDIT"
echo "Date: $(date)"
echo "Hostname: $(hostname)"
echo "OS: $(. /etc/os-release && echo "$PRETTY_NAME")"
echo "Kernel: $(uname -r)"
echo "Report: $REPORT"
echo "Scan roots: $SCAN_ROOTS"
echo "Deployment user (site checks): $DEPLOY_USER"
echo "Deployment script (optional check): ${DEPLOY_SCRIPT_PATH:-not configured}"
echo "Mode: read-only"

# ------------------------------------------------------------------
section "1. SERVICES AND PACKAGES"

for package in nginx openssh-server fail2ban certbot ufw; do
    if dpkg-query -W -f='${Status}' "$package" 2>/dev/null |
        grep -q "install ok installed"; then
        ok "$package is installed"
    else
        info "$package is not installed"
    fi
done

for service in nginx ssh fail2ban; do
    if systemctl list-unit-files "${service}.service" --no-legend 2>/dev/null |
        grep -q "${service}.service"; then
        if systemctl is-active --quiet "$service"; then
            ok "$service service is active"
        else
            record_finding WARNING "$service service is not active" \
                "systemd unit: ${service}.service" "systemctl is-active $service" \
                "If this service should be running, inspect: journalctl -u $service"
        fi
        info "$service enabled state: $(systemctl is-enabled "$service" 2>/dev/null || echo unknown)"
    fi
done

# ------------------------------------------------------------------
section "2. SSH / SFTP CONFIGURATION"

SSH_FILES=(/etc/ssh/sshd_config)
while IFS= read -r -d '' f; do SSH_FILES+=("$f"); done < <(
    find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' -print0 2>/dev/null
)

SSH_EFFECTIVE=""
if check_command sshd; then
    if sshd -t 2>/dev/null; then
        ok "sshd configuration syntax test passed"
    else
        record_finding HIGH "sshd configuration syntax test failed" \
            "/etc/ssh/sshd_config and included files" "sshd -t" \
            "Run 'sudo sshd -t' and correct the reported syntax error before reloading SSH."
    fi
    SSH_EFFECTIVE="$(sshd -T 2>/dev/null || true)"
    get_ssh_setting() {
        awk -v key="$1" '$1 == key {print $2; exit}' <<< "$SSH_EFFECTIVE"
    }

    for pair in \
        "permitrootlogin:PermitRootLogin" \
        "passwordauthentication:PasswordAuthentication" \
        "pubkeyauthentication:PubkeyAuthentication" \
        "permitemptypasswords:PermitEmptyPasswords" \
        "x11forwarding:X11Forwarding" \
        "maxauthtries:MaxAuthTries"; do
        key="${pair%%:*}"
        label="${pair#*:}"
        value="$(get_ssh_setting "$key")"
        source="$(find_config_source "^[[:space:]]*${label}[[:space:]]+" "${SSH_FILES[@]}")"
        echo "$label effective value: ${value:-unknown}"
        echo "  Candidate source: $source"
    done

    ROOT_LOGIN="$(get_ssh_setting permitrootlogin)"
    PASSWORD_AUTH="$(get_ssh_setting passwordauthentication)"
    PUBKEY_AUTH="$(get_ssh_setting pubkeyauthentication)"
    EMPTY_PASSWORDS="$(get_ssh_setting permitemptypasswords)"
    X11_FORWARDING="$(get_ssh_setting x11forwarding)"
    MAX_AUTH_TRIES="$(get_ssh_setting maxauthtries)"

    case "$ROOT_LOGIN" in
        no) ok "SSH root login is disabled" ;;
        prohibit-password)
            record_finding WARNING "Root SSH login is allowed with keys" \
                "$(find_config_source '^[[:space:]]*PermitRootLogin[[:space:]]+' "${SSH_FILES[@]}")" \
                "Effective PermitRootLogin=$ROOT_LOGIN" \
                "If direct root SSH access is unnecessary, set PermitRootLogin no in the applicable SSH configuration."
            ;;
        *)
            record_finding HIGH "SSH root login may be permitted" \
                "$(find_config_source '^[[:space:]]*PermitRootLogin[[:space:]]+' "${SSH_FILES[@]}")" \
                "Effective PermitRootLogin=${ROOT_LOGIN:-unknown}" \
                "Review SSH Include/Match rules and consider setting PermitRootLogin no."
            ;;
    esac

    case "$PASSWORD_AUTH" in
        no) ok "SSH password authentication is disabled" ;;
        yes)
            record_finding WARNING "SSH password authentication is enabled" \
                "$(find_config_source '^[[:space:]]*PasswordAuthentication[[:space:]]+' "${SSH_FILES[@]}")" \
                "Effective PasswordAuthentication=yes" \
                "If all users authenticate with keys and recovery access is tested, set PasswordAuthentication no in the effective SSH configuration."
            ;;
        *)
            record_finding WARNING "Could not determine SSH password authentication" \
                "/etc/ssh/sshd_config and included files" "Effective value unavailable" \
                "Run 'sudo sshd -T' and inspect Include and Match rules."
            ;;
    esac

    [[ "$PUBKEY_AUTH" == "yes" ]] && ok "SSH public-key authentication is enabled" ||
        record_finding HIGH "SSH public-key authentication is not enabled" \
            "$(find_config_source '^[[:space:]]*PubkeyAuthentication[[:space:]]+' "${SSH_FILES[@]}")" \
            "Effective PubkeyAuthentication=${PUBKEY_AUTH:-unknown}" \
            "Enable PubkeyAuthentication yes if key-based SFTP is intended."

    [[ "$EMPTY_PASSWORDS" == "yes" ]] &&
        record_finding CRITICAL "SSH permits empty passwords" \
            "$(find_config_source '^[[:space:]]*PermitEmptyPasswords[[:space:]]+' "${SSH_FILES[@]}")" \
            "Effective PermitEmptyPasswords=yes" \
            "Set PermitEmptyPasswords no and verify the effective setting with sshd -T." ||
        ok "SSH empty passwords are not permitted"

    [[ "$X11_FORWARDING" == "yes" ]] &&
        record_finding WARNING "SSH X11 forwarding is enabled" \
            "$(find_config_source '^[[:space:]]*X11Forwarding[[:space:]]+' "${SSH_FILES[@]}")" \
            "Effective X11Forwarding=yes" \
            "Disable X11Forwarding if it is not required." ||
        ok "SSH X11 forwarding is disabled"

    if [[ "$MAX_AUTH_TRIES" =~ ^[0-9]+$ ]] && (( MAX_AUTH_TRIES > 6 )); then
        record_finding WARNING "SSH MaxAuthTries is greater than 6" \
            "$(find_config_source '^[[:space:]]*MaxAuthTries[[:space:]]+' "${SSH_FILES[@]}")" \
            "Effective MaxAuthTries=$MAX_AUTH_TRIES" \
            "Consider MaxAuthTries 4 or 6, subject to your operational requirements."
    fi

    echo
    info "Effective SSH cryptographic algorithms"
    sshd -T 2>/dev/null |
        grep -E '^(ciphers|macs|kexalgorithms|hostkeyalgorithms) ' || true

    WEAK_ALGORITHMS=(
        arcfour 3des-cbc blowfish-cbc cast128-cbc
        diffie-hellman-group1-sha1 hmac-md5 ssh-dss
    )
    SSH_ALGORITHMS="$(sshd -T 2>/dev/null |
        grep -Ei '^(ciphers|macs|kexalgorithms|hostkeyalgorithms) ' || true)"
    for algorithm in "${WEAK_ALGORITHMS[@]}"; do
        if grep -qF "$algorithm" <<< "$SSH_ALGORITHMS"; then
            record_finding WARNING "Legacy SSH algorithm is enabled: $algorithm" \
                "$(find_config_source '^[[:space:]]*(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms)[[:space:]]+' "${SSH_FILES[@]}")" \
                "Effective algorithm list contains $algorithm" \
                "Review the effective algorithm list and remove obsolete algorithms using current OpenSSH guidance."
        fi
    done

    if grep -qiE '^[[:space:]]*Subsystem[[:space:]]+sftp' "${SSH_FILES[@]}" 2>/dev/null; then
        ok "An SFTP Subsystem directive exists in SSH configuration"
    else
        record_finding WARNING "No SFTP Subsystem directive found in inspected SSH files" \
            "/etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf" \
            "Subsystem sftp directive not located" \
            "Check 'sshd -T' and confirm the SFTP subsystem is configured."
    fi
else
    record_finding CRITICAL "OpenSSH server executable sshd was not found" \
        "OpenSSH server package / sshd" "command -v sshd failed" \
        "If this host is intended to provide SFTP, install and configure openssh-server."
fi

# SSH config file permissions
for f in "${SSH_FILES[@]}"; do
    [[ -f "$f" ]] || continue
    mode="$(stat -c %a "$f")"
    if (( (8#$mode & 8#022) != 0 )); then
        record_finding HIGH "SSH configuration is writable by group or others" \
            "$f" "Permissions=$mode" \
            "Restrict write access to root; inspect ownership and use a suitable mode such as 644."
    fi
done

# ------------------------------------------------------------------
section "3. SFTP CHROOT DIRECTIVES"

CHROOT_FOUND=0
for f in "${SSH_FILES[@]}"; do
    [[ -f "$f" ]] || continue
    while IFS=: read -r line_no line; do
        [[ -n "$line" ]] || continue
        CHROOT_FOUND=1
        path="$(awk '{print $2}' <<< "$line")"
        echo "Chroot directive: $f:$line_no: $line"

        if [[ "$path" == *'%'* ]]; then
            info "Dynamic chroot path ($path): inspect separately for each matching SFTP user."
            continue
        fi

        if [[ "$path" != /* ]]; then
            record_finding WARNING "ChrootDirectory is not an absolute path" \
                "$f:$line_no" "$line" \
                "Review the directive; ChrootDirectory normally requires an absolute path."
            continue
        fi

        if [[ ! -d "$path" ]]; then
            record_finding HIGH "SFTP chroot directory is missing: $path" \
                "$f:$line_no" "$line" \
                "Verify this is the intended chroot. If correct, create the directory with root ownership and ensure it is not writable by group or others. Put the user's writable upload area in a subdirectory."
            continue
        fi

        owner_uid="$(stat -c %u "$path")"
        mode="$(stat -c %a "$path")"
        if [[ "$owner_uid" != 0 ]]; then
            record_finding HIGH "SFTP chroot directory is not owned by root: $path" \
                "$f:$line_no" "$line; owner UID=$owner_uid" \
                "The chroot root and its parent path components must be root-owned and not writable by group or others. Review ownership before changing it."
        else
            ok "SFTP chroot root directory is owned by root: $path"
        fi
        if (( (8#$mode & 8#022) != 0 )); then
            record_finding HIGH "SFTP chroot directory is writable by group or others: $path" \
                "$f:$line_no" "$line; permissions=$mode" \
                "Remove group/other write permission from the chroot root. Use a separate writable subdirectory for uploads."
        else
            ok "SFTP chroot root permissions look acceptable: $path"
        fi
    done < <(grep -nEi '^[[:space:]]*ChrootDirectory[[:space:]]+' "$f" 2>/dev/null || true)
done

if (( CHROOT_FOUND == 0 )); then
    info "No explicit ChrootDirectory directive found. Chroot is optional; verify whether user isolation is required."
fi

# ------------------------------------------------------------------
section "4. SSH USERS AND AUTHORIZED_KEYS"

while IFS=: read -r username _ uid gid gecos home shell; do
    [[ -n "$home" ]] || continue
    matched=0
    for root in $SCAN_ROOTS; do
        if [[ "$home" == "$root" || "$home" == "$root/"* ]]; then
            matched=1
            break
        fi
    done
    (( matched == 1 )) || continue

    echo
    info "Account: $username | UID=$uid | Home=$home | Shell=$shell"

    if [[ ! -d "$home" ]]; then
        record_finding WARNING "User home directory does not exist: $home" \
            "/etc/passwd (account $username)" "Home directory field=$home" \
            "Verify the account's configured home directory and whether the account is still required."
        continue
    fi

    auth="$home/.ssh/authorized_keys"
    sshdir="$home/.ssh"

    if [[ -d "$sshdir" ]]; then
        sshdir_mode="$(stat -c %a "$sshdir")"
        if (( (8#$sshdir_mode & 8#077) != 0 )); then
            record_finding HIGH "SSH directory permissions are too open: $sshdir" \
                "$sshdir" "Permissions=$sshdir_mode" \
                "Restrict access to the account owner (commonly mode 700); verify ownership."
        else
            ok "SSH directory permissions acceptable: $sshdir"
        fi
    fi

    if [[ -f "$auth" ]]; then
        auth_mode="$(stat -c %a "$auth")"
        auth_owner="$(stat -c %u "$auth")"
        if [[ "$auth_owner" != "$uid" && "$auth_owner" != 0 ]]; then
            record_finding HIGH "authorized_keys has unexpected owner: $auth" \
                "$auth" "Owner UID=$auth_owner; account UID=$uid" \
                "Verify the intended owner; authorized_keys should normally be owned by the account or root."
        fi
        if (( (8#$auth_mode & 8#022) != 0 )); then
            record_finding HIGH "authorized_keys is writable by group or others" \
                "$auth" "Permissions=$auth_mode" \
                "Remove group/other write permission; commonly use mode 600 and correct ownership."
        else
            ok "authorized_keys write permissions acceptable: $auth"
        fi
        key_count="$(grep -Ec '^[[:space:]]*(ssh-|ecdsa-|sk-)' "$auth" 2>/dev/null || true)"
        info "Potential public-key entries in $auth: $key_count"
    else
        info "No $auth file found (keys may be configured elsewhere)."
    fi

    if [[ -d "$sshdir" ]]; then
        while IFS= read -r -d '' key; do
            key_mode="$(stat -c %a "$key")"
            if (( (8#$key_mode & 8#077) != 0 )); then
                record_finding CRITICAL "SSH private key is accessible by group or others" \
                    "$key" "Permissions=$key_mode" \
                    "Treat this as sensitive key material. Confirm whether this is a client private key stored on the server, restrict access to its owner (commonly mode 600), and rotate it if exposure is suspected."
            else
                ok "Private key permissions are restrictive: $key"
            fi
        done < <(
            find "$sshdir" -maxdepth 1 -type f \
                \( -name id_rsa -o -name id_ed25519 -o -name id_ecdsa \) \
                -print0 2>/dev/null
        )
    fi
done < <(getent passwd)

# ------------------------------------------------------------------
section "5. NGINX SECURITY"

if check_command nginx; then
    if nginx -t 2>&1; then
        ok "Nginx configuration syntax test passed"
    else
        record_finding HIGH "Nginx configuration test failed" \
            "/etc/nginx/nginx.conf and included files" "nginx -t returned an error" \
            "Run 'sudo nginx -t'; fix the exact file and line reported before reloading Nginx."
    fi

    # Collect each Nginx config path once. Include symlinks in sites-enabled,
    # because Debian/Ubuntu commonly use symlinks there.
    NGINX_FILES=()
    declare -A NGINX_SEEN=()
    while IFS= read -r -d '' f; do
        canonical="$(readlink -f "$f" 2>/dev/null || printf '%s' "$f")"
        [[ -n "$canonical" ]] || continue
        if [[ -z "${NGINX_SEEN[$canonical]+seen}" ]]; then
            NGINX_SEEN[$canonical]=1
            NGINX_FILES+=("$f")
        fi
    done < <(
        find /etc/nginx \( -type f -o -type l \) \
            \( -name '*.conf' -o -path '*/sites-enabled/*' \) -print0 2>/dev/null
    )

    for f in "${NGINX_FILES[@]}"; do
        [[ -f "$f" ]] || continue

        while IFS=: read -r n line; do
            record_finding WARNING "Nginx server_tokens is explicitly enabled" \
                "$f:$n" "$line" \
                "Consider setting 'server_tokens off;' in the appropriate http/server context."
        done < <(grep -nEi '^[[:space:]]*server_tokens[[:space:]]+on' "$f" 2>/dev/null || true)

        while IFS=: read -r n line; do
            record_finding HIGH "Nginx autoindex directory listing is enabled" \
                "$f:$n" "$line" \
                "If public directory listing is not intentional, set 'autoindex off;' or remove the enabling directive."
        done < <(grep -nEi '^[[:space:]]*autoindex[[:space:]]+on' "$f" 2>/dev/null || true)

        # Match complete protocol tokens only. TLSv1.2 and TLSv1.3 must NOT
        # match TLSv1; strip comments and a trailing semicolon before comparing.
        while IFS=: read -r n line; do
            record_finding HIGH "Nginx configuration includes an obsolete TLS protocol" \
                "$f:$n" "$line" \
                "Remove TLSv1.0/TLSv1 and TLSv1.1 from the applicable Nginx ssl_protocols directive; retain TLSv1.2 and TLSv1.3 as required."
        done < <(
            awk '
                {
                    original = $0
                    sub(/#.*/, "")
                    if ($1 == "ssl_protocols") {
                        for (i = 2; i <= NF; i++) {
                            protocol = $i
                            sub(/;$/, "", protocol)
                            if (protocol == "TLSv1" || protocol == "TLSv1.0" || protocol == "TLSv1.1") {
                                print NR ":" original
                                break
                            }
                        }
                    }
                }
            ' "$f" 2>/dev/null || true
        )
    done

    for header in X-Frame-Options X-Content-Type-Options Referrer-Policy Content-Security-Policy; do
        if grep -Riq "add_header[[:space:]]+$header" /etc/nginx 2>/dev/null; then
            ok "Nginx contains an explicit $header directive"
        else
            record_finding WARNING "No explicit Nginx $header directive found" \
                "/etc/nginx configuration tree" "No matching add_header directive found" \
                "Review whether this header is appropriate for each site; configure it in the relevant server/location context. A missing header is not automatically a vulnerability."
        fi
    done
else
    info "Nginx is not installed"
fi

# ------------------------------------------------------------------
section "6. CERTBOT / TLS CERTIFICATES"

if check_command certbot; then
    certbot certificates 2>&1 || record_finding WARNING "Certbot could not list certificates" \
        "Certbot installation/configuration" "certbot certificates failed" \
        "Run 'sudo certbot certificates' and inspect the error."

    if [[ -d /etc/letsencrypt/live ]]; then
        while IFS= read -r -d '' cert; do
            if openssl x509 -in "$cert" -noout -checkend 2592000 >/dev/null 2>&1; then
                ok "Certificate valid for at least 30 more days: $cert"
            else
                record_finding HIGH "Certificate expires within 30 days or is invalid" \
                    "$cert" "openssl x509 -checkend 2592000 failed" \
                    "Check the certificate name and renewal configuration; run a controlled renewal test with 'sudo certbot renew --dry-run'."
            fi
        done < <(find /etc/letsencrypt/live -type f -name fullchain.pem -print0 2>/dev/null)

        while IFS= read -r -d '' key; do
            mode="$(stat -c %a "$key")"
            # Private keys should not be accessible by "other"; group access
            # can be intentional for the web server's certificate group.
            if (( (8#$mode & 8#007) != 0 )); then
                record_finding CRITICAL "Certbot private key is accessible by other users" \
                    "$key" "Permissions=$mode" \
                    "Review the key's owner/group and restrict access. Preserve any intentional web-server group access; do not blindly change permissions."
            else
                ok "Certbot private key is not accessible by other users: $key"
            fi
        done < <(find /etc/letsencrypt/live -type f -name privkey.pem -print0 2>/dev/null)
    else
        record_finding WARNING "Certbot live certificate directory not found" \
            "/etc/letsencrypt/live" "Directory does not exist" \
            "If this server should manage certificates with Certbot, verify its installation and certificate storage."
    fi

    if systemctl list-unit-files certbot.timer --no-legend 2>/dev/null | grep -q certbot.timer; then
        systemctl is-active --quiet certbot.timer &&
            ok "Certbot renewal timer is active" ||
            record_finding WARNING "Certbot renewal timer is not active" \
                "certbot.timer (systemd)" "systemctl is-active certbot.timer is false" \
                "Inspect 'systemctl status certbot.timer' and enable/start the timer if this installation relies on it."
    else
        info "No certbot.timer unit found; renewal may be configured another way."
    fi
else
    info "Certbot is not installed"
fi

# ------------------------------------------------------------------
section "7. FAIL2BAN"

if check_command fail2ban-client; then
    if systemctl is-active --quiet fail2ban; then
        ok "Fail2ban service is active"
    else
        record_finding HIGH "Fail2ban service is not active" \
            "fail2ban.service" "systemctl is-active fail2ban is false" \
            "Inspect 'systemctl status fail2ban' and 'journalctl -u fail2ban'; start it if required."
    fi

    fail2ban-client status 2>&1 || record_finding WARNING "Cannot retrieve Fail2ban jail status" \
        "/etc/fail2ban and fail2ban.service" "fail2ban-client status failed" \
        "Check Fail2ban service logs and configuration."

    fail2ban-client status sshd 2>&1 || record_finding WARNING "No active sshd jail found or sshd jail status unavailable" \
        "/etc/fail2ban/jail.local, /etc/fail2ban/jail.d/*.conf" \
        "fail2ban-client status sshd failed" \
        "If SSH brute-force protection is required, configure and enable the sshd jail, then validate with 'fail2ban-client -t'."

    if fail2ban-client -t 2>&1; then
        ok "Fail2ban configuration test passed"
    else
        record_finding HIGH "Fail2ban configuration test failed" \
            "/etc/fail2ban/jail.conf, jail.local and jail.d/*.conf" \
            "fail2ban-client -t failed" \
            "Use the validation output to correct the responsible configuration file and line."
    fi
else
    record_finding WARNING "Fail2ban is not installed" \
        "Fail2ban package/service" "fail2ban-client not found" \
        "If SSH brute-force protection is required, install and configure Fail2ban."
fi

# ------------------------------------------------------------------
section "8. WEBSITE / SFTP FILE AND DIRECTORY PERMISSIONS"

for root in $SCAN_ROOTS; do
    [[ -d "$root" ]] || {
        record_finding WARNING "Configured scan root does not exist: $root" \
            "SCAN_ROOTS variable in this script or command line" \
            "Directory $root not found" \
            "Correct SCAN_ROOTS or create the intended directory. The path was skipped."
        continue
    }

    echo
    info "Scanning $root (same filesystem only; mounted filesystems are skipped)"

    while IFS= read -r -d '' path; do
        mode="$(stat -c %a "$path" 2>/dev/null || echo unknown)"
        record_finding HIGH "World-writable directory found" \
            "$path" "Permissions=$mode" \
            "Review why this directory needs world-write access. Prefer least-privilege owner/group permissions; do not blindly remove write access from upload/cache directories."
    done < <(find "$root" -xdev -type d -perm -0002 -print0 2>/dev/null)

    while IFS= read -r -d '' path; do
        mode="$(stat -c %a "$path" 2>/dev/null || echo unknown)"
        record_finding HIGH "World-writable file found" \
            "$path" "Permissions=$mode" \
            "Identify the application/user that needs write access and remove unnecessary world-write permission."
    done < <(find "$root" -xdev -type f -perm -0002 -print0 2>/dev/null)

    while IFS= read -r -d '' path; do
        record_finding WARNING "File or directory has no valid owner/group" \
            "$path" "find reported -nouser or -nogroup" \
            "Identify the intended account/group before correcting ownership; do not assign ownership blindly."
    done < <(find "$root" -xdev \( -nouser -o -nogroup \) -print0 2>/dev/null)

    while IFS= read -r -d '' path; do
        info "Potentially sensitive filename found: $path"
    done < <(
        find "$root" -xdev -type f \
            \( -name '.env' -o -name '.env.*' -o -name '.git' \
               -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' \
               -o -name '*.key' -o -name '*.sql' -o -name '*.sql.gz' \
               -o -name '*.bak' -o -name '*.backup' -o -name '*.old' \
               -o -name '*.orig' -o -name '*.zip' -o -name '*.tar.gz' \) \
            -print0 2>/dev/null
    )

    while IFS= read -r -d '' path; do
        mode="$(stat -c %a "$path" 2>/dev/null || echo unknown)"
        record_finding HIGH "Sensitive-looking file is accessible by group or others" \
            "$path" "Permissions=$mode" \
            "Confirm whether this file contains secrets. Restrict filesystem permissions and ensure it is not served publicly; rotate credentials if exposure is suspected."
    done < <(
        find "$root" -xdev -type f \
            \( -name '.env' -o -name 'id_rsa' -o -name 'id_ed25519' \
               -o -name '*.pem' -o -name '*.key' \) \
            -perm /077 -print0 2>/dev/null
    )
done

# ------------------------------------------------------------------
section "8A. PER-SITE FTP SOURCE / DEPLOYMENT BOUNDARY"

# Expected layout: /home/<ftp-user>/SRC and /home/<ftp-user>/WWW/private.
# SRC is intentionally FTP-writable staging. WWW/private must be protected
# from FTP writes and updated only by the controlled deployment account.
if [[ -d /home ]]; then
    shopt -s nullglob
    for site_home in /home/*; do
        [[ -d "$site_home" ]] || continue
        src_dir="$site_home/SRC"
        private_dir="$site_home/WWW/private"
        [[ -d "$src_dir" && -d "$private_dir" ]] || continue

        ftp_owner="$(stat -c '%U' "$src_dir" 2>/dev/null || echo unknown)"
        src_mode="$(stat -c '%a' "$src_dir" 2>/dev/null || echo unknown)"
        private_owner="$(stat -c '%U' "$private_dir" 2>/dev/null || echo unknown)"
        private_mode="$(stat -c '%a' "$private_dir" 2>/dev/null || echo unknown)"
        info "Site deployment layout: $site_home (SRC owner=$ftp_owner, private owner=$private_owner)"

        if id "$ftp_owner" >/dev/null 2>&1 && [[ "$ftp_owner" != root ]]; then
            ok "SRC is owned by an existing non-root account ($ftp_owner): $src_dir"
        else
            record_finding WARNING "SRC owner is not a recognised non-root FTP account" \
                "$src_dir" "Owner=$ftp_owner; permissions=$src_mode" \
                "Confirm the intended FTP account and assign SRC ownership to that account; do not make SRC world-writable."
        fi

        # FTP users may upload to SRC, but SRC must not be writable by everyone.
        if [[ "$src_mode" != unknown ]] && (( (8#$src_mode & 0002) != 0 )); then
            record_finding HIGH "FTP source staging directory is world-writable" \
                "$src_dir" "Owner=$ftp_owner; permissions=$src_mode" \
                "Keep upload write access limited to the owning FTP account (or a dedicated site group); remove world-write permission."
        else
            ok "SRC is not world-writable; owner write access is permitted: $src_dir"
        fi

        if id "$DEPLOY_USER" >/dev/null 2>&1; then
            if runuser -u "$DEPLOY_USER" -- test -r "$src_dir" 2>/dev/null; then
                ok "Deployment user $DEPLOY_USER can read SRC: $src_dir"
            else
                record_finding HIGH "Deployment user cannot read the FTP source staging directory" \
                    "$src_dir" "Deployment user=$DEPLOY_USER" \
                    "Grant the deployment user read/traverse access through a narrowly scoped group or ACL; do not grant it unnecessary write access."
            fi
            if runuser -u "$DEPLOY_USER" -- test -w "$src_dir" 2>/dev/null; then
                record_finding WARNING "Deployment user has write access to FTP source staging" \
                    "$src_dir" "Deployment user=$DEPLOY_USER" \
                    "Prefer read-only access for the deployment user. If cleanup is required, use a separate narrowly scoped cleanup operation."
            fi
        else
            record_finding WARNING "Configured deployment user does not exist" \
                "System account: $DEPLOY_USER" "id $DEPLOY_USER failed" \
                "Set DEPLOY_USER to the actual Ubuntu account that runs the installer, then rerun the audit."
        fi

        # Check actual discretionary/ACL write access as the FTP account.
        if id "$ftp_owner" >/dev/null 2>&1; then
            if runuser -u "$ftp_owner" -- test -w "$private_dir" 2>/dev/null; then
                record_finding HIGH "FTP account can write to installed WWW/private code" \
                    "$private_dir" "FTP account=$ftp_owner; owner=$private_owner; permissions=$private_mode" \
                    "Remove FTP write access, including inherited group/ACL access. Only the controlled deployment account should update installed service code."
            else
                ok "FTP account cannot write to installed WWW/private: $private_dir"
            fi
        fi

        # Flag symlinks in SRC: deployment must explicitly reject them or safely
        # resolve and constrain targets before copying anything.
        while IFS= read -r -d '' link_path; do
            record_finding WARNING "Symlink found in FTP-writable SRC staging" \
                "$link_path" "Symlink target=$(readlink "$link_path" 2>/dev/null || echo unknown)" \
                "The deployment script should reject symlinks (including dangling links) and ensure no uploaded path can escape SRC."
        done < <(find "$src_dir" -xdev -type l -print0 2>/dev/null)

        # FTP must not be able to modify the deployment script. This optional
        # check is exact when DEPLOY_SCRIPT_PATH is configured by the operator.
        if [[ -n "$DEPLOY_SCRIPT_PATH" ]]; then
            if [[ ! -f "$DEPLOY_SCRIPT_PATH" ]]; then
                record_finding WARNING "Configured deployment script was not found" \
                    "$DEPLOY_SCRIPT_PATH" "DEPLOY_SCRIPT_PATH does not identify a regular file" \
                    "Set DEPLOY_SCRIPT_PATH to the actual installer script and rerun the audit."
            else
                script_owner="$(stat -c '%U' "$DEPLOY_SCRIPT_PATH" 2>/dev/null || echo unknown)"
                script_mode="$(stat -c '%a' "$DEPLOY_SCRIPT_PATH" 2>/dev/null || echo unknown)"
                if [[ "$script_owner" != root && "$script_owner" != "$DEPLOY_USER" ]]; then
                    record_finding HIGH "Deployment script is not owned by root or the deployment user" \
                        "$DEPLOY_SCRIPT_PATH" "Owner=$script_owner; permissions=$script_mode" \
                        "Make the deployment script owned by root or the dedicated deployment account, after verifying the intended owner."
                elif [[ "$script_mode" != unknown ]] && (( (8#$script_mode & 0022) != 0 )); then
                    record_finding HIGH "Deployment script is group- or world-writable" \
                        "$DEPLOY_SCRIPT_PATH" "Owner=$script_owner; permissions=$script_mode" \
                        "Remove group/other write permission and ensure FTP accounts cannot modify the script or its parent directories."
                else
                    ok "Deployment script owner and write permissions look restricted: $DEPLOY_SCRIPT_PATH"
                fi
                if id "$ftp_owner" >/dev/null 2>&1 && runuser -u "$ftp_owner" -- test -w "$DEPLOY_SCRIPT_PATH" 2>/dev/null; then
                    record_finding CRITICAL "FTP account can modify the deployment script" \
                        "$DEPLOY_SCRIPT_PATH" "FTP account=$ftp_owner" \
                        "Remove all FTP-user write access from the script and every parent directory; treat this as a deployment-boundary compromise."
                fi
            fi
        else
            info "Deployment script ownership check skipped; set DEPLOY_SCRIPT_PATH to enable it."
        fi
    done
    shopt -u nullglob
else
    info "/home does not exist; per-site SRC/private checks skipped."
fi

# ------------------------------------------------------------------
section "9. WEBROOT SENSITIVE PATHS"

if [[ -d /var/www ]]; then
    for name in .env .git .svn wp-config.php composer.json composer.lock .htaccess; do
        while IFS= read -r path; do
            [[ -n "$path" ]] || continue
            info "Review webroot path: $path"
            if [[ "$name" == ".env" || "$name" == ".git" || "$name" == ".svn" ]]; then
                record_finding WARNING "Potentially sensitive or repository path exists under webroot" \
                    "$path" "Found name: $name" \
                    "Ensure Nginx denies HTTP access to this path or move it outside the document root. Existence alone does not prove public exposure."
            fi
        done < <(find /var/www -xdev -name "$name" -print 2>/dev/null)
    done
fi

# ------------------------------------------------------------------
section "10. FIREWALL AND LISTENING PORTS"

if check_command ufw; then
    ufw status verbose 2>&1 || true
    if ufw status 2>/dev/null | grep -q "Status: active"; then
        ok "UFW reports active"
    else
        record_finding WARNING "UFW is not active" \
            "UFW configuration / firewall manager" "ufw status is inactive" \
            "Check whether another firewall (for example, nftables or provider firewall) is protecting the host before enabling UFW."
    fi
else
    info "UFW is not installed; another firewall may be in use."
fi

echo
info "Listening TCP/UDP sockets"
ss -lntup 2>/dev/null || true

# ------------------------------------------------------------------
section "11. AVAILABLE PACKAGE UPDATES"

if check_command apt-get; then
    updates="$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true)"
    if [[ -n "$updates" ]]; then
        record_finding WARNING "Package upgrades are available" \
            "APT package database" "apt-get -s upgrade lists updates" \
            "Review the package list and apply updates during an approved maintenance window."
        echo "$updates"
    else
        ok "No package upgrades reported by the current APT cache"
    fi
fi

# ------------------------------------------------------------------
section "12. FINAL SECURITY CONCLUSION"

echo
echo "Audit completed: $(date)"
echo "Host: $(hostname)"
echo
echo "Successful checks: $SUCCESS"
echo "Critical findings: $CRITICAL"
echo "High-risk findings: $HIGH"
echo "Warnings: $WARNINGS"

if (( CRITICAL > 0 )); then
    echo
    echo -e "${RED}================ CRITICAL FINDINGS ================${RESET}"
    for finding in "${CRITICAL_FINDINGS[@]}"; do
        echo -e "${RED}- $finding${RESET}"
    done
fi

if (( HIGH > 0 )); then
    echo
    echo -e "${RED}================ HIGH-RISK FINDINGS ================${RESET}"
    for finding in "${HIGH_FINDINGS[@]}"; do
        echo -e "${RED}- $finding${RESET}"
    done
fi

if (( WARNINGS > 0 )); then
    echo
    echo -e "${YELLOW}================ WARNINGS ================${RESET}"
    for finding in "${WARNING_FINDINGS[@]}"; do
        echo -e "${YELLOW}- $finding${RESET}"
    done
fi

echo
if (( CRITICAL > 0 )); then
    echo -e "${RED}SECURITY STATUS: CRITICAL - IMMEDIATE REVIEW REQUIRED${RESET}"
elif (( HIGH > 0 )); then
    echo -e "${RED}SECURITY STATUS: HIGH RISK - ACTION REQUIRED${RESET}"
elif (( WARNINGS > 0 )); then
    echo -e "${YELLOW}SECURITY STATUS: REVIEW RECOMMENDED${RESET}"
else
    echo -e "${GREEN}SECURITY STATUS: NO FINDINGS REPORTED${RESET}"
fi

echo
echo "Report: $REPORT"
echo "Report permissions: 600"
echo
echo "IMPORTANT:"
echo "- This is a read-only configuration and filesystem audit."
echo "- A finding is not proof of exploitation."
echo "- SSH effective values shown by sshd -T use the default connection context;"
echo "  Match blocks can produce different values for particular users/addresses."
echo "- The reported SSH source line is a candidate directive, not guaranteed to"
echo "  be the winning directive after Include and Match processing."
echo "- ChrootDirectory parent path components also need correct ownership."
echo "- Sensitive filename detection does not prove that a file is web-accessible."
echo "- SRC is treated as untrusted FTP-writable staging; WWW/private is treated as installed code."
echo "- Deployment-script checks require DEPLOY_SCRIPT_PATH; configure it to audit the exact script."
echo "- This script does not prove uploaded JavaScript is safe to execute; review code/dependencies separately."
echo "- This script does not scan file contents for malware or application bugs."
echo "- Verify every proposed permission/ownership change before applying it."
echo
echo "================ AUDIT FINISHED ================"
