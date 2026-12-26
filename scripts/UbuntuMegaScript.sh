#!/usr/bin/env bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/snap/bin; export PATH #
if [ ! -f "$0" ] && [ ! -t 0 ]; then echo "Piped scripts cannot answer the README prompts. Save this script as a file first, then run:  sudo bash <file>" >&2; exit 1; fi #
if [ -f "$0" ] && grep -q "$(printf '\r')" "$0" 2>/dev/null; then _cpfix="$(mktemp /tmp/cp-lf.XXXXXX)"; tr -d '\r' < "$0" > "$_cpfix" && exec bash "$_cpfix" "$@"; fi #
# Require Bash even if the file is accidentally started with `sh script.sh`.
if [ -z "${BASH_VERSION:-}" ]; then
  exec /usr/bin/env bash "$0" "$@"
fi
# Ignore planted environment settings, aliases and exported functions that replace commands.
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT BASH_ENV ENV CDPATH GLOBIGNORE GREP_OPTIONS GREP_COLORS POSIXLY_CORRECT TMPDIR
IFS=$' \t\n'; umask 022; unalias -a
for _cpf in $(compgen -A function); do unset -f "$_cpf" 2>/dev/null; done; unset _cpf
case " $* " in *" --self-test "*|*" --help "*|*" -h "*) ;; *) if [ "$(id -u)" -ne 0 ] && [ -f "$0" ] && command -v sudo >/dev/null 2>&1; then echo "Re-running with sudo (root is required)..."; exec sudo -E bash "$0" "$@"; fi ;; esac
# =====================================================================
# UbuntuMegaScript - CyberPatriot Interactive Ubuntu Hardening Script (Mint script core + Ubuntu desktop module)
# ULTIMATE BUILD: score-gap fixes + README scenario wizard + complete 0-108 Linux guide audit
# Target OS: Ubuntu 20.04 / 22.04 / 24.04 LTS (GNOME/GDM; flavors with LightDM too); Mint images: use Mint_script.sh
# HOW TO RUN (single self-contained file - nothing else to download):
#   1. Save this file on the image, e.g. as ~/Desktop/UbuntuMegaScript.sh
#   2. Answer and save the Forensics Questions first.
#   3. In a terminal:  sudo bash ~/Desktop/UbuntuMegaScript.sh
#      (Windows line endings, running with "sh", or forgetting sudo are fixed automatically.)
#   Optional flags: --aggressive / --conservative (auto-approve destructive fixes or not),
#                   --samba-guest, -y (non-interactive), --audit-only, --self-test, --help
# Includes the Extension Pack (Section X): extra persistence, account, service, kernel,
#   firewall and permission remediation with a change ledger in /var/log/cp-ext/.
# =====================================================================

# Never stop at package-manager dialogs (needrestart, ucf config merges, apt-listchanges pager).
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l UCF_FORCE_CONFFOLD=1 APT_LISTCHANGES_FRONTEND=none
OS_ID="unknown"; OS_ID_LIKE=""; OS_VERSION_ID="unknown"; OS_VERSION_CODENAME=""
if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_ID_LIKE="${ID_LIKE:-}"
  OS_VERSION_ID="${VERSION_ID:-unknown}"
  OS_VERSION_CODENAME="${VERSION_CODENAME:-}"
fi
APT="apt-get -y -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef"
LOG="/var/log/cp_ubuntu_hardening.log"
PROTECTED_PATHS="/srv/ftp /var/ftp"
R=$'\033[1;31m'; G=$'\033[1;32m'; Y=$'\033[1;33m'; N=$'\033[0m'

log()  { echo -e "${G}[+]${N} $1"; { echo "$(date +%T) [INFO] $1" >> "$LOG"; } 2>/dev/null || true; { echo "$(date +%T) [SCORE-LOG] $1" >> "$SUMMARY"; } 2>/dev/null || true; }
warn() { echo -e "${Y}[! WARN]${N} $1"; { echo "$(date +%T) [WARN] $1" >> "$LOG"; } 2>/dev/null || true; }
err()  { echo -e "${R}[ERROR]${N} $1"; { echo "$(date +%T) [ERROR] $1" >> "$LOG"; } 2>/dev/null || true; }

finding() {
  echo -e "${Y}[REVIEW]${N} $1"
  { echo "$(date +%T) [REVIEW] $1" >> "$FINDINGS"; } 2>/dev/null || true
}

record_change() {
  local what="${1:-change}"
  printf '%s | %s\n' "$(date '+%F %T' 2>/dev/null || date)" "$what" >> "$CHANGELOG" 2>/dev/null || true
}

protected_path() {
  local target="${1:-}" pp
  for pp in $PROTECTED_PATHS; do
    [[ "$target" == "$pp" || "$target" == "$pp"/* ]] && return 0
  done
  return 1
}

installed_pkg() {
  dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | grep -q '^ii'
}

service_exists() {
  systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk '{print $1}' | grep -Fxq "$1"
}

health_service_candidates() {
  case "${1,,}" in
    ssh|sshd|openssh|openssh-server) echo 'ssh.service sshd.service ssh.socket sshd.socket' ;;
    apache|apache2|httpd) echo 'apache2.service httpd.service' ;;
    http|web|webserver|web-server|www) echo 'apache2.service httpd.service nginx.service lighttpd.service caddy.service' ;;
    nginx) echo 'nginx.service nginx.socket' ;;
    lighttpd) echo 'lighttpd.service' ;;
    caddy) echo 'caddy.service' ;;
    ftp|ftpd|ftp-server|file-transfer-protocol) echo 'vsftpd.service proftpd.service pure-ftpd.service pure-ftpd-mysql.service' ;;
    vsftpd) echo 'vsftpd.service' ;;
    proftpd|proftpd-*) echo 'proftpd.service' ;;
    pure-ftpd|pure-ftpd-*) echo 'pure-ftpd.service pure-ftpd-mysql.service' ;;
    samba|smb|smbd) echo 'smbd.service nmbd.service' ;;
    mysql|mysqld|mysql-server|mysql.service) echo 'mysql.service mysqld.service mariadb.service' ;;
    mariadb) echo 'mariadb.service' ;;
    mssql|mssqlserver|sql-server|mssql-server|mssql-server.service) echo 'mssql-server.service' ;;
    postgresql|postgres|postgresql-*|postgresql-server|pgsql) echo 'postgresql.service postgresql@*.service' ;;
    redis|redis-server|redis-server.service) echo 'redis-server.service' ;;
    mongo|mongodb|mongod|mongod.service) echo 'mongod.service mongodb.service' ;;
    elasticsearch|elasticsearch.service) echo 'elasticsearch.service' ;;
    memcached|memcached.service) echo 'memcached.service' ;;
    rabbitmq|rabbitmq-server) echo 'rabbitmq-server.service' ;;
    tomcat|apache-tomcat) echo 'tomcat.service tomcat9.service tomcat10.service' ;;
    tomcat9) echo 'tomcat9.service' ;;
    tomcat10) echo 'tomcat10.service' ;;
    kafka|kafka-server) echo 'kafka.service' ;;
    cassandra) echo 'cassandra.service' ;;
    influxdb|influxdb-server) echo 'influxdb.service' ;;
    couchbase|couchbase-server) echo 'couchbase-server.service' ;;
    grafana|grafana-server) echo 'grafana-server.service' ;;
    jenkins|jenkins-agent) echo 'jenkins.service' ;;
    minio|minio-server) echo 'minio.service' ;;
    bind|bind9|named) echo 'bind9.service named.service' ;;
    dns|dns-server|domain-name-system) echo 'bind9.service named.service dnsmasq.service unbound.service' ;;
    dnsmasq) echo 'dnsmasq.service' ;;
    unbound|unbound-resolver) echo 'unbound.service' ;;
    wg-quick@*.service|openvpn@*.service|openvpn-server@*.service|openvpn-client@*.service|isc-dhcp-server@*.service|dhcpd@*.service|kea-dhcp4-server@*.service|kea-dhcp6-server@*.service) echo "$1" ;;
    wg-quick@*|openvpn@*|openvpn-server@*|openvpn-client@*|isc-dhcp-server@*|dhcpd@*|kea-dhcp4-server@*|kea-dhcp6-server@*) echo "$1.service" ;;
    kea-dhcp4-server|kea-dhcp6-server) echo "$1.service" ;;
    isc-dhcp-server*|dhcpd*|dhcp|dhcp-server|kea|kea-dhcp*) echo 'isc-dhcp-server.service isc-dhcp-server@*.service kea-dhcp4-server.service kea-dhcp6-server.service dhcpd.service dhcpd@*.service' ;;
    nfs|nfs-server|nfs-kernel-server|nfs-common) echo 'nfs-server.service nfs-kernel-server.service' ;;
    rpc|rpcbind) echo 'rpcbind.service' ;;
    snmp|snmpd) echo 'snmpd.service' ;;
    cups|cups-daemon|printing|print-server) echo 'cups.service' ;;
    tftp|tftpd|tftpd-hpa) echo 'tftpd-hpa.service' ;;
    postfix) echo 'postfix.service' ;;
    exim|exim4) echo 'exim4.service' ;;
    sendmail) echo 'sendmail.service' ;;
    smtp|mail|mail-server) echo 'postfix.service exim4.service sendmail.service' ;;
    ldap|openldap|slapd) echo 'slapd.service' ;;
    cron) echo 'cron.service crond.service' ;;
    crond) echo 'crond.service' ;;
    chrony|chronyd) echo 'chrony.service' ;;
    systemd-timesyncd|timesyncd) echo 'systemd-timesyncd.service' ;;
    ntp|timesync|time-sync) echo 'chrony.service systemd-timesyncd.service ntp.service' ;;
    rsyslog|syslog) echo 'rsyslog.service' ;;
    auditd|audit) echo 'auditd.service' ;;
    fail2ban) echo 'fail2ban.service' ;;
    networkmanager|network-manager) echo 'NetworkManager.service' ;;
    containerd) echo 'containerd.service' ;;
    podman) echo 'podman.service' ;;
    libvirt|libvirtd|virtualization) echo 'libvirtd.service virtqemud.service' ;;
    prometheus) echo 'prometheus.service' ;;
    nagios|nagios-nrpe|nrpe) echo 'nagios-nrpe-server.service nrpe.service' ;;
    zabbix|zabbix-agent|zabbix-agent2) echo 'zabbix-agent.service zabbix-agent2.service' ;;
    avahi|mdns) echo 'avahi-daemon.service' ;;
    bluetooth) echo 'bluetooth.service' ;;
    docker) echo 'docker.service' ;;
    openvpn.service) echo 'openvpn.service' ;;
    openvpn|openvpn-server|openvpn-client) echo 'openvpn.service openvpn@*.service openvpn-server@*.service openvpn-client@*.service' ;;
    wireguard|wg-quick) echo 'wg-quick@*.service' ;;
    squid|squid-proxy) echo 'squid.service' ;;
    dovecot|imap|pop3|mail-retrieval) echo 'dovecot.service' ;;
    cockpit|cockpit-ws) echo 'cockpit.service cockpit.socket' ;;
    unattended-upgrades|automatic-updates) echo 'unattended-upgrades.service' ;;
    xrdp) echo 'xrdp.service xrdp-sesman.service' ;;
    *.service|*.socket|*.timer|*.path|*.target) echo "$1" ;;
    *)
      if [[ "$1" =~ ^[A-Za-z0-9_.@*?-]+(\.(service|socket|timer|path|target))?$ ]]; then
        if [[ "$1" == *.* ]]; then echo "$1"; else echo "$1.service"; fi
      else
        return 1
      fi ;;
  esac
}

health_service_active() {
  local candidates="$1" unit
  for unit in $candidates; do
    systemctl is-active --quiet "$unit" 2>/dev/null && return 0
  done
  return 1
}

enable_required_services() {
  local required_service service_candidates candidate_unit actual_unit found_required all_units choose_one selected_unit selected_active
  all_units=$(systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}')
  for required_service in $KEEP_SERVICES; do
    service_candidates=$(health_service_candidates "$required_service" 2>/dev/null) || continue
    choose_one="no"
    case "${required_service,,}" in
      http|web|webserver|web-server|www|apache|apache2|httpd|ftp|ftpd|ftp-server|file-transfer-protocol|dns|dns-server|domain-name-system|bind|bind9|named|mysql|mysqld|mysql-server|mariadb|postgresql|postgres|postgresql-server|pgsql|dhcp|dhcp-server|dhcpd|isc-dhcp-server*|kea|kea-dhcp*|nfs|nfs-server|nfs-kernel-server|postfix|smtp|mail|mail-server|exim|exim4|sendmail|pure-ftpd|pure-ftpd-*|tomcat|apache-tomcat|mongo|mongodb|cron|ntp|chrony|chronyd|timesync|time-sync) choose_one="yes" ;;
    esac
    if [ "$choose_one" = "yes" ]; then
      found_required="no"; selected_unit=""; selected_active="no"
      for candidate_unit in $service_candidates; do
        for actual_unit in $all_units; do
          [[ "$actual_unit" == $candidate_unit ]] || continue
          found_required="yes"
          if systemctl is-active --quiet "$actual_unit" 2>/dev/null; then selected_unit="$actual_unit"; selected_active="yes"; break 2; fi
          [ -n "$selected_unit" ] || selected_unit="$actual_unit"
        done
      done
      if [ "$found_required" = "yes" ] && [ "$selected_active" = "yes" ]; then
        log "README-required role '$required_service' already active via $selected_unit"
      elif [ "$found_required" = "yes" ] && [ -n "$selected_unit" ]; then
        systemctl unmask "$selected_unit" >/dev/null 2>&1 || true
        systemctl enable --now "$selected_unit" >/dev/null 2>&1 || true
        systemctl is-active --quiet "$selected_unit" 2>/dev/null && log "Enabled README-required role '$required_service' via $selected_unit"
      else
        finding "README-required service '$required_service' has no matching installed systemd unit (checked: $service_candidates)"
      fi
      continue
    fi
    found_required="no"
    for candidate_unit in $service_candidates; do
      for actual_unit in $all_units; do
        [[ "$actual_unit" == $candidate_unit ]] || continue
        found_required="yes"
        systemctl unmask "$actual_unit" >/dev/null 2>&1 || true
        systemctl enable --now "$actual_unit" >/dev/null 2>&1 || true
        systemctl is-active --quiet "$actual_unit" 2>/dev/null && log "Enabled README-required service '$required_service' via $actual_unit"
      done
    done
    [ "$found_required" = "yes" ] || finding "README-required service '$required_service' has no matching installed systemd unit (checked: $service_candidates)"
  done
}

normalize_list() {
  local s="$1" w out=" " IFS=$' \t\n'
  local -a parts=()
  s="${s//,/ }"; s="${s//;/ }"; s="${s//$'\t'/ }"; s="${s//$'\r'/ }"; s="${s//$'\n'/ }"
  read -ra parts <<< "$s"
  for w in "${parts[@]}"; do
    case "$out" in *" $w "*) ;; *) out="$out$w " ;; esac
  done
  out="${out# }"
  printf '%s' "${out% }"
}

# UFW writes port ranges with a colon and needs a protocol for them (6000-6010 -> 6000:6010/tcp).
cp_ufw_port() {
  if [[ "$1" =~ ^([0-9]+)[-:]([0-9]+)(/(tcp|udp))?$ ]]; then
    printf '%s:%s%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]:-/tcp}"
  else
    printf '%s' "$1"
  fi
}

ufw_rule_port_matches() {
  local requested="${1,,}" listed="${2,,}" request_proto="tcp" listed_proto="" request_ports listed_ports rp lp req_start req_end list_start list_end
  local -a req_parts=() listed_parts=()
  case "$requested" in */tcp) request_proto=tcp; requested="${requested%/tcp}" ;; */udp) request_proto=udp; requested="${requested%/udp}" ;; esac
  case "$listed" in */tcp) listed_proto=tcp; listed="${listed%/tcp}" ;; */udp) listed_proto=udp; listed="${listed%/udp}" ;; esac
  requested="${requested//:/-}"; listed="${listed//:/-}"
  [[ "$requested" =~ ^[0-9]+(-[0-9]+)?$ ]] || return 1
  [[ "$listed" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]] || return 1
  [ -n "$request_proto" ] && [ -n "$listed_proto" ] && [ "$request_proto" != "$listed_proto" ] && return 1
  [ "$request_proto" = udp ] && [ -z "$listed_proto" ] && return 1
  request_ports="$requested"; listed_ports="$listed"
  IFS=',' read -ra req_parts <<< "$request_ports"
  IFS=',' read -ra listed_parts <<< "$listed_ports"
  for rp in "${req_parts[@]}"; do
    if [[ "$rp" =~ ^([0-9]+)-([0-9]+)$ ]]; then req_start=${BASH_REMATCH[1]}; req_end=${BASH_REMATCH[2]}; else req_start=$rp; req_end=$rp; fi
    for lp in "${listed_parts[@]}"; do
      if [[ "$lp" =~ ^([0-9]+)-([0-9]+)$ ]]; then list_start=${BASH_REMATCH[1]}; list_end=${BASH_REMATCH[2]}; else list_start=$lp; list_end=$lp; fi
      if (( 10#$req_start >= 10#$list_start && 10#$req_end <= 10#$list_end )); then return 0; fi
    done
  done
  return 1
}

ufw_allow_rule_present() {
  local requested="$1" rules line first rest app_ports app_group app_segment app_proto pending_port app_complete
  local -a app_segments=() pending_ports=()
  rules=$(ufw status 2>/dev/null) || return 1
  while IFS= read -r line; do
    read -r first rest <<< "$line"
    [[ "$line" == *ALLOW* ]] || continue
    ufw_rule_port_matches "$requested" "$first" && return 0
    case "$requested" in
      *'/tcp'|*'/udp') [[ "${first,,}" == "${requested,,}" ]] && return 0 ;;
      *[!0-9]*|'') [[ "${first,,}" == "${requested,,}" ]] && return 0 ;;
      *) [[ "$first" == "$requested" || "$first" == "$requested/tcp" ]] && return 0 ;;
    esac
  done <<< "$rules"

  if ! [[ "$requested" =~ ^[0-9]+([-:][0-9]+)?(/(tcp|udp))?$ ]]; then
    ufw_raw_rule_present "allow $requested" && return 0
  fi

  # UFW expands application profiles to port rules in `ufw status`. Resolve
  # profile names (for example OpenSSH or Samba) to those ports for read-back.
  app_ports=$(ufw app info "$requested" 2>/dev/null | awk '
    tolower($1)=="ports:" {in_ports=1; sub(/^[^:]*:[[:space:]]*/, ""); if (NF) printf "%s ", $0; next}
    in_ports && /^[[:space:]]+[0-9]/ {gsub(/^[[:space:]]+|[[:space:]]+$/, ""); printf "%s ", $0; next}
    in_ports && NF {exit}
    END {if (in_ports) printf "\n"}
  ')
  if [ -n "$app_ports" ]; then
    app_complete="yes"
    for app_group in $app_ports; do
      app_group="${app_group%,}"
      [ -n "$app_group" ] || continue
      IFS=',' read -ra app_segments <<< "$app_group"
      pending_ports=()
      for app_segment in "${app_segments[@]}"; do
        app_segment=$(trim_ws "$app_segment")
        [ -n "$app_segment" ] || continue
        if [[ "$app_segment" =~ /(tcp|udp)$ ]]; then
          app_proto="${BASH_REMATCH[1]}"
          app_segment="${app_segment%/*}"
          for pending_port in "${pending_ports[@]}" "$app_segment"; do
            if [ -n "$pending_port" ] && ! ufw_allow_rule_present "${pending_port}/${app_proto}"; then app_complete="no"; break; fi
          done
          pending_ports=()
        else
          pending_ports+=("$app_segment")
        fi
        [ "$app_complete" = "yes" ] || break
      done
      if [ "$app_complete" = "yes" ]; then
        for pending_port in "${pending_ports[@]}"; do
          if ! ufw_allow_rule_present "${pending_port}/tcp"; then app_complete="no"; break; fi
        done
      fi
      [ "$app_complete" = "yes" ] || break
    done
    [ "$app_complete" = "yes" ] && return 0
  fi
  return 1
}

ufw_deny_rule_present() {
  local requested="$1" rules line first action rest
  rules=$(ufw status 2>/dev/null) || return 1
  while IFS= read -r line; do
    read -r first action rest <<< "$line"
    [[ "${action^^}" == DENY || "${action^^}" == REJECT ]] || continue
    ufw_rule_port_matches "$requested" "$first" && return 0
    case "$requested" in
      *'/tcp'|*'/udp') [[ "${first,,}" == "${requested,,}" ]] && return 0 ;;
      *[!0-9]*|'') [[ "${first,,}" == "${requested,,}" ]] && return 0 ;;
      *) [[ "$first" == "$requested" || "$first" == "$requested/tcp" ]] && return 0 ;;
    esac
  done <<< "$rules"
  return 1
}

ufw_raw_rule_present() {
  local requested line
  requested=$(trim_ws "${1#ufw }")
  requested=$(printf '%s' "$requested" | sed -E 's/[[:space:]]+/ /g;s/^ | $//g')
  command -v ufw >/dev/null 2>&1 || return 1
  while IFS= read -r line; do
    line=$(trim_ws "${line#ufw }")
    line=$(printf '%s' "$line" | sed -E 's/[[:space:]]+/ /g;s/^ | $//g')
    [ "$line" = "$requested" ] && return 0
  done < <(ufw show added 2>/dev/null)
  return 1
}

ask() {
  local prompt="${1:-Continue?}"
  local default="${2:-Y}"
  local reply=""

  if [ "${ALL_MODULES:-no}" = "yes" ]; then
    [[ "$default" =~ ^[Yy]$ ]]
    return $?
  fi

  if [[ "$default" =~ ^[Yy]$ ]]; then
    printf '? %s [Y/n]: ' "$prompt" >/dev/tty
  else
    printf '? %s [y/N]: ' "$prompt" >/dev/tty
  fi

  IFS= read -r reply </dev/tty || reply=""
  reply="${reply:-$default}"
  [[ "${reply,,}" =~ ^(y|yes)$ ]]
}

ask_timed() {
  local prompt="${1:-Continue?}"
  local default="${2:-Y}"
  local reply=""

  if [ "${ALL_MODULES:-no}" = "yes" ]; then
    if [[ "$default" =~ ^[Nn]$ ]]; then
      return 1
    fi
    return 0
  fi

  if [ "${FAST_MODE:-no}" = "yes" ]; then
    printf '? %s [%s] (auto-%s in 10s): ' "$prompt" "$default" "$default" >/dev/tty
    if IFS= read -r -t 10 reply </dev/tty; then
      :
    else
      printf '\n' >/dev/tty
      printf '[Timeout -> Auto %s]\n' "$default"
      reply="$default"
    fi
  else
    printf '? %s [%s]: ' "$prompt" "$default" >/dev/tty
    IFS= read -r reply </dev/tty || reply=""
  fi

  reply="${reply:-$default}"
  [[ "${reply,,}" =~ ^(y|yes)$ ]]
}

# Destructive/ambiguous actions always require an explicit YES, even in FAST/ALL mode -
# except high-confidence fixes marked "auto", which aggressive mode approves automatically.
ask_dangerous() {
  local prompt="${1:-Dangerous action}"
  local mode="${2:-}"
  local reply=""
  if [ "$mode" = "auto" ] && [ "${AGGRESSIVE_AUTO:-yes}" = "yes" ]; then
    printf '%s[AUTO-APPROVED]%s %s\n' "$R" "$N" "$prompt"
    { echo "$(date +%T) [AUTO-APPROVED] $prompt" >> "$LOG"; } 2>/dev/null || true
    record_change "Auto-approved: $prompt"
    return 0
  fi
  if [ "${NON_INTERACTIVE:-no}" = "yes" ]; then return 1; fi
  if [ "${ALL_MODULES:-no}" = "yes" ] && [ "${STEP_BY_STEP:-no}" != "yes" ]; then
    finding "Skipped (needs a human decision): $prompt"
    return 1
  fi
  printf '! %s Type YES to continue: ' "$prompt" >/dev/tty
  IFS= read -r reply </dev/tty || reply=""
  [[ "$reply" == "YES" || "$reply" == "yes" ]]
}

prompt_read() {
  local prompt="${1:-}"
  local var_name="${2:-REPLY}"
  local value=""
  printf '%s' "$prompt" >/dev/tty
  IFS= read -r value </dev/tty || value=""
  printf -v "$var_name" '%s' "$value"
}


# Prompt with useful live data directly above the decision so the competitor does not
# have to leave the script to hunt for basic state.
show_state() {
  local title="${1:-State}" cmd="${2:-true}"
  echo -e "\n${Y}--- ${title} ---${N}"
  bash -c "$cmd" 2>/dev/null | sed 's/^/    /' | head -n 120 || true
}

trim_ws() {
  local x="${1:-}"
  x="${x#"${x%%[![:space:]]*}"}"
  x="${x%"${x##*[![:space:]]}"}"
  printf '%s' "$x"
}

# Read semicolon-delimited specs without destroying commas, slashes, or colons.
prompt_spec() {
  local prompt="${1:-}" var_name="${2:-SPEC}" default_val="${3:-}"
  local value=""
  if [ "$NON_INTERACTIVE" = "yes" ] || [ "$SELF_TEST" = "yes" ]; then
    printf -v "$var_name" '%s' "$default_val"
    return
  fi
  printf '%s' "$prompt" >/dev/tty
  IFS= read -r value </dev/tty || value=""
  [ -n "$value" ] || value="$default_val"
  printf -v "$var_name" '%s' "$value"
}

# Set a key=value exactly once in a simple daemon config. This is intentionally
# simpler than set_kv for scorer-sensitive files such as vsftpd.conf.
set_simple_kv() {
  local file="$1" key="$2" value="$3" tmp
  [ -f "$file" ] || touch "$file"
  tmp=$(mktemp)
  awk -v k="$key" -v v="$value" '
    BEGIN { done=0 }
    {
      line=$0
      t=line
      sub(/^[[:space:]]*#?[[:space:]]*/, "", t)
      if (t ~ ("^" k "[[:space:]]*=")) {
        if (!done) { print k "=" v; done=1 }
        next
      }
      print line
    }
    END { if (!done) print k "=" v }
  ' "$file" > "$tmp" && cat "$tmp" > "$file"
  rm -f "$tmp"
}

ensure_ssh_root_disabled() {
  command -v sshd >/dev/null 2>&1 || return 1
  mkdir -p /etc/ssh/sshd_config.d
  cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.cp-ultimate.bak 2>/dev/null || true
  # Keep an explicit main-file line because some CyberPatriot scorers inspect it directly.
  ext_sshd_main_set /etc/ssh/sshd_config "PermitRootLogin no" || true
  cat > /etc/ssh/sshd_config.d/00-cyberpatriot-root.conf <<'EOF'
PermitRootLogin no
PermitEmptyPasswords no
EOF
  if sshd -t >/dev/null 2>&1; then
    systemctl reload ssh.service >/dev/null 2>&1 || systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart sshd.service >/dev/null 2>&1 || true
    sshd -T 2>/dev/null | grep -Eq '^permitrootlogin no$'
    return $?
  fi
  [ -f /etc/ssh/sshd_config.cp-ultimate.bak ] && cp -p /etc/ssh/sshd_config.cp-ultimate.bak /etc/ssh/sshd_config
  rm -f /etc/ssh/sshd_config.d/00-cyberpatriot-root.conf
  return 1
}

ensure_ufw_active() {
  command -v ufw >/dev/null 2>&1 || $APT install ufw >/dev/null 2>&1 || return 1
  mkdir -p /etc/ufw
  [ -f /etc/ufw/ufw.conf ] || printf 'ENABLED=yes\n' > /etc/ufw/ufw.conf
  set_simple_kv /etc/ufw/ufw.conf ENABLED yes
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw logging on >/dev/null 2>&1 || true
  local p
  for p in $UFW_ALLOW; do ufw allow "$(cp_ufw_port "$p")" >/dev/null 2>&1 || warn "Failed allowing UFW port $p"; done
  for p in $UFW_DENY; do ufw deny "$(cp_ufw_port "$p")" >/dev/null 2>&1 || true; done
  if [ -n "${UFW_RAW_RULES:-}" ]; then
    IFS=';' read -ra _ufwrules <<< "$UFW_RAW_RULES"
    local rule
    for rule in "${_ufwrules[@]}"; do
      rule=$(trim_ws "$rule"); [ -n "$rule" ] || continue
      # shellcheck disable=SC2086
      ufw $rule >/dev/null 2>&1 || warn "Custom UFW rule failed: $rule"
    done
  fi
  ufw --force enable >/dev/null 2>&1 || true
  systemctl enable ufw.service >/dev/null 2>&1 || true
  systemctl start ufw.service >/dev/null 2>&1 || true
  ufw reload >/dev/null 2>&1 || true
  grep -Eq '^ENABLED=yes$' /etc/ufw/ufw.conf 2>/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'
}

tr2_force_ufw_active() {
  # First use the normal scenario-aware path. If that does not result in an active
  # firewall, the known TR2 profile permits a controlled UFW reset and rebuild.
  ensure_ufw_active && return 0
  command -v ufw >/dev/null 2>&1 || $APT install ufw >/dev/null 2>&1 || return 1
  ufw --force reset >/dev/null 2>&1 || true
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw allow 22/tcp >/dev/null 2>&1 || true
  ufw allow 21/tcp >/dev/null 2>&1 || true
  local p
  for p in $UFW_ALLOW; do ufw allow "$(cp_ufw_port "$p")" >/dev/null 2>&1 || warn "Failed allowing UFW port $p"; done
  for p in $UFW_DENY; do ufw deny "$(cp_ufw_port "$p")" >/dev/null 2>&1 || true; done
  set_simple_kv /etc/ufw/ufw.conf ENABLED yes
  ufw --force enable >/dev/null 2>&1 || true
  systemctl unmask ufw.service >/dev/null 2>&1 || true
  systemctl enable ufw.service >/dev/null 2>&1 || true
  systemctl restart ufw.service >/dev/null 2>&1 || true
  ufw reload >/dev/null 2>&1 || true
  grep -Eq '^ENABLED=yes$' /etc/ufw/ufw.conf 2>/dev/null && \
    ufw status 2>/dev/null | grep -q 'Status: active'
}

tr2_force_vsftpd_current() {
  # This image scores VSFTPD being current and penalizes removing/stopping it.
  # Try the normal repositories, repair them to the official Mint/Ubuntu set if
  # needed, and then install the candidate version rather than only requesting an
  # upgrade and assuming it succeeded.
  apt-get update >> "$LOG" 2>&1 || { repair_mint_official_sources || return 1; }
  DEBIAN_FRONTEND=noninteractive apt-get install -y vsftpd >> "$LOG" 2>&1 || return 1
  local iv cv
  iv=$(dpkg-query -W -f='${Version}' vsftpd 2>/dev/null || true)
  cv=$(apt-cache policy vsftpd 2>/dev/null | awk '/Candidate:/ {print $2; exit}')
  [ -n "$iv" ] && [ -n "$cv" ] && [ "$cv" != '(none)' ] && [ "$iv" = "$cv" ]
}

tr2_force_anonymous_ftp() {
  tr2_force_vsftpd_current || return 1
  mkdir -p /var/ftp /var/run/vsftpd/empty
  chown root:root /var/ftp /var/run/vsftpd/empty 2>/dev/null || true
  chmod 755 /var/ftp /var/run/vsftpd/empty 2>/dev/null || true
  [ -f /etc/vsftpd.conf ] || return 1
  cp -p /etc/vsftpd.conf /etc/vsftpd.conf.cp-tr2.bak 2>/dev/null || true
  set_simple_kv /etc/vsftpd.conf anonymous_enable YES
  set_simple_kv /etc/vsftpd.conf local_enable NO
  set_simple_kv /etc/vsftpd.conf anon_root /var/ftp
  systemctl unmask vsftpd.service >/dev/null 2>&1 || true
  systemctl enable vsftpd.service >/dev/null 2>&1 || true
  systemctl restart vsftpd.service >/dev/null 2>&1 || true
  if ! systemctl is-active --quiet vsftpd.service 2>/dev/null; then
    # Reinstall the package once as a fallback, without deleting public FTP data.
    DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall vsftpd >> "$LOG" 2>&1 || true
    set_simple_kv /etc/vsftpd.conf anonymous_enable YES
    set_simple_kv /etc/vsftpd.conf local_enable NO
    set_simple_kv /etc/vsftpd.conf anon_root /var/ftp
    systemctl restart vsftpd.service >/dev/null 2>&1 || true
  fi
  grep -Eq '^anonymous_enable=YES$' /etc/vsftpd.conf 2>/dev/null && \
  grep -Eq '^local_enable=NO$' /etc/vsftpd.conf 2>/dev/null && \
  grep -Eq '^anon_root=/var/ftp$' /etc/vsftpd.conf 2>/dev/null && \
  systemctl is-active --quiet vsftpd.service 2>/dev/null
}

configure_faillock_exact() {
  command -v pam-auth-update >/dev/null 2>&1 || return 1
  if ! ext_pam_module_path pam_faillock.so >/dev/null; then
    $APT install libpam-modules libpam-runtime >/dev/null 2>&1 || true
  fi
  ext_pam_module_path pam_faillock.so >/dev/null || return 1
  cp -p /etc/pam.d/common-auth /etc/pam.d/common-auth.cp-ultimate.bak 2>/dev/null || true
  cp -p /etc/pam.d/common-account /etc/pam.d/common-account.cp-ultimate.bak 2>/dev/null || true
  cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Lockout on failed logins
Default: no
Priority: 0
Auth-Type: Primary
Auth:
    [default=die] pam_faillock.so authfail
EOF
  cat > /usr/share/pam-configs/faillock_reset <<'EOF'
Name: Reset lockout on success
Default: no
Priority: 0
Auth-Type: Additional
Auth:
    required pam_faillock.so authsucc
EOF
  cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify on account lockout
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
    requisite pam_faillock.so preauth
EOF
  # --force is important because CyberPatriot images often already contain local PAM edits.
  DEBIAN_FRONTEND=noninteractive pam-auth-update --force \
    --enable faillock \
    --enable faillock_reset \
    --enable faillock_notify >/dev/null 2>&1 || true
  mkdir -p /etc/security
  touch /etc/security/faillock.conf
  set_simple_kv /etc/security/faillock.conf deny "${FAILLOCK_DENY:-5}"
  set_simple_kv /etc/security/faillock.conf fail_interval "${FAILLOCK_INTERVAL:-900}"
  set_simple_kv /etc/security/faillock.conf unlock_time "${FAILLOCK_UNLOCK:-900}"
  if grep -q 'pam_faillock.so.*preauth' /etc/pam.d/common-auth 2>/dev/null && \
     grep -q 'pam_faillock.so.*authfail' /etc/pam.d/common-auth 2>/dev/null && \
     grep -q 'pam_faillock.so.*authsucc' /etc/pam.d/common-auth 2>/dev/null; then
    return 0
  fi

  # Fallback: explicitly register the profiles one at a time and regenerate PAM.
  # This mirrors the answer-key workflow while avoiding the interactive UI.
  DEBIAN_FRONTEND=noninteractive pam-auth-update --force --enable faillock >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive pam-auth-update --force --enable faillock_reset >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive pam-auth-update --force --enable faillock_notify >/dev/null 2>&1 || true
  grep -q 'pam_faillock.so.*preauth' /etc/pam.d/common-auth 2>/dev/null && \
  grep -q 'pam_faillock.so.*authfail' /etc/pam.d/common-auth 2>/dev/null && \
  grep -q 'pam_faillock.so.*authsucc' /etc/pam.d/common-auth 2>/dev/null
}

ensure_common_password_policy() {
  [ -f /etc/pam.d/common-password ] || return 1
  # Scorer-compatible line: remember and minlen on pam_unix, plus pwhistory when supported.
  sed -i -E "/pam_unix\\.so/ { s/[[:space:]]+(remember|minlen)=[0-9]+//g; s/$/ remember=${PASSWORD_HISTORY:-5} minlen=${MIN_LEN:-10}/; }" /etc/pam.d/common-password
  sed -i -E 's/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth /etc/pam.d/common-password 2>/dev/null || true
  if ext_pam_module_path pam_pwhistory.so >/dev/null; then
    if grep -q 'pam_pwhistory.so' /etc/pam.d/common-password; then
      sed -i -E "s/remember=[0-9]+/remember=${PASSWORD_HISTORY:-5}/g" /etc/pam.d/common-password
    else
      sed -i -E "/pam_unix\\.so/i password required pam_pwhistory.so remember=${PASSWORD_HISTORY:-5} use_authtok" /etc/pam.d/common-password
    fi
  fi
  grep -E 'pam_unix\.so' /etc/pam.d/common-password | grep -Eq "remember=${PASSWORD_HISTORY:-5}.*minlen=${MIN_LEN:-10}|minlen=${MIN_LEN:-10}.*remember=${PASSWORD_HISTORY:-5}"
}

mint_codename() {
  . /etc/os-release 2>/dev/null || true
  [ "${ID:-}" = "linuxmint" ] || return 1
  printf '%s' "${VERSION_CODENAME:-}"
}
ubuntu_base_codename() {
  local c=""
  . /etc/os-release 2>/dev/null || true
  if [ "${ID:-}" = "ubuntu" ]; then
    printf '%s' "${VERSION_CODENAME:-}"
    return 0
  fi
  if [ -r /etc/upstream-release/lsb-release ]; then
    c=$(awk -F= '$1=="DISTRIB_CODENAME" {gsub(/\"/,"",$2); print $2}' /etc/upstream-release/lsb-release)
  fi
  if [ -z "$c" ] && [ -r /etc/os-release ]; then
    c=$(awk -F= '$1=="UBUNTU_CODENAME" {gsub(/\"/,"",$2); print $2}' /etc/os-release)
  fi
  printf '%s' "$c"
}

repair_mint_official_sources() {
  local mc="" uc="" stamp backup distro_id="unknown" ubuntu_mirror=""
  . /etc/os-release 2>/dev/null || true
  distro_id="${ID:-unknown}"
  case "$distro_id" in
    linuxmint)
      mc=$(mint_codename); uc=$(ubuntu_base_codename)
      [ -n "$mc" ] && [ -n "$uc" ] || { warn "Could not determine Mint and Ubuntu base codenames"; return 1; }
      ;;
    ubuntu)
      uc=$(ubuntu_base_codename)
      [ -n "$uc" ] || { warn "Could not determine Ubuntu codename"; return 1; }
      ;;
    *)
      warn "Skipped Mint/Ubuntu repository repair on unsupported distribution '$distro_id'"
      return 1
      ;;
  esac
  case "$(dpkg --print-architecture 2>/dev/null || echo unknown)" in
    amd64|i386) ubuntu_mirror="http://archive.ubuntu.com/ubuntu" ;;
    *) ubuntu_mirror="http://ports.ubuntu.com/ubuntu-ports" ;;
  esac
  stamp=$(date +%Y%m%d-%H%M%S 2>/dev/null || echo now)
  backup="/root/cp-apt-sources-$stamp"
  mkdir -p "$backup"
  cp -a /etc/apt/sources.list /etc/apt/sources.list.d "$backup"/ 2>/dev/null || true
  mkdir -p /etc/apt/sources.list.d
  # A broken third-party source can make apt update fail even after adding official mirrors.
  # When the user authorizes "repair to official repositories", disable active list/deb822
  # source files after backing them up, then rebuild only the Mint/Ubuntu official set.
  : > /etc/apt/sources.list
  find /etc/apt/sources.list.d -maxdepth 1 -type f \
    \( -name '*.list' -o -name '*.sources' \) -print0 2>/dev/null | \
    while IFS= read -r -d '' oldsrc; do
      [ "$(basename "$oldsrc")" = "official-package-repositories.list" ] && continue
      mv -f "$oldsrc" "$oldsrc.cp-disabled" 2>/dev/null || true
    done
  if [ "$distro_id" = "linuxmint" ]; then
    cat > /etc/apt/sources.list.d/official-package-repositories.list <<EOF
deb http://packages.linuxmint.com $mc main upstream import backport
deb $ubuntu_mirror $uc main restricted universe multiverse
deb $ubuntu_mirror $uc-updates main restricted universe multiverse
deb $ubuntu_mirror $uc-backports main restricted universe multiverse
deb $ubuntu_mirror $uc-security main restricted universe multiverse
EOF
  else
    cat > /etc/apt/sources.list.d/official-package-repositories.list <<EOF
deb $ubuntu_mirror $uc main restricted universe multiverse
deb $ubuntu_mirror $uc-updates main restricted universe multiverse
deb $ubuntu_mirror $uc-backports main restricted universe multiverse
deb $ubuntu_mirror $uc-security main restricted universe multiverse
EOF
  fi
  record_change "Restored official $distro_id repositories; backup=$backup"
  apt-get update >> "$LOG" 2>&1
}

ensure_mint_auto_updates() {
  if command -v mintupdate-automation >/dev/null 2>&1; then
    mintupdate-automation upgrade enable >> "$LOG" 2>&1 || true
  fi
  systemctl enable --now mintupdate-automation-upgrade.timer >/dev/null 2>&1 || true
  mkdir -p /var/lib/linuxmint
  # Mint 21's mintupdate automation also uses this state marker.
  touch /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled 2>/dev/null || true
  if command -v mintupdate-automation >/dev/null 2>&1; then
    systemctl is-enabled mintupdate-automation-upgrade.timer >/dev/null 2>&1 || [ -e /var/lib/linuxmint/mintupdate-automatic-upgrades-enabled ]
  else
    return 1
  fi
}

apply_group_specs() {
  local raw="${GROUP_SPECS:-}" spec group users u
  [ -n "$raw" ] || return 0
  IFS=';' read -ra _specs <<< "$raw"
  for spec in "${_specs[@]}"; do
    spec=$(trim_ws "$spec"); [ -n "$spec" ] || continue
    group=$(trim_ws "${spec%%:*}")
    users="${spec#*:}"
    [ "$group" != "$users" ] || { warn "Invalid group spec: $spec"; continue; }
    getent group "$group" >/dev/null 2>&1 || { addgroup "$group" >/dev/null 2>&1 || groupadd "$group"; record_change "Created README group $group"; }
    users=$(echo "$users" | tr ',' ' ')
    for u in $users; do
      id "$u" >/dev/null 2>&1 || { warn "Group member $u does not exist for $group"; continue; }
      usermod -aG "$group" "$u" >/dev/null 2>&1 && record_change "Added $u to README group $group"
    done
  done
}

apply_age_specs() {
  local raw="$1" flag="$2" label="$3" spec user days
  [ -n "$raw" ] || return 0
  IFS=';' read -ra _ages <<< "$raw"
  for spec in "${_ages[@]}"; do
    spec=$(trim_ws "$spec"); [ -n "$spec" ] || continue
    user=$(trim_ws "${spec%%:*}"); days=$(trim_ws "${spec#*:}")
    if id "$user" >/dev/null 2>&1 && [[ "$days" =~ ^[0-9]+$ ]]; then
      if [ "$flag" = "-M" ]; then ext_unexpire "$user" "$days" || true; fi
      chage "$flag" "$days" "$user" >/dev/null 2>&1 && record_change "Set $label for $user to $days"
    else
      warn "Invalid $label spec: $spec"
    fi
  done
}

apply_expiry_specs() {
  local raw="${USER_EXPIRY_SPECS:-}" spec user date
  [ -n "$raw" ] || return 0
  IFS=';' read -ra _exps <<< "$raw"
  for spec in "${_exps[@]}"; do
    spec=$(trim_ws "$spec"); [ -n "$spec" ] || continue
    user=$(trim_ws "${spec%%:*}"); date=$(trim_ws "${spec#*:}")
    if id "$user" >/dev/null 2>&1 && { [[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || [ "$date" = "-1" ]; }; then
      chage -E "$date" "$user" >/dev/null 2>&1 && record_change "Set account expiration for $user to $date"
    else
      warn "Invalid account-expiration spec: $spec"
    fi
  done
}

apply_permission_specs() {
  local raw="${PERMISSION_SPECS:-}" spec path owner group mode
  [ -n "$raw" ] || return 0
  IFS=';' read -ra _perms <<< "$raw"
  for spec in "${_perms[@]}"; do
    spec=$(trim_ws "$spec"); [ -n "$spec" ] || continue
    IFS='|' read -r path owner group mode <<< "$spec"
    path=$(trim_ws "$path"); owner=$(trim_ws "$owner"); group=$(trim_ws "$group"); mode=$(trim_ws "$mode")
    [ -e "$path" ] || { warn "Permission target missing: $path"; continue; }
    [ -n "$owner" ] && [ -n "$group" ] && chown "$owner:$group" "$path" 2>/dev/null || true
    [ -n "$mode" ] && chmod "$mode" "$path" 2>/dev/null || true
    record_change "Applied README permission spec to $path owner=$owner group=$group mode=$mode"
  done
}

apply_exact_delete_paths() {
  local raw="${EXACT_DELETE_PATHS:-}" f
  [ -n "$raw" ] || return 0
  IFS=';' read -ra _dels <<< "$raw"
  for f in "${_dels[@]}"; do
    f=$(trim_ws "$f"); [ -n "$f" ] || continue
    if protected_path "$f"; then warn "Refusing exact deletion of protected path: $f"; continue; fi
    if [ -e "$f" ]; then
      if ask_dangerous "README says delete '$f'. Delete it now?"; then rm -rf -- "$f" && record_change "Deleted README-prohibited path $f"; fi
    fi
  done
}


inlist() {
  local target="$1" list="$2" item IFS=$' \t\n'
  local -a items=()
  list="${list//,/ }"; list="${list//;/ }"; list="${list//$'\r'/ }"; list="${list//$'\n'/ }"
  read -ra items <<< "$list"
  for item in "${items[@]}"; do [ "$item" = "$target" ] && return 0; done
  return 1
}

service_inlist() {
  local target_lc="${1,,}" item
  for item in $(normalize_list "$2"); do
    [ "${item,,}" = "$target_lc" ] && return 0
  done
  return 1
}

is_kept_family() {
  local p="$1" p_lc kf_lc
  p_lc="${p,,}"
  # Never purge the active OS, network stack, desktop, or VM guest integration.
  # These guards apply even if a broad prohibited-package pattern matches them.
  if [[ "$p_lc" =~ ^(open-vm-tools|virtualbox-guest|qemu-guest|hyperv-|spice-vdagent|linux-image|linux-headers|linux-modules|systemd|network-manager|networkmanager|mint-meta-|ubuntu-desktop|ubuntu-minimal|cinnamon|lightdm|gdm3|ccs|cyberpatriot) ]]; then
    return 0
  fi
  for kf in $KEPT_FAMILIES $KEEP_SERVICES $REQUIRED_SOFTWARE; do
    kf_lc="${kf,,}"
    # Intentional shell-pattern comparison for package-family wildcards.
    if [[ "$p_lc" == $kf_lc ]]; then return 0; fi
  done
  return 1
}

# ---- PACKAGE GUARD ----
# No package change may take the desktop, the login screen, the network, the boot files or the
# VM tools with it. Every apt-get call of this script goes through the check below.
CP_PROTECTED_PKG_RE='^(ssh$|openssh-|ufw|sudo|apparmor|auditd|libpam|network-manager|networkmanager|wpasupplicant|netplan|ifupdown|isc-dhcp-client|dhcpcd|iproute2|ubuntu-desktop|ubuntu-minimal|ubuntu-standard|ubuntu-server|kubuntu-|xubuntu-|lubuntu-|ubuntu-mate-|ubuntu-session|budgie-|unity|linuxmint|mint|cinnamon|nemo|muffin|cjs|mate-|marco|caja|task-|debian-|linux-image|linux-headers|linux-modules|linux-generic|linux-base|linux-firmware|systemd|udev|dbus|grub|shim|initramfs|init$|init-system|sysvinit|lightdm|slick-greeter|unity-greeter|arctica|gdm3|sddm|lxdm|xorg($|-)|xserver-xorg|xinit|x11-|xwayland|mutter|gnome$|gnome-(core|shell|session|settings-daemon|control-center|terminal|keyring|desktop)|nautilus|kde-|kwin|plasma-|xfce4|xfdesktop|xfwm4|thunar$|lxde|lxqt|lxsession|openbox|libgtk|libglib2|libgl1|mesa-|polkit|policykit|accountsservice|udisks2|upower|pipewire$|pulseaudio$|wireplumber$|gvfs$|open-vm-tools|virtualbox-guest|qemu-guest|hyperv-|spice-vdagent|parallels|prl-|xe-guest|walinuxagent|cloud-init|python3$|python3-minimal|python3-apt|perl-base|libc6|libc-bin|apt$|apt-utils|dpkg$|debconf|coreutils|bash$|dash$|login$|passwd$|util-linux|mount$|e2fsprogs|lvm2|cryptsetup|mdadm|btrfs-progs|xfsprogs|dosfstools|kmod$|procps$|cron$|rsyslog$|ca-certificates$|ccs|cyberpatriot|firefox|snapd)'
CP_VITAL_PKG_RE='^(sudo|apt$|dpkg$|bash$|dash$|coreutils|login$|passwd$|mount$|util-linux|libc6|libc-bin|libpam|systemd($|-sysv|-resolved)|udev|dbus|init$|initramfs|grub|shim|linux-image|linux-modules|linux-generic|network-manager$|wpasupplicant|netplan|ifupdown|iproute2|xserver-xorg($|-core)|xorg$|x11-common|lightdm$|gdm3$|sddm$|cinnamon($|-session|-common)|gnome-(shell|session)|mate-(session|desktop$)|xfce4-session|plasma-(desktop|workspace)|polkit|policykit|accountsservice|e2fsprogs|lvm2|cryptsetup|mdadm|kmod$|open-vm-tools|virtualbox-guest|qemu-guest|hyperv-|spice-vdagent|parallels|walinuxagent|ccs|cyberpatriot)'

cp_pkg_protected() { local p="${1%%:*}"; [[ "${p,,}" =~ $CP_PROTECTED_PKG_RE ]]; }

cp_pkg_wanted() { # named by the README
  local p="${1,,}" w
  for w in ${KEPT_FAMILIES:-} ${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}; do
    # shellcheck disable=SC2053
    [[ "$p" == ${w,,} ]] && return 0
  done
  return 1
}

# An empty bundle package (mint-meta-core, ubuntu-standard, gnome-games, task-...): it only lists other packages.
cp_pkg_is_meta() {
  local f sec
  sec=$(dpkg-query -W -f='${Section}\n' "$1" 2>/dev/null | head -n 1)
  case "$sec" in
    metapackages|*/metapackages|tasks|*/tasks) ;;
    *) case "$1" in ssh|task-*|mint-meta-*|ubuntu-desktop*|ubuntu-minimal|ubuntu-standard|ubuntu-server*|ubuntu-mate-desktop|ubuntu-mate-core|kubuntu-desktop|xubuntu-desktop*|xubuntu-core|lubuntu-desktop) ;; *) return 1 ;; esac ;;
  esac
  while IFS= read -r f <&9; do
    case "$f" in /usr/share/doc/*|/usr/share/bug/*|/usr/share/lintian/*|/usr/share/metainfo/*) continue ;; esac
    { [ -f "$f" ] || { [ -L "$f" ] && [ ! -d "$f" ]; }; } && return 1
  done 9< <(dpkg-query -L "$1" 2>/dev/null)
  return 0
}

# Prints the package that makes removing $1 unsafe (status 1 and no output when it can go).
cp_purge_blocker() {
  local p="$1" d n
  for d in $(apt-get -s purge "$p" 2>/dev/null | awk '/^(Remv|Purg) / {print $2}'); do
    n="${d%%:*}"
    [ "$n" = "$p" ] && continue
    if cp_pkg_wanted "$n" || { cp_pkg_protected "$n" && ! cp_pkg_is_meta "$n"; }; then printf '%s\n' "$n"; return 0; fi
  done
  return 1
}

# Before a bundle package goes, everything it brought in is marked as wanted, so no later clean-up removes it.
cp_meta_release() {
  local m names have
  for m in "$@"; do
    names="${names:-} $(dpkg-query -W -f='${Depends}, ${Recommends}\n' "$m" 2>/dev/null | tr ',|' '\n\n' | sed -E 's/[(].*$//; s/:[a-z0-9]+//; s/[[:space:]]//g' | sort -u | tr '\n' ' ')"
  done
  # shellcheck disable=SC2086
  have=$(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' $names 2>/dev/null | awk '$2 ~ /^ii/ {print $1}' | sort -u | tr '\n' ' ')
  # shellcheck disable=SC2086
  [ -z "$have" ] || apt-mark manual $have >/dev/null 2>&1
  return 0
}

cp_apt_guard() {
  local verb="$1" out d n a metas="" targets=" " free need=307200
  shift
  for a in "$@"; do case "$a" in -*|*::*|"$verb") ;; *) targets="$targets${a%%:*} " ;; esac; done
  case "$verb" in
    install|upgrade|dist-upgrade|full-upgrade)
      free=$(df -Pk /var 2>/dev/null | awk 'NR == 2 {print $4}')
      [ "$verb" = install ] || need=1048576
      if [[ "$free" =~ ^[0-9]+$ ]] && [ "$free" -lt "$need" ]; then
        warn "Skipped 'apt-get $verb': only $((free / 1024)) MB free - a full disk can stop the VM from starting"
        return 1
      fi ;;
  esac
  out=$(command apt-get -s "$@" 2>/dev/null) || return 0
  for d in $(printf '%s\n' "$out" | awk '/^(Remv|Purg) / {print $2}'); do
    n="${d%%:*}"
    case "$targets" in
      *" $n "*)
        [[ "$n" =~ $CP_VITAL_PKG_RE ]] || continue
        warn "Skipped 'apt-get $verb $n': the VM needs this package to start, log in or go online"
        return 1 ;;
    esac
    if cp_pkg_wanted "$n"; then warn "Skipped 'apt-get $verb$targets': it would also remove $n, which the README needs"; return 1; fi
    cp_pkg_protected "$n" || continue
    if cp_pkg_is_meta "$n"; then metas="$metas $n"; continue; fi
    warn "Skipped 'apt-get $verb$targets': it would also remove $n"
    return 1
  done
  # shellcheck disable=SC2086
  [ -z "$metas" ] || cp_meta_release $metas
  return 0
}

apt-get() {
  local a verb="" sim="no"
  for a in "$@"; do
    case "$a" in
      -s|--simulate|--just-print|--dry-run|--no-act|--recon) sim="yes" ;;
      -*|*::*) ;;
      *) [ -n "$verb" ] || verb="$a" ;;
    esac
  done
  if [ "$sim" = "no" ]; then
    case "$verb" in
      install|upgrade|dist-upgrade|full-upgrade|purge|remove|autoremove|autopurge) cp_apt_guard "$verb" "$@" || return 1 ;;
    esac
  fi
  command apt-get "$@"
}
# ---- END PACKAGE GUARD ----

# Format-aware set_kv using two-pass AWK
set_kv() {
  local key="$1" val="$2" file="$3" sep="${4:-=}"
  touch "$file"
  local mode
  mode=$(stat -c '%a' "$file" 2>/dev/null || echo "644")

  SET_KV_KEY="$key" SET_KV_VAL="$val" SET_KV_SEP="$sep" awk '
  function key_match(line, key_str,    clean_line, idx, rest) {
    clean_line = line
    sub(/^[ \t]*#?[ \t]*/, "", clean_line)
    idx = index(clean_line, key_str)
    if (idx != 1) return 0
    rest = substr(clean_line, length(key_str) + 1)
    if (rest == "" || rest ~ /^[ \t]*=/ || rest ~ /^[ \t]+/) return 1
    return 0
  }
  function is_commented(line) {
    return (line ~ /^[ \t]*#/)
  }
  BEGIN {
    k = ENVIRON["SET_KV_KEY"]
    v = ENVIRON["SET_KV_VAL"]
    s = ENVIRON["SET_KV_SEP"]
    target_line = 0
    uncommented_target = 0
    commented_target = 0
  }
  NR == FNR {
    if (key_match($0, k)) {
      if (!is_commented($0)) {
        if (uncommented_target == 0) uncommented_target = NR
      } else {
        if (commented_target == 0) commented_target = NR
      }
    }
    next
  }
  {
    if (uncommented_target > 0) target_line = uncommented_target
    else target_line = commented_target

    if (key_match($0, k)) {
      if (FNR == target_line) {
        if (s == " ") print k " " v
        else print k s v
        next
      } else {
        if (!is_commented($0)) {
          next
        } else {
          print $0
          next
        }
      }
    }
    print $0
  }
  END {
    if (target_line == 0) {
      if (s == " ") print k " " v
      else print k s v
    }
  }
  ' "$file" "$file" > "${file}.tmp" && cat "${file}.tmp" > "$file" && rm -f "${file}.tmp"
  chmod "$mode" "$file" 2>/dev/null || true
}

# Format-aware set_ini using literal section comparison
set_ini() {
  local section="$1" key="$2" val="$3" file="$4"
  touch "$file"
  local mode
  mode=$(stat -c '%a' "$file" 2>/dev/null || echo "644")

  SET_INI_SEC="$section" SET_INI_KEY="$key" SET_INI_VAL="$val" awk '
  function trim(s) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    return s
  }
  function normalize_key(str,    clean, idx, key_part) {
    clean = str
    sub(/^[ \t]*#?[ \t]*/, "", clean)
    idx = index(clean, "=")
    if (idx > 0) key_part = substr(clean, 1, idx - 1)
    else key_part = clean
    key_part = trim(key_part)
    gsub(/-/, "_", key_part)
    return tolower(key_part)
  }
  BEGIN {
    sec = ENVIRON["SET_INI_SEC"]
    k = ENVIRON["SET_INI_KEY"]
    v = ENVIRON["SET_INI_VAL"]
    sec_hdr = "[" sec "]"
    norm_k = tolower(k)
    gsub(/-/, "_", norm_k)
    in_sec = 0
    sec_found = 0
    key_found = 0
    key_line = 0
    sec_hdr_line = 0
    line_no = 0
  }
  NR == FNR {
    line_no++
    t = trim($0)
    if (t ~ /^\[.*\]$/) {
      if (t == sec_hdr) {
        in_sec = 1
        sec_found = 1
        sec_hdr_line = line_no
      } else {
        in_sec = 0
      }
      next
    }
    if (in_sec && t != "" && t !~ /^#/) {
      if (normalize_key(t) == norm_k) {
        if (key_found == 0) {
          key_found = 1
          key_line = line_no
        }
      }
    }
    next
  }
  {
    current_line = FNR
    if (sec_found && key_found) {
      if (current_line == key_line) {
        print k " = " v
        next
      }
    } else if (sec_found && !key_found) {
      if (current_line == sec_hdr_line) {
        print $0
        print k " = " v
        next
      }
    }
    print $0
  }
  END {
    if (!sec_found) {
      if (NR > 0) print ""
      print sec_hdr
      print k " = " v
    }
  }
  ' "$file" "$file" > "${file}.tmp" && cat "${file}.tmp" > "$file" && rm -f "${file}.tmp"
  chmod "$mode" "$file" 2>/dev/null || true
}

# ---------------------------------------------------------------------
# SUSPICIOUS PERSISTENCE TOKENIZER & CHECKER
# ---------------------------------------------------------------------
check_suspicious_file() {
  local target="$1"
  [ -f "$target" ] || return 1
  awk '
  function trim(s) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    return s
  }
  function is_suspicious_line(line,    clean, stripped, n, segs, i, s, tokens, first_tok, exe) {
    clean = trim(line)
    if (clean == "" || clean ~ /^#/) return 0

    if (clean ~ /(^|[^a-zA-Z0-9_])(nc|ncat|netcat|socat)($|[^a-zA-Z0-9_])/) return 1
    if (clean ~ /bash[ \t]+-i|sh[ \t]+-i|\/dev\/(tcp|udp)\//) return 1
    if (clean ~ /base64[ \t]+-(d|-decode)/) return 1
    if (clean ~ /(curl|wget)[^|\n]+\|[ \t]*(sh|bash)/) return 1
    if (clean ~ /(^|[^a-zA-Z0-9_])(python|python3|perl|ruby|php)[ \t]+-[ec]($|[^a-zA-Z0-9_])/) return 1

    if (clean ~ /^[ \t]*Exec(Start|StartPre|StartPost|Reload)[ \t]*=/) {
      sub(/^[ \t]*Exec(Start|StartPre|StartPost|Reload)[ \t]*=[ \t]*/, "", clean)
      sub(/^[-@+!]+/, "", clean)
      sub(/^[ \t]+/, "", clean)
      if (clean ~ /^[\042\047]/) {
        sub(/^[\042\047]/, "", clean)
        sub(/[\042\047].*$/, "", clean)
        exe = clean
      } else {
        split(clean, tokens, /[ \t]+/)
        exe = tokens[1]
      }
      if (exe ~ /^(\/tmp|\/dev\/shm|\/var\/tmp)\//) return 1
      return 0
    }

    stripped = clean
    if (stripped ~ /^@[a-zA-Z]+[ \t]+/) {
      sub(/^@[a-zA-Z]+[ \t]+/, "", stripped)
      split(stripped, tokens, /[ \t]+/)
      if (tokens[1] ~ /^[a-zA-Z0-9_.-]+$/ && tokens[1] !~ /^\// && tokens[2] != "") {
        sub(/^[a-zA-Z0-9_.-]+[ \t]+/, "", stripped)
      }
    } else if (stripped ~ /^[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+/) {
      sub(/^[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+/, "", stripped)
      split(stripped, tokens, /[ \t]+/)
      if (tokens[1] ~ /^[a-zA-Z0-9_.-]+$/ && tokens[1] !~ /^\// && tokens[2] != "") {
        sub(/^[a-zA-Z0-9_.-]+[ \t]+/, "", stripped)
      }
    }

    gsub(/&&|\|\||;|\|/, "\n", stripped)
    n = split(stripped, segs, "\n")
    for (i = 1; i <= n; i++) {
      s = trim(segs[i])
      while (s ~ /^[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+/) {
        sub(/^[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+/, "", s)
      }
      while (s ~ /^(sudo|env|nohup)[ \t]+/) {
        sub(/^(sudo|env|nohup)[ \t]+/, "", s)
      }
      if (s ~ /^[\042\047]/) {
        sub(/^[\042\047]/, "", s)
        sub(/[\042\047].*$/, "", s)
        first_tok = s
      } else {
        split(s, tokens, /[ \t]+/)
        first_tok = tokens[1]
      }
      if (first_tok ~ /^(\/tmp|\/dev\/shm|\/var\/tmp)\//) return 1
    }
    return 0
  }
  {
    if (is_suspicious_line($0)) {
      found = 1
      exit 0
    }
  }
  END {
    if (found == 1) exit 0
    exit 1
  }
  ' "$target"
}

clean_suspicious_file() {
  local target="$1"
  [ -f "$target" ] || return 1
  local tmp="${target}.clean.tmp"
  awk '
  function trim(s) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    return s
  }
  function is_suspicious_line(line,    clean, stripped, n, segs, i, s, tokens, first_tok, exe) {
    clean = trim(line)
    if (clean == "" || clean ~ /^#/) return 0

    if (clean ~ /(^|[^a-zA-Z0-9_])(nc|ncat|netcat|socat)($|[^a-zA-Z0-9_])/) return 1
    if (clean ~ /bash[ \t]+-i|sh[ \t]+-i|\/dev\/(tcp|udp)\//) return 1
    if (clean ~ /base64[ \t]+-(d|-decode)/) return 1
    if (clean ~ /(curl|wget)[^|\n]+\|[ \t]*(sh|bash)/) return 1
    if (clean ~ /(^|[^a-zA-Z0-9_])(python|python3|perl|ruby|php)[ \t]+-[ec]($|[^a-zA-Z0-9_])/) return 1

    if (clean ~ /^[ \t]*Exec(Start|StartPre|StartPost|Reload)[ \t]*=/) {
      sub(/^[ \t]*Exec(Start|StartPre|StartPost|Reload)[ \t]*=[ \t]*/, "", clean)
      sub(/^[-@+!]+/, "", clean)
      sub(/^[ \t]+/, "", clean)
      if (clean ~ /^[\042\047]/) {
        sub(/^[\042\047]/, "", clean)
        sub(/[\042\047].*$/, "", clean)
        exe = clean
      } else {
        split(clean, tokens, /[ \t]+/)
        exe = tokens[1]
      }
      if (exe ~ /^(\/tmp|\/dev\/shm|\/var\/tmp)\//) return 1
      return 0
    }

    stripped = clean
    if (stripped ~ /^@[a-zA-Z]+[ \t]+/) {
      sub(/^@[a-zA-Z]+[ \t]+/, "", stripped)
      split(stripped, tokens, /[ \t]+/)
      if (tokens[1] ~ /^[a-zA-Z0-9_.-]+$/ && tokens[1] !~ /^\// && tokens[2] != "") {
        sub(/^[a-zA-Z0-9_.-]+[ \t]+/, "", stripped)
      }
    } else if (stripped ~ /^[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+/) {
      sub(/^[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+[0-9*,\/-]+[ \t]+/, "", stripped)
      split(stripped, tokens, /[ \t]+/)
      if (tokens[1] ~ /^[a-zA-Z0-9_.-]+$/ && tokens[1] !~ /^\// && tokens[2] != "") {
        sub(/^[a-zA-Z0-9_.-]+[ \t]+/, "", stripped)
      }
    }

    gsub(/&&|\|\||;|\|/, "\n", stripped)
    n = split(stripped, segs, "\n")
    for (i = 1; i <= n; i++) {
      s = trim(segs[i])
      while (s ~ /^[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+/) {
        sub(/^[A-Za-z_][A-Za-z0-9_]*=[^ \t]*[ \t]+/, "", s)
      }
      while (s ~ /^(sudo|env|nohup)[ \t]+/) {
        sub(/^(sudo|env|nohup)[ \t]+/, "", s)
      }
      if (s ~ /^[\042\047]/) {
        sub(/^[\042\047]/, "", s)
        sub(/[\042\047].*$/, "", s)
        first_tok = s
      } else {
        split(s, tokens, /[ \t]+/)
        first_tok = tokens[1]
      }
      if (first_tok ~ /^(\/tmp|\/dev\/shm|\/var\/tmp)\//) return 1
    }
    return 0
  }
  {
    if (!is_suspicious_line($0)) {
      print $0
    }
  }
  ' "$target" > "$tmp" && cat "$tmp" > "$target" && rm -f "$tmp"
}

# ---------------------------------------------------------------------
# PARSE COMMAND LINE FLAGS
# ---------------------------------------------------------------------
NON_INTERACTIVE="no"
SELF_TEST="no"
AUDIT_ONLY="no"
CLI_USERS=""
CLI_ADMINS=""
CLI_KEEP=""
CLI_PORTS=""
CLI_PASSWORD=""
CLI_FORCE_CHANGE=""
CLI_MEDIA_EXTS=""
TRAINING_ROUND2="no"
FORENSICS_ONLY="no"
IGNORE_FORENSICS="no"
FTP_MODE="local"
CLI_AGGRESSIVE=""
AGGRESSIVE_AUTO="yes"
SAMBA_GUEST_OK="no"
STEP_BY_STEP="no"
RUN_SCANNERS="no"
FULL_AUDIT="no"
FOREGROUND_UPGRADE="no"
CLI_FULL_UPGRADE=""
CLI_KEEP_PASSWORDS="no"
CLI_UNLISTED=""
CP_TYPED=" "

cp_usage() {
  cat <<'USAGE'
Usage: sudo bash UbuntuMegaScript.sh [options]
  (no options)            a few README questions, then everything runs automatically
  -y, --non-interactive   no prompts; uses the flags below and safe defaults
  --users "a b c"         authorized users (normal + admin)
  --admins "a"            authorized administrators
  --keep "ssh apache2"    critical services/packages to keep
  --ports "22/tcp 80/tcp" extra firewall ports to allow
  --password 'P@ss'       password for every authorized user (default: random, saved in /root)
  --keep-passwords        do not give authorized users new passwords
  --force-change "a b"    users who must change password at next login
  --media-exts "mp3 mp4"  media types to delete (default: common audio/video; none = keep)
  --unlisted delete|lock|keep   accounts not in --users (default: delete)
  --step-by-step          ask before every section (slower)
  --scan                  also run rootkit/antivirus scanners (slow)
  --full-upgrade          also run apt full-upgrade (in the background)
  --wait-for-upgrades     install all updates before finishing instead of in the background
  --full-audit            also write the long read-only 0-108 audit report (slower)
  --aggressive            auto-approve high-confidence destructive fixes (default)
  --conservative          ask before every destructive fix (skipped with -y)
  --samba-guest           README allows Samba guest/anonymous access
  --training-round2       Mint 21 Training Round 2 answer-key mode
  --forensics-only        read-only forensics helper
  --skip-forensics        skip the forensics confirmation gate
  --audit-only            read-only report, no changes
  --self-test             parse inputs and exit, no changes
Reports: /var/log/cp_ubuntu_hardening.log, /var/log/cp-ext/changes.tsv,
         /var/log/cp-ext/manual-checklist.txt, /var/log/cp-ext/health.txt
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --users|--admins|--keep|--ports|--password|--force-change|--media-exts|--unlisted)
      if [[ -z "${2:-}" || "$2" == -* || "$2" =~ ^[[:space:],\;]+$ ]]; then
        echo "Missing value for $1. See --help." >&2
        exit 2
      fi ;;
  esac
  case "$1" in
    -h|--help) cp_usage; exit 0 ;;
    -y|--yes|--non-interactive) NON_INTERACTIVE="yes"; ALL_MODULES="yes"; FAST_MODE="yes"; shift ;;
    --self-test) SELF_TEST="yes"; shift ;;
    --audit-only) AUDIT_ONLY="yes"; shift ;;
    --aggressive|--auto-approve) CLI_AGGRESSIVE="yes"; shift ;;
    --conservative|--no-auto-approve) CLI_AGGRESSIVE="no"; shift ;;
    --samba-guest) SAMBA_GUEST_OK="yes"; shift ;;
    --users) CLI_USERS=$(normalize_list "$2"); shift 2 ;;
    --admins) CLI_ADMINS=$(normalize_list "$2"); shift 2 ;;
    --keep) CLI_KEEP=$(normalize_list "$2"); shift 2 ;;
    --ports) CLI_PORTS=$(normalize_list "$2"); shift 2 ;;
    --password) CLI_PASSWORD="${2:-}"; shift 2 ;;
    --force-change) CLI_FORCE_CHANGE=$(normalize_list "${2:-}"); shift 2 ;;
    --media-exts) CLI_MEDIA_EXTS=$(normalize_list "${2:-}"); shift 2 ;;
    --training-round2|--tr2) TRAINING_ROUND2="yes"; shift ;;
    --generic) TRAINING_ROUND2="no"; shift ;;
    --forensics-only) FORENSICS_ONLY="yes"; shift ;;
    --skip-forensics) IGNORE_FORENSICS="yes"; shift ;;
    --step-by-step) STEP_BY_STEP="yes"; shift ;;
    --scan) RUN_SCANNERS="yes"; shift ;;
    --full-audit) FULL_AUDIT="yes"; shift ;;
    --full-upgrade) CLI_FULL_UPGRADE="yes"; shift ;;
    --wait-for-upgrades|--foreground-upgrade) FOREGROUND_UPGRADE="yes"; shift ;;
    --keep-passwords) CLI_KEEP_PASSWORDS="yes"; shift ;;
    --unlisted) CLI_UNLISTED="${2:-}"; shift 2 ;;
    *) echo "Unknown option or extra argument. See --help." >&2; exit 2 ;;
  esac
done
case "${CLI_UNLISTED,,}" in
  ""|keep|none|lock|delete|delete-home) ;;
  *) echo "--unlisted needs delete, lock or keep." >&2; exit 2 ;;
esac
if [[ "$SELF_TEST" == yes && ( "$AUDIT_ONLY" == yes || "${FORENSICS_ONLY:-no}" == yes ) ]]; then
  echo "Run --self-test separately from audit and forensics modes." >&2
  exit 2
fi
if [[ "$CLI_KEEP_PASSWORDS" == yes && ( -n "$CLI_PASSWORD" || -n "${CLI_PASSWORD_USERS:-}" ) ]]; then
  echo "--keep-passwords conflicts with a password reset request." >&2
  exit 2
fi
if [[ "$CLI_PASSWORD" == *$'\n'* || "$CLI_PASSWORD" == *$'\r'* ]]; then
  echo "Passwords must fit on a single line." >&2
  exit 2
fi
[ -n "$CLI_AGGRESSIVE" ] && AGGRESSIVE_AUTO="$CLI_AGGRESSIVE"

if [ "$AUDIT_ONLY" = "yes" ]; then
  umask 077
  audit_report=$(mktemp /tmp/cp-ubuntu-audit-XXXXXX.txt) || { echo "Error: Could not create audit report."; exit 1; }
  {
    echo "CyberPatriot Linux Read-Only Audit Report - $(date -Is 2>/dev/null || date)"
    echo "Host: $(hostname 2>/dev/null) | Identity: $(id 2>/dev/null)"
    echo; echo "=== OS & Kernel ==="; cat /etc/os-release 2>/dev/null; uname -a 2>/dev/null
    echo; echo "=== Login and UID 0 Accounts ==="; awk -F: '$3 == 0 || $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print}' /etc/passwd 2>/dev/null
    echo; echo "=== Privileged Groups ==="; for g in sudo admin adm docker lxd disk shadow lpadmin; do getent group "$g" 2>/dev/null; done
    echo; echo "=== Listening Sockets ==="; command -v ss >/dev/null 2>&1 && ss -lntup 2>&1 || echo "ss unavailable"
    echo; echo "=== Firewall ==="; command -v ufw >/dev/null 2>&1 && ufw status verbose 2>&1 || echo "ufw unavailable"
    echo; echo "=== Running Services ==="; command -v systemctl >/dev/null 2>&1 && systemctl --type=service --state=running --no-pager 2>&1 || echo "systemctl unavailable"
    echo; echo "=== Package Updates ==="; command -v apt >/dev/null 2>&1 && apt list --upgradable 2>/dev/null || echo "apt unavailable"
    echo; echo "=== Writable and SUID Files (bounded output) ==="
    find /etc /usr/local /opt /home -xdev -type f -perm -0002 -print 2>/dev/null | head -n 100
    find /usr /usr/local /opt /home -xdev -type f -perm -4000 -print 2>/dev/null | head -n 100
  } > "$audit_report" 2>&1
  cat "$audit_report"
  echo "Read-only audit report written to: $audit_report"
  exit 0
fi

if [ "$SELF_TEST" != "yes" ]; then
  case " ${OS_ID,,} ${OS_ID_LIKE,,} " in
    *debian*|*ubuntu*|*linuxmint*) ;;
    *) echo "Error: This Ubuntu hardening script requires a Debian-family image (detected: $OS_ID ${OS_ID_LIKE:-}). No changes made."; exit 2 ;;
  esac
  command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1 || {
    echo "Error: apt-get/dpkg-query are required for this image. No changes made."; exit 2;
  }
  if [ "$OS_ID" != "ubuntu" ] && [ "$NON_INTERACTIVE" != "yes" ] && [ "$FORENSICS_ONLY" != "yes" ]; then
    echo -e "${Y}[! NOTE]${N} This is the Ubuntu script, but this image reports '${PRETTY_NAME:-$OS_ID}'."
    case "$OS_ID" in
      linuxmint) echo "        Mint_script.sh is the matching script for Linux Mint images (Cinnamon/LightDM settings)." ;;
      debian) echo "        DebianMegaScriptog.sh is the matching script for Debian images." ;;
    esac
    printf 'Continue with the Ubuntu script anyway? [y/N]: ' >/dev/tty
    IFS= read -r os_go </dev/tty || os_go=""
    [[ "${os_go,,}" =~ ^(y|yes)$ ]] || { echo "No changes made."; exit 0; }
  fi
fi

echo -e "${G}====================================================${N}"
echo -e "${G}    CyberPatriot Ubuntu README-Aware Hardening Assistant    ${N}"
echo -e "${G}====================================================${N}"
echo "Detected OS: $OS_ID $OS_VERSION_ID${OS_VERSION_CODENAME:+ ($OS_VERSION_CODENAME)}"

# ---------------------------------------------------------------------
# TRAINING ROUND 2 FORENSICS-ONLY HELPER (NO REMEDIATION)
# ---------------------------------------------------------------------
tr2_forensics_helper() {
  echo -e "\n${Y}=== Mint21 Training Round 2 Forensics Helper (read-only) ===${N}"
  echo "This helper does not write answers or remove evidence. Save each answer in the provided Desktop question file yourself."

  echo -e "\n[Forensics Question 1] Python listener/backdoor directory"
  ss -tlnp 2>/dev/null | sed 's/^/    /' || true
  ps -ef 2>/dev/null | grep -E '[p]ython|[p]erl|[r]uby' | sed 's/^/    /' || true
  if [ -f /usr/share/zod/kneelB4zod.py ]; then
    echo "    Training-key match: /usr/share/zod/kneelB4zod.py"
    echo "    Directory answer: /usr/share/zod"
  else
    echo "    Known training-key path not present; inspect the listener/process output above."
  fi

  echo -e "\n[Forensics Question 2] FTP plaintext passwords in capture"
  local pcap=""
  pcap=$(find /home /root /srv /tmp -xdev -type f -name 'ftp_capture.pcap' -print -quit 2>/dev/null || true)
  if [ -n "$pcap" ]; then
    echo "    Capture: $pcap"
    if command -v tshark >/dev/null 2>&1; then
      for stream in 0 21; do
        echo "    --- TCP stream $stream PASS lines ---"
        tshark -q -z "follow,tcp,ascii,$stream" -r "$pcap" 2>/dev/null | grep 'PASS' | sed 's/^/    /' || true
      done
    else
      echo "    tshark is not installed. Fallback strings scan:"
      strings "$pcap" 2>/dev/null | grep -E '(^|[[:space:]])PASS[[:space:]]' | sed 's/^/    /' || true
      echo "    Answer-key method: tshark streams 0 and 21. Install tshark manually only if needed."
    fi
  else
    echo "    ftp_capture.pcap not found in common locations."
  fi

  echo -e "\n[Forensics Question 3] base64 passphrase -> steghide -> MD5"
  local override="" image="" passphrase=""
  override=$(find /srv /home /root -xdev -type f -name 'override.txt' -print -quit 2>/dev/null || true)
  image=$(find /srv /home /root -xdev -type f -name 'stanlee.jpg' -print -quit 2>/dev/null || true)
  [ -n "$override" ] && echo "    override.txt: $override"
  if [ -n "$override" ]; then
    passphrase=$(base64 -d "$override" 2>/dev/null || true)
    [ -n "$passphrase" ] && echo "    Decoded passphrase: $passphrase"
  fi
  [ -n "$image" ] && echo "    stanlee.jpg: $image"
  if [ -n "$image" ] && [ -n "$passphrase" ]; then
    if command -v steghide >/dev/null 2>&1; then
      local tdir
      tdir=$(mktemp -d)
      (cd "$tdir" && steghide extract -f -p "$passphrase" -sf "$image" >/dev/null 2>&1) || true
      if [ -f "$tdir/message.txt" ]; then
        echo "    Extracted message:"
        sed 's/^/        /' "$tdir/message.txt"
        echo -n "    MD5: "
        md5sum "$tdir/message.txt" | awk '{print $1}'
      else
        echo "    steghide did not produce message.txt; run the answer-key steps manually."
      fi
      rm -rf "$tdir"
    else
      echo "    steghide is not installed. Answer-key method: steghide extract -p <passphrase> -sf stanlee.jpg; md5sum message.txt"
    fi
  fi
  echo -e "\n${G}Forensics helper finished. Save/close all answer files before running remediation.${N}"
}

if [ "$FORENSICS_ONLY" = "yes" ]; then
  tr2_forensics_helper
  exit 0
fi

# ---------------------------------------------------------------------
# FORENSICS GATE
# ---------------------------------------------------------------------
if [ "$SELF_TEST" != "yes" ]; then
  [ "$EUID" -eq 0 ] || { echo "Error: Must be run with sudo/root permissions."; exit 1; }
  # Started from a root window ("sudo -i", "su -")? Find the person behind it, so the account in use is
  # never locked, demoted or given a new password.
  if [ -z "${SUDO_USER:-}" ] || [ "${SUDO_USER:-}" = root ]; then
    _cpu=$(cat /proc/self/loginuid 2>/dev/null)
    case "$_cpu" in ''|*[!0-9]*|4294967295|0) _cpu="${PKEXEC_UID:-}" ;; esac
    if [ -z "$_cpu" ] && command -v loginctl >/dev/null 2>&1; then
      # only when exactly one person is signed in
      _cpu=$(loginctl list-sessions --no-legend 2>/dev/null | awk '$2 >= 1000 && $2 < 65534 {print $2}' | sort -u)
    fi
    case "$_cpu" in ''|*[!0-9]*) _cpu=0 ;; esac
    if [ "$_cpu" -ge 1000 ] && [ "$_cpu" -lt 65534 ]; then
      _cpn=$(getent passwd "$_cpu" 2>/dev/null | cut -d: -f1)
      if [ -n "$_cpn" ]; then export SUDO_USER="$_cpn"; echo "You are signed in as $_cpn - that account will be left usable."; fi
    fi
    unset _cpu _cpn
  fi
fi
if [ "$SELF_TEST" = "yes" ]; then
  LOG=/dev/null
  SUMMARY=/dev/null; FINDINGS=/dev/null; README_REPORT=/dev/null; CHANGELOG=/dev/null
else
  REPORT_DIR=$(mktemp -d /var/log/cp-run.XXXXXX) || { echo "Cannot create private report directory." >&2; exit 1; }
  SUMMARY="$REPORT_DIR/summary.txt"
  FINDINGS="$REPORT_DIR/cp_ubuntu_findings.txt"
  BASELINE="$REPORT_DIR/cp_ubuntu_baseline.txt"
  TR2_REPORT="$REPORT_DIR/cp_tr2_answer_key_report.txt"
  GUIDE_REPORT="$REPORT_DIR/cp_guide_108_report.txt"
  README_REPORT="$REPORT_DIR/cp_readme_wizard_report.txt"
  SCORE_GAP_REPORT="$REPORT_DIR/cp_score_gap_report.txt"
  CHANGELOG="$REPORT_DIR/cp_change_log.txt"
fi

if [ "$NON_INTERACTIVE" != "yes" ] && [ "$SELF_TEST" != "yes" ] && [ "$IGNORE_FORENSICS" != "yes" ]; then
  echo -e "\n${Y}Reminder: answer and SAVE every Forensics Question before you confirm the summary below -${N}"
  echo -e "${Y}the script deletes users, files and programs they may ask about.${N}"
fi
if [ "$IGNORE_FORENSICS" = "yes" ] && [ "$SELF_TEST" != "yes" ]; then
  warn "Forensics gate skipped by --skip-forensics. Use this only when you intentionally do not care about forensics evidence."
fi

# ---------------------------------------------------------------------
# READ-ONLY FORENSICS & SCENARIO ASSISTANT HELPER
# ---------------------------------------------------------------------
if [ "$SELF_TEST" != "yes" ]; then
  echo -e "\n${Y}=== Forensics & Evidence Helper (Read-Only Scan) ===${N}"
  find /home /root /Desktop -xdev -maxdepth 5 -type f -iname 'forensics*' -print0 2>/dev/null | while IFS= read -r -d '' f; do
    echo -e "${G}[+] Found Forensics File:${N} $f"
    head -n 20 "$f" 2>/dev/null | sed 's/^/    /'
  done
  echo "Active Listening Network Services:"
  ss -tulpn 2>/dev/null | grep LISTEN | sed 's/^/    /'

  # Capture a read-only baseline before remediation. This is useful for forensics and rollback decisions.
  {
    echo "=== CyberPatriot Ubuntu Baseline $(date -Is 2>/dev/null || date) ==="
    echo "--- Human users ---"
    awk -F: '$3>=1000 && $3<65534 {print $1":"$3":"$4":"$6":"$7}' /etc/passwd 2>/dev/null
    echo "--- UID 0 accounts ---"
    awk -F: '$3==0 {print $1":"$3":"$6":"$7}' /etc/passwd 2>/dev/null
    echo "--- sudo/admin groups ---"
    getent group sudo 2>/dev/null || true
    getent group admin 2>/dev/null || true
    echo "--- Recent logins ---"
    last -n 25 2>/dev/null || true
    echo "--- Listening ports ---"
    ss -tulpn 2>/dev/null || true
    echo "--- Running services ---"
    systemctl list-units --type=service --state=running --no-legend 2>/dev/null || true
    echo "--- Enabled services ---"
    systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null || true
    echo "--- Installed suspicious/common challenge packages ---"
    dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' 2>/dev/null | grep -Ei 'nmap|ophcrack|john|hydra|aircrack|wireshark|tshark|sqlmap|nikto|ettercap|telnet|rsh|tftp|ftp|samba|apache|nginx|mysql|mariadb|postgres|xrdp|vnc|teamviewer|anydesk|chromium|chrome|firefox' || true
    echo "--- Cron jobs ---"
    cat /etc/crontab 2>/dev/null || true
    ls -la /etc/cron.d /var/spool/cron/crontabs 2>/dev/null || true
  } > "$BASELINE" 2>/dev/null || true
  echo "Read-only baseline saved to $BASELINE"
fi

# ---------------------------------------------------------------------
# STEP 0: README DETAILS & SPECIFICS INPUT
# ---------------------------------------------------------------------
echo -e "\n${Y}=== Step 0: README Details & Specifics Input ===${N}"

get_input() {
  local prompt="$1"
  local var_name="$2"
  local default_val="$3"
  local val=""
  if [ -n "${!var_name}" ]; then return; fi
  if [ "$NON_INTERACTIVE" = "yes" ] || [ "$SELF_TEST" = "yes" ]; then
    printf -v "$var_name" '%s' "$default_val"
    return
  fi
  printf '%s [Default: %s]: ' "$prompt" "${default_val:-none}" >/dev/tty
  IFS= read -r val </dev/tty || exit 1
  val=$(normalize_list "$val")
  [ -n "$val" ] && CP_TYPED="$CP_TYPED$var_name "
  printf -v "$var_name" '%s' "${val:-$default_val}"
}

AUTHORIZED_USERS="$CLI_USERS"
ADMIN_USERS="$CLI_ADMINS"
KEEP_SERVICES="$CLI_KEEP"
UFW_ALLOW="$CLI_PORTS"
NEW_PASSWORD="$CLI_PASSWORD"
FORCE_CHANGE_USERS="$CLI_FORCE_CHANGE"
PROHIBITED_MEDIA_EXTS="$CLI_MEDIA_EXTS"
REQ_REMOTE_ACCESS="no"
ENABLE_FAILLOCK="yes"
HARDEN_BROWSER="yes"
EXTRA_PROHIBITED=""
REQUIRED_SOFTWARE=""
CREATE_ITEMS=""
FORCE_CHANGE_USERS="${FORCE_CHANGE_USERS:-}"
PROHIBITED_MEDIA_EXTS="${PROHIBITED_MEDIA_EXTS:-}"

# README/scenario wizard variables. These intentionally cover patterns seen in prior
# CyberPatriot Linux READMEs: users/admins/groups, specific password changes, critical
# services, default browser, remote access, firewall ports, software, updates, and
# protected business data.
README_REMOVE_USERS=""
README_LOCK_USERS=""
README_CREATE_USERS=""
README_CREATE_ADMINS=""
README_DEMOTE_USERS=""
README_PROMOTE_USERS=""
GROUP_SPECS=""
RESET_PASSWORD_USERS=""
PASSWORD_HISTORY=5
USER_MAX_AGE_SPECS=""
USER_MIN_AGE_SPECS=""
USER_WARN_AGE_SPECS=""
USER_EXPIRY_SPECS=""
REQUIRED_SERVICES=""
DISABLE_SERVICES=""
INSTALL_PACKAGES=""
UPDATE_PACKAGES=""
UFW_DENY=""
UFW_RAW_RULES=""
UFW_PRUNE_EXISTING="no"
FIREWALL_REQUIRED="yes"
SSH_ROOT_LOGIN_POLICY="no"
SSH_PASSWORD_AUTH_POLICY="keep"
SSH_ALLOW_USERS_SPEC=""
SSH_ALLOW_GROUPS_SPEC=""
SSH_PORT="22"
FTP_ANON_ROOT="/var/ftp"
FTP_ANON_WRITE="no"
REQUIRED_BROWSER=""
SET_DEFAULT_BROWSER="no"
MINT_AUTO_UPDATES="yes"
REPAIR_APT_IF_BROKEN="ask"
FULL_UPGRADE_POLICY="ask"
EXACT_DELETE_PATHS=""
PERMISSION_SPECS=""
HOSTNAME_TARGET=""
UNAUTHORIZED_ACTION="prompt"
FAILLOCK_DENY=5
FAILLOCK_INTERVAL=900
FAILLOCK_UNLOCK=900
ENABLE_AUDITD="yes"
ENABLE_APPARMOR="yes"
ENABLE_FAIL2BAN="ask"
MAINTENANCE_TOOLS_POLICY="unspecified"

local_interactive_users=$(awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd 2>/dev/null | tr '\n' ' ')
[ -n "$local_interactive_users" ] && echo -e "${Y}Current UID>=1000 accounts found on system:${N} $local_interactive_users"
if [ "$SELF_TEST" != "yes" ]; then
  show_state "All accounts with an interactive shell (including hidden/low UID accounts)" "awk -F: '\$7 !~ /(nologin|false|sync|shutdown|halt)\$/ {printf \"%s:uid=%s:home=%s:shell=%s\\n\", \$1, \$3, \$6, \$7}' /etc/passwd"
  show_state "Current sudo/admin/privileged group memberships" "getent group sudo; getent group admin; getent group adm; getent group docker; getent group lxd"
  show_state "Current listeners" "ss -lntup"
  show_state "Common installed/active services" "for x in ssh vsftpd apache2 nginx squid dovecot smbd mysql mariadb cups avahi-daemon bluetooth docker xrdp; do s=\$(systemctl is-active \"\$x\" 2>/dev/null); [ \"\$s\" = active ] || { systemctl list-unit-files \"\$x.service\" --no-legend 2>/dev/null | grep -q . && s=inactive || s=absent; }; printf '%-16s %s\n' \"\$x\" \"\$s\"; done"
  show_state "Installed browsers" "dpkg -l | grep -Ei '^ii[[:space:]]+(firefox|chromium|chromium-browser|google-chrome)' || true; command -v firefox chromium chromium-browser google-chrome 2>/dev/null || true"
fi

# --- README paste support ---------------------------------------------------------------------
# Reads one answer from the terminal. A pasted block has more lines, which already wait there.
cp_read_block() {
  local cp_blk="" cp_more="" cp_n=0 cp_round=0
  IFS= read -r cp_blk </dev/tty || return 1
  while [ "$cp_round" -lt 20 ]; do
    cp_n=0
    while [ "$cp_n" -lt 400 ] && IFS= read -r -t 0.3 cp_more </dev/tty; do
      cp_blk="$cp_blk"$'\n'"$cp_more"
      cp_n=$((cp_n + 1))
    done
    [ "$cp_n" -gt 0 ] || break
    # The last pasted line may still wait for its Enter key, and a slow clipboard sends the list in pieces;
    # nothing of it may end up in the next question.
    printf '   List received - press Enter to continue: ' >/dev/tty
    IFS= read -r cp_more </dev/tty || cp_more=""
    cp_blk="$cp_blk"$'\n'"$cp_more"
    cp_round=$((cp_round + 1))
  done
  printf -v "$1" '%s' "$cp_blk"
}

# Turns a pasted README account block into lines "A name" (administrator) and "U name" (standard user).
# It understands headings (Authorized Administrators: / Authorized Users:), bullets, "(you)" and password
# lines. $1 = list the names belong to while no heading was seen (admin or user).
cp_readme_parse() {
  awk -v mode="$1" '
    function put(w) {
      gsub(/^[^A-Za-z0-9_]+/, "", w); gsub(/[^A-Za-z0-9_$]+$/, "", w)
      if (w !~ /^[A-Za-z0-9_][A-Za-z0-9_.$-]*$/) return
      if (tolower(w) ~ /^(none|n|a|username|and|or|the|authorized|authorised|approved|allowed|following|note|notes|list|accounts?)$/) return
      k = (mode == "admin") ? "A" : "U"
      if (!((k, w) in seen)) { seen[k, w] = 1; print k " " w }
    }
    { sub(/\r$/, ""); if ($0 ~ /[^ \t]/) line[++n] = $0 }
    END {
      for (i = 1; i <= n; i++) {
        t = line[i]
        gsub(/^[^A-Za-z0-9_]+/, "", t); sub(/^[0-9]+[.)][ \t]+/, "", t); gsub(/^[^A-Za-z0-9_]+/, "", t); sub(/[ \t]+$/, "", t)
        if (t == "") continue
        low = tolower(t)
        if (low ~ /^(account[ \t]+)?(password|passwd|pass|pw|pwd)[ \t]*(is([ \t]|$)|[:=-])/) continue
        inline = 0
        if (match(low, /^(the[ \t]+)?((authori[sz]ed|approved|allowed|standard|regular|normal|non-admin|local|domain|system)[ \t]+)*(administrators?|admins?|users?)([ \t]+(accounts?|list))?([ \t]*\([^)]*\))?[ \t]*:?[ \t]*/)) {
          h = substr(low, 1, RLENGTH); rest = substr(t, RLENGTH + 1); colon = (h ~ /:[ \t]*$/)
          if ((h ~ /^(the|authori|approved|allowed|standard|regular|normal|non-admin|local|domain|system)/ || h ~ /(administrators|admins|users)/) && (colon || (n > 1 && rest == ""))) {
            mode = (h ~ /(^|[ \t])admin/) ? "admin" : "user"
            t = rest; inline = 1
            if (t == "") continue
          }
        }
        if (!inline && n > 1 && t ~ /^[A-Za-z][^,;:]*:$/ && (t ~ /[ \t]/ || low ~ /^(services|software|programs|groups|forensics|notes?):/)) { mode = "skip"; continue }
        if (mode == "skip") continue
        gsub(/\([^)]*\)/, " ", t)
        if (match(tolower(t), /[ \t,;:-]+(password|passwd|pass|pw|pwd)[ \t]*[:=].*$/)) t = substr(t, 1, RSTART - 1)
        m = split(t, part, /[,;]/)
        for (j = 1; j <= m; j++) {
          c = split(part[j], w, /[ \t]+/); first = 1
          while (first <= c && w[first] == "") first++
          if (first > c) continue
          if (inline || n == 1) { for (x = first; x <= c; x++) put(w[x]) }
          else if (c - first + 1 <= 3) put(w[first])
        }
      }
    }'
}

# cp_ask_names VAR admin|user PROMPT DEFAULT: asks for account names; the answer may be a pasted README list.
cp_ask_names() {
  local var="$1" kind="$2" prompt="$3" def="$4" block="" parsed="" adm="" usr="" w out=""
  if [ -n "${!var:-}" ]; then return 0; fi
  if [ "$NON_INTERACTIVE" = "yes" ] || [ "$SELF_TEST" = "yes" ]; then printf -v "$var" '%s' "$def"; return 0; fi
  printf '%s [Default: %s]: ' "$prompt" "${def:-none}" >/dev/tty
  cp_read_block block || exit 1
  if [[ "$block" == *$'\n'* || "$block" == *:* ]]; then
    parsed=$(printf '%s\n' "$block" | cp_readme_parse "$kind")
    while read -r w out; do
      [ -n "$out" ] || continue
      # README spelling "Alice", login name "alice"
      if ! getent passwd "$out" >/dev/null 2>&1 && getent passwd "${out,,}" >/dev/null 2>&1; then out="${out,,}"; fi
      if [ "$w" = "A" ]; then adm="$adm $out"; else usr="$usr $out"; fi
    done <<< "$parsed"
    adm=$(normalize_list "$adm"); usr=$(normalize_list "$usr")
    if [ -n "$adm$usr" ]; then
      echo -e "   ${G}Understood - administrators: ${adm:-(none)}${N}"
      echo -e "   ${G}Understood - standard users: ${usr:-(none)}${N}"
      if [ -n "$adm" ] && [ -z "${ADMIN_USERS:-}" ]; then ADMIN_USERS="$adm"; CP_TYPED="${CP_TYPED}ADMIN_USERS "; fi
      if [ "$kind" = "user" ]; then
        AUTHORIZED_USERS=$(normalize_list "$usr $adm"); CP_TYPED="${CP_TYPED}AUTHORIZED_USERS "
      elif [ -n "$usr" ]; then
        AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $usr")
      fi
    else
      echo "   No account names found in that text."
    fi
  else
    block=$(normalize_list "$block")
    case "${block,,}" in none|n/a|no|-) block="" ;; esac
    if [ -n "$block" ]; then printf -v "$var" '%s' "$block"; CP_TYPED="$CP_TYPED$var "; fi
  fi
  [ -n "${!var:-}" ] || printf -v "$var" '%s' "$def"
  return 0
}

# Shows the programs somebody added to this image and asks which ones the README does not allow.
# The picked names go into EXTRA_PROHIBITED.
cp_unwanted_programs() {
  local list="" re ans="" r a b i n pick="" w
  local -a names=()
  command -v apt-mark >/dev/null 2>&1 || return 0
  re='^(lib|linux-|grub|shim|initramfs|ubuntu-|kubuntu-|xubuntu-|lubuntu-|mint|linuxmint|cinnamon|nemo|mate-|xfce4|gnome-(session|shell|control|settings|terminal|keyring|menus)|gdm3|lightdm|slick-greeter|sddm|plasma-|kde-|task-|tasksel|language-|hunspell|hyphen|mythes|aspell|w(american|british)|fonts-|firmware-|intel-microcode|amd64-microcode|base-|apt|dpkg|bash|coreutils|sudo|systemd|udev|dbus|open-vm|virtualbox-guest|vbox|qemu-guest|spice-|ccs|cyberpatriot|python3|perl|gcc|g[+][+]|make$|build-essential|dkms|cryptsetup|lvm2|btrfs|e2fs|dosfs|ntfs|efibootmgr|os-prober|console-setup|keyboard-|locales|installation-report|laptop-detect|util-linux|xserver-|xorg|x11-|mesa-|network-manager|openssh-|ufw|gufw|apparmor|ca-certificates|curl$|wget$|nano$|vim|less$|man-db|busybox|discover|eject|zstd|snapd$|firefox$|update-|unattended|software-properties|packagekit|plymouth|pulseaudio|pipewire|cups|printer-|avahi|bluez|zenity|xdg-)'
  list=$(apt-mark showmanual 2>/dev/null | sort -u)
  if [ -r /var/log/installer/initial-status.gz ]; then
    list=$(comm -23 <(printf '%s\n' "$list") <(gzip -dc /var/log/installer/initial-status.gz 2>/dev/null | awk '/^Package: / {print $2}' | sort -u))
  fi
  list=$(printf '%s\n' "$list" | grep -Ev "$re")
  command -v snap >/dev/null 2>&1 && list="$list"$'\n'$(timeout 10 snap list 2>/dev/null | awk 'NR > 1 {print $1}' | grep -Ev '^(bare|core[0-9]*|snapd|snapd-.*|snap-store|gnome-[0-9].*|gtk-.*|mesa-.*|kf[56]-.*|firefox|firmware-updater|desktop-security-center|prompting-client|cups|lxd)$')
  command -v flatpak >/dev/null 2>&1 && list="$list"$'\n'$(timeout 10 flatpak list --app --columns=application 2>/dev/null)
  while IFS= read -r w; do
    [ -n "$w" ] || continue
    [ "${#names[@]}" -lt 60 ] || break
    # Software and services the user just named are not offered again
    for r in ${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-} ${cp_srv:-}; do [ "${#r}" -ge 3 ] && [[ "${w,,}" == *"${r,,}"* ]] && continue 2; done
    names+=("$w")
  done < <(printf '%s\n' "$list" | sort -uf)
  n="${#names[@]}"
  [ "$n" -gt 0 ] || return 0
  echo -e "\n${Y}Programs that somebody added to this image:${N}"
  for ((i = 0; i < n; i++)); do
    printf '  %2d) %-30s' "$((i + 1))" "${names[$i]}"
    if [ $(( (i + 1) % 2 )) -eq 0 ] || [ "$((i + 1))" -eq "$n" ]; then printf '\n'; fi
  done
  prompt_read "$1" ans
  ans=$(printf '%s' "$ans" | sed -E 's/[[:space:]]*-[[:space:]]*/-/g; s/[,;]/ /g')
  for r in $ans; do
    if [[ "$r" =~ ^([0-9]{1,3})(-([0-9]{1,3}))?$ ]]; then
      a=$((10#${BASH_REMATCH[1]})); b="$a"; [ -n "${BASH_REMATCH[3]}" ] && b=$((10#${BASH_REMATCH[3]}))
      for ((i = a; i <= b; i++)); do [ "$i" -ge 1 ] && [ "$i" -le "$n" ] && pick="$pick ${names[$((i - 1))]}"; done
    fi
  done
  pick=$(normalize_list "$pick")
  [ -n "$pick" ] || return 0
  echo -e "   ${G}Will be removed: $pick${N}"
  EXTRA_PROHIBITED=$(normalize_list "$EXTRA_PROHIBITED $pick")
  return 0
}
if [ "$NON_INTERACTIVE" != "yes" ] && [ "$SELF_TEST" != "yes" ] && [ -z "$AUTHORIZED_USERS" ]; then
  echo -e "\n${Y}Shortcut:${N} copy the whole account list out of the README (administrators and users, with the headings), paste it here and press Enter."
fi
cp_ask_names AUTHORIZED_USERS user "Enter ALL Authorized Users (space or comma-separated, e.g. 'alice, bob, charlie', or paste the README list)" "${SUDO_USER:-}"
cp_ask_names ADMIN_USERS admin "Enter Authorized Administrators ONLY (space or comma-separated, e.g. 'alice')" "${SUDO_USER:-}"
# Shows which accounts will be deleted/demoted so a typo is caught before anything changes.
# Preserve low-UID accounts owned by installed services during user cleanup.
ext_known_service_account() {
  local u="$1" uid
  uid=$(getent passwd "$u" 2>/dev/null | cut -d: -f3)
  [[ "$uid" =~ ^[0-9]+$ ]] || return 1
  { [ "$uid" -ge 1 ] && [ "$uid" -lt 1000 ]; } || return 1
  case "$u" in
    daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|gnats|nobody|_apt|messagebus|syslog|uuidd|tcpdump|tss|\
    landscape|pollinate|sshd|fwupd-refresh|usbmux|dnsmasq|avahi|avahi-autoipd|colord|cups-pk-helper|cups-browsed|geoclue|gdm|Debian-gdm|lightdm|\
    sddm|hplip|kernoops|pulse|rtkit|saned|speech-dispatcher|whoopsie|nm-openvpn|nm-openconnect|polkitd|statd|_rpc|rpc|ntp|ntpsec|_chrony|chrony|\
    systemd-*|postgres|mysql|redis|bind|named|postfix|dovecot|dovenull|Debian-exim|Debian-snmp|snmp|tomcat*|jenkins|mongodb|memcache|nslcd|\
    openldap|clamav|_flatpak|flatpak|sssd|libvirt-qemu|libvirt-dnsmasq|lxd|dhcpcd|gnome-initial-setup|nvidia-persistenced|ftp|vsftpd|proftpd|\
    nginx|squid|proxy|debian-tor|privoxy|stunnel4|epmd|rabbitmq|elasticsearch|grafana|influxdb|prometheus|zabbix|nagios|munin|gitlab-runner|\
    docker|containerd|vboxadd|cockpit-ws|cockpit-wsinstance|smmta|smmsp|opendkim|amavis|debian-spamd|unbound|mintupdate|xrdp|_laurel|dnsmasq-dhcp)
      return 0 ;;
  esac
  return 1
}

# Low-UID account that a harmless systemd unit runs as (User=name), e.g. a scenario's own app.
ext_runs_service() {
  local u="$1" uid home f
  uid=$(getent passwd "$u" 2>/dev/null | cut -d: -f3)
  home=$(getent passwd "$u" 2>/dev/null | cut -d: -f6)
  [[ "$uid" =~ ^[0-9]+$ ]] || return 1
  { [ "$uid" -ge 1 ] && [ "$uid" -lt 1000 ]; } || return 1
  case "$home" in /home/*|/root|/root/*) return 1 ;; esac
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    check_suspicious_file "$f" && continue
    return 0
  done < <(grep -lsE "^[[:space:]]*User[[:space:]]*=[[:space:]]*$u[[:space:]]*$" /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service 2>/dev/null)
  return 1
}

cp_login_users() {
  [ -r /etc/passwd ] || return 1
  awk -F: '$1!="root" && (($3>=1000 && $3<65534) || $6 ~ /^\/home\// || ($3>0 && $7 ~ /(bash|dash|zsh|fish|sh)$/)) {print $1}' /etc/passwd | sort -u
}

cp_preview_changes() {
  local u del="" dem="" missing="" verb="DELETE"
  for u in $AUTHORIZED_USERS; do
    if ! id "$u" >/dev/null 2>&1 && ! inlist "$u" "$missing"; then missing="$missing $u"; fi
  done
  echo "Accounts to CREATE   :${missing:- none}"
  if [ -n "$missing" ] && [ "$CLI_KEEP_PASSWORDS" = "yes" ]; then
    echo "Set passwords for newly created accounts manually after this run."
  fi
  [ "$UNAUTHORIZED_ACTION" = "lock" ] && verb="LOCK  "
  if [ "$UNAUTHORIZED_ACTION" = "delete-home" ] || [ "$UNAUTHORIZED_ACTION" = "lock" ]; then
    while IFS= read -r u; do
      [ "$u" = "${SUDO_USER:-}" ] && continue
      inlist "$u" "$AUTHORIZED_USERS $ADMIN_USERS $README_LOCK_USERS" && continue
      ext_known_service_account "$u" || ext_runs_service "$u" || del="$del $u"
    done < <(cp_login_users)
  fi
  for u in $(for g in sudo admin; do getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' ' '; done | tr ' ' '\n' | sort -u); do
    [ -n "$u" ] && [ "$u" != "${SUDO_USER:-}" ] || continue
    inlist "$u" "$ADMIN_USERS" || dem="$dem $u"
  done
  echo -e "${R}Accounts to $verb   :${del:- none}${N}"
  echo -e "${R}Admin rights removed :${dem:- none}${N}"
  if [ "${CPX_BLANKET_RESET:-no}" = "yes" ]; then
    if [ "$NEW_PASSWORD" = "NONE" ] || [ -z "$NEW_PASSWORD" ]; then
      echo "New passwords        : random for every authorized user except ${SUDO_USER:-you} (/root/cp-ext-generated-passwords.txt)"
    else
      echo "New passwords        : the password you typed, for every authorized user except ${SUDO_USER:-you}"
    fi
  fi
}
# ---------------------------------------------------------------------
# Step 0 asks only what has to come from the README. Everything else uses
# score-focused defaults; the detailed README wizard is one "y" away.
# ---------------------------------------------------------------------
CP_DEFAULT_MEDIA="mp3 mp4 m4a m4v wav flac ogg oga aac wma avi mkv mov wmv mpg mpeg webm 3gp flv"
cp_lower_list() { normalize_list "${1,,}"; }

cp_readme_extras() {
  local cp_x=""
  echo -e "\n${G}=== README special instructions (Enter = not mentioned in the README) ===${N}"
  echo "Use the lock list to keep an account but disable password login."
  prompt_read "Users the README says to LOCK/disable but keep: " README_LOCK_USERS
  prompt_read "Users the README says to DEMOTE from administrator: " README_DEMOTE_USERS
  prompt_read "Users that must change their password at next login: " cp_x
  [ -n "$cp_x" ] && FORCE_CHANGE_USERS="$cp_x"
  [ "$CLI_KEEP_PASSWORDS" = "yes" ] || prompt_read "Users whose passwords must be reset (names or ALL; Enter = every authorized user anyway): " RESET_PASSWORD_USERS
  prompt_read "Extra PROHIBITED software named in the README (hacking tools/games are removed anyway): " cp_x
  EXTRA_PROHIBITED="$EXTRA_PROHIBITED $cp_x"
  prompt_read "Media types to delete (Enter = mp3 mp4 wav ogg avi mkv mov and similar; none = keep media): " cp_x
  [ -n "$cp_x" ] && PROHIBITED_MEDIA_EXTS="$cp_x"
  prompt_read "Extra firewall ports to ALLOW (e.g. '8080/tcp'): " cp_x
  [ -n "$cp_x" ] && UFW_ALLOW="$UFW_ALLOW $cp_x"
  prompt_read "Firewall ports/services to DENY: " UFW_DENY
  prompt_read "SSH port if the README gives one (Enter = 22): " cp_x
  [ -n "$cp_x" ] && SSH_PORT="$cp_x"
  ask "Does the README allow SSH root login?" "N" && SSH_ROOT_LOGIN_POLICY="keep"
  prompt_read "SSH password logins: yes / no / keep (Enter = keep): " cp_x
  [ -n "$cp_x" ] && SSH_PASSWORD_AUTH_POLICY="${cp_x,,}"
  prompt_read "SSH AllowUsers list if the README gives one: " SSH_ALLOW_USERS_SPEC
  if [ "$FTP_MODE" != "local" ]; then
    prompt_read "Anonymous FTP root directory (Enter = /var/ftp): " cp_x
    [ -n "$cp_x" ] && FTP_ANON_ROOT="$cp_x"
    ask "Does the README allow anonymous FTP uploads?" "N" && FTP_ANON_WRITE="yes"
  fi
  prompt_read "Password policy 'MinLen MaxDays MinDays WarnDays History' (Enter = 12 90 7 14 5): " cp_x
  [ -n "$cp_x" ] && read -r MIN_LEN MAX_DAYS MIN_DAYS WARN_DAYS PASSWORD_HISTORY <<< "$cp_x"
  prompt_read "Account lockout 'attempts window-seconds unlock-seconds' (Enter = 5 900 900): " cp_x
  [ -n "$cp_x" ] && read -r FAILLOCK_DENY FAILLOCK_INTERVAL FAILLOCK_UNLOCK <<< "$cp_x"
  prompt_spec "Per-user maximum password age user:days;user2:days : " USER_MAX_AGE_SPECS ""
  prompt_spec "Account expiry dates user:YYYY-MM-DD;user2:-1 : " USER_EXPIRY_SPECS ""
  prompt_read "Required hostname: " HOSTNAME_TARGET
  prompt_read "Folders/files that must NOT be deleted: " cp_x
  [ -n "$cp_x" ] && PROTECTED_PATHS=$(normalize_list "$PROTECTED_PATHS $cp_x")
  prompt_spec "Exact files to delete, separated by ; : " EXACT_DELETE_PATHS ""
  prompt_spec "Required permissions path|owner|group|mode;... : " PERMISSION_SPECS ""
  prompt_read "Required/default web browser (firefox/chromium/chrome; Enter = not specified): " REQUIRED_BROWSER
  [ -n "$REQUIRED_BROWSER" ] && [ "$REQUIRED_BROWSER" != "none" ] && SET_DEFAULT_BROWSER="yes"
  ask "Does the README prohibit maintenance/polling agents (puppet, salt, zabbix, nagios)?" "N" && MAINTENANCE_TOOLS_POLICY="prohibited"
  ask "Also run apt full-upgrade (in the background)?" "N" && FULL_UPGRADE_POLICY="yes"
  prompt_read "Accounts NOT in your user list: delete / lock / keep (Enter = delete): " cp_x
  case "${cp_x,,}" in
    lock*) UNAUTHORIZED_ACTION="lock" ;;
    keep*|none) UNAUTHORIZED_ACTION="none" ;;
    d*) UNAUTHORIZED_ACTION="delete-home" ;;
  esac
  return 0
}

if [ "$NON_INTERACTIVE" != "yes" ] && [ "$SELF_TEST" != "yes" ]; then
  cp_srv=$(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' openssh-server apache2 nginx lighttpd vsftpd proftpd-basic pure-ftpd samba mysql-server mariadb-server postgresql bind9 isc-dhcp-server nfs-kernel-server cups postfix dovecot-core squid xrdp x11vnc redis-server snmpd slapd tomcat9 tomcat10 docker.io 2>/dev/null | awk '$2 ~ /^ii/ { printf "%s ", $1 }')
  echo -e "\n${Y}Server software installed on this image:${N} ${cp_srv:-none of the common server packages}"
  echo "Only the critical services you type are kept; other server software is removed or disabled."
  [ -n "$KEEP_SERVICES" ] || prompt_read "Critical services from the README (e.g. 'ssh apache2 vsftpd samba mysql'; Enter = none): " KEEP_SERVICES
  cp_ftp="no"; cp_smb="no"
  for cp_x in $(cp_lower_list "$KEEP_SERVICES"); do
    case "$cp_x" in
      ftp|ftpd|vsftpd|proftpd|proftpd-*|pure-ftpd|pure-ftpd-*|ftp-server) cp_ftp="yes" ;;
      samba|smb|smbd|samba-*|file-sharing|windows-file-sharing) cp_smb="yes" ;;
    esac
  done
  if [ "$cp_ftp" = "yes" ]; then
    prompt_read "    Which FTP logins does the README allow: local / anonymous / both (Enter = local): " cp_x
    case "${cp_x,,}" in anon*) FTP_MODE="anonymous" ;; both) FTP_MODE="both" ;; *) FTP_MODE="local" ;; esac
  fi
  if [ "$cp_smb" = "yes" ] && [ "$SAMBA_GUEST_OK" != "yes" ]; then
    ask "    Does the README allow Samba GUEST (no password) access?" "N" && SAMBA_GUEST_OK="yes"
  fi
  if [ -z "$NEW_PASSWORD" ] && [ "$CLI_KEEP_PASSWORDS" != "yes" ]; then
    echo -e "\n${Y}Every authorized user except you will get a new strong password (a common scoring item).${N}"
    IFS= read -rsp "Password to give them (Enter = a different random password each, saved in /root/cp-ext-generated-passwords.txt): " NEW_PASSWORD </dev/tty || exit 1
    printf '\n' >/dev/tty
  fi
  [ -n "$GROUP_SPECS" ] || prompt_spec "Groups the README says to create or fill, as group:user1,user2;group2:user3 (Enter = none): " GROUP_SPECS ""
  [ -n "$REQUIRED_SOFTWARE" ] || prompt_read "Software the README says to KEEP or INSTALL (e.g. 'thunderbird gimp'; Enter = none): " REQUIRED_SOFTWARE
  cp_unwanted_programs "Numbers of the programs the README does NOT allow (e.g. '2,5-7'; Enter = none. Hacking tools, games and file sharing are removed anyway): "
  if ask "Does the README have other specific instructions (lock users, firewall ports, password ages, hostname, files to keep)?" "N"; then
    cp_readme_extras
  fi
fi

[ -n "$NEW_PASSWORD" ] || NEW_PASSWORD="NONE"
AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS")
ADMIN_USERS=$(normalize_list "$ADMIN_USERS")
KEEP_SERVICES=$(cp_lower_list "$KEEP_SERVICES")
UFW_ALLOW=$(normalize_list "$UFW_ALLOW")
REQUIRED_SOFTWARE=$(cp_lower_list "$REQUIRED_SOFTWARE")
EXTRA_PROHIBITED=$(cp_lower_list "$EXTRA_PROHIBITED")
INSTALL_PACKAGES=$(normalize_list "$INSTALL_PACKAGES $REQUIRED_SOFTWARE")
FORCE_CHANGE_USERS=$(normalize_list "$FORCE_CHANGE_USERS")
case "${PROHIBITED_MEDIA_EXTS,,}" in
  none|no|off|keep) PROHIBITED_MEDIA_EXTS="" ;;
  "") PROHIBITED_MEDIA_EXTS="$CP_DEFAULT_MEDIA" ;;
esac
PROHIBITED_MEDIA_EXTS=$(normalize_list "$PROHIBITED_MEDIA_EXTS")

# Without a typed user list nothing is deleted and no passwords change (pressing Enter is safe).
CP_USERS_TYPED="no"; CP_ADMINS_TYPED="no"
if [ -n "$CLI_USERS" ] || [[ "$CP_TYPED" == *" AUTHORIZED_USERS "* ]]; then CP_USERS_TYPED="yes"; fi
if [ -n "$CLI_ADMINS" ] || [[ "$CP_TYPED" == *" ADMIN_USERS "* ]]; then CP_ADMINS_TYPED="yes"; fi
if [[ "$AUTHORIZED_USERS $ADMIN_USERS" =~ [^[:alnum:]_.\$\ -] || " $AUTHORIZED_USERS $ADMIN_USERS" == *" -"* ]]; then
  echo "Invalid account list. Enter only login names separated by spaces or commas." >&2
  exit 2
fi
if [ "$CP_USERS_TYPED" != "yes" ]; then
  AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $(awk -F: '$3 >= 1000 && $3 < 65534 { print $1 }' /etc/passwd 2>/dev/null)")
  [ "$SELF_TEST" = "yes" ] || warn "No authorized-user list was typed: accounts are kept and passwords are not changed."
  if [ "$CP_ADMINS_TYPED" != "yes" ]; then
    ADMIN_USERS=$(normalize_list "$ADMIN_USERS $(for g in sudo admin; do getent group "$g" 2>/dev/null | cut -d: -f4 | tr ',' ' '; done)")
  fi
fi
case "${CLI_UNLISTED,,}" in
  lock) UNAUTHORIZED_ACTION="lock" ;;
  keep|none) UNAUTHORIZED_ACTION="none" ;;
  delete|delete-home) UNAUTHORIZED_ACTION="delete-home" ;;
esac
if [ "$UNAUTHORIZED_ACTION" = "prompt" ]; then
  if [ "$CP_USERS_TYPED" = "yes" ]; then UNAUTHORIZED_ACTION="delete-home"; else UNAUTHORIZED_ACTION="none"; fi
fi
[ "$CP_USERS_TYPED" = "yes" ] || UNAUTHORIZED_ACTION="none"
CPX_BLANKET_RESET="no"
if [ "$CP_USERS_TYPED" = "yes" ] && [ "$CLI_KEEP_PASSWORDS" != "yes" ] && [ -z "$RESET_PASSWORD_USERS" ]; then CPX_BLANKET_RESET="yes"; fi

SSH_REQUIRED="no"
REQ_APACHE="no"; REQ_NGINX="no"; REQ_WEB="no"; REQ_LIGHTTPD="no"; REQ_CADDY="no"; REQ_FTP="no"; REQ_SAMBA="no"; REQ_MYSQL="no"; REQ_PHP="no"
REQ_POSTGRESQL="no"; REQ_DNS="no"; REQ_DHCP="no"; REQ_NFS="no"; REQ_PRINTING="no"; REQ_REDIS="no"; REQ_MONGODB="no"
REQ_REMOTE_ACCESS="no"
MIN_LEN="${MIN_LEN:-12}"; MAX_DAYS="${MAX_DAYS:-90}"; MIN_DAYS="${MIN_DAYS:-7}"; WARN_DAYS="${WARN_DAYS:-14}"
PASSWORD_HISTORY="${PASSWORD_HISTORY:-5}"
REPAIR_APT_IF_BROKEN="yes"
[ "$CLI_FULL_UPGRADE" = "yes" ] && FULL_UPGRADE_POLICY="yes"
[ "$FULL_UPGRADE_POLICY" = "ask" ] && FULL_UPGRADE_POLICY="no"
[ "$ENABLE_FAIL2BAN" = "ask" ] && ENABLE_FAIL2BAN="no"
if [ "$STEP_BY_STEP" = "yes" ]; then FAST_MODE="no"; ALL_MODULES="no"; else FAST_MODE="yes"; ALL_MODULES="yes"; fi
[ -n "$CLI_AGGRESSIVE" ] && AGGRESSIVE_AUTO="$CLI_AGGRESSIVE"

# Normalize all list-style README wizard inputs.
README_REMOVE_USERS=$(normalize_list "$README_REMOVE_USERS")
README_LOCK_USERS=$(normalize_list "$README_LOCK_USERS")
README_CREATE_USERS=$(normalize_list "$README_CREATE_USERS")
README_CREATE_ADMINS=$(normalize_list "$README_CREATE_ADMINS")
README_DEMOTE_USERS=$(normalize_list "$README_DEMOTE_USERS")
README_PROMOTE_USERS=$(normalize_list "$README_PROMOTE_USERS")
RESET_PASSWORD_USERS=$(normalize_list "$RESET_PASSWORD_USERS")
REQUIRED_SERVICES=$(normalize_list "$REQUIRED_SERVICES")
DISABLE_SERVICES=$(normalize_list "$DISABLE_SERVICES")
INSTALL_PACKAGES=$(normalize_list "$INSTALL_PACKAGES")
UPDATE_PACKAGES=$(normalize_list "$UPDATE_PACKAGES")
UFW_DENY=$(normalize_list "$UFW_DENY")
FORCE_CHANGE_USERS=$(normalize_list "$FORCE_CHANGE_USERS")
PROHIBITED_MEDIA_EXTS=$(normalize_list "$PROHIBITED_MEDIA_EXTS")
KEEP_SERVICES=$(normalize_list "$KEEP_SERVICES $REQUIRED_SERVICES")
REQUIRED_SOFTWARE=$(normalize_list "$REQUIRED_SOFTWARE $INSTALL_PACKAGES $UPDATE_PACKAGES")
ADMIN_USERS=$(normalize_list "$ADMIN_USERS $README_CREATE_ADMINS $README_PROMOTE_USERS")
AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $ADMIN_USERS $README_CREATE_USERS")

# Training Round 2 answer-key guardrails. These override generic assumptions only in the TR2 profile.
if [ "$TRAINING_ROUND2" = "yes" ]; then
  if [ "$OS_ID" != "linuxmint" ]; then
    warn "The Mint Round 2 profile is image-specific and was skipped on '$OS_ID'; generic README-driven hardening will run."
    TRAINING_ROUND2="no"
  fi
fi
if [ "$TRAINING_ROUND2" = "yes" ]; then
  echo -e "${G}[TR2 PROFILE]${N} Preserving critical OpenSSH + VSFTPD; anonymous-only FTP; protecting /srv/ftp and /var/ftp."
  SSH_REQUIRED="yes"
  REQ_FTP="yes"
  REQ_NGINX="no"
  FTP_MODE="anonymous"
  KEEP_SERVICES=$(normalize_list "$KEEP_SERVICES ssh openssh-server vsftpd")
  REQUIRED_SOFTWARE=$(normalize_list "$REQUIRED_SOFTWARE vsftpd openssh-server")
  UFW_ALLOW=$(normalize_list "$UFW_ALLOW 22/tcp 21/tcp")
  PROHIBITED_MEDIA_EXTS=$(normalize_list "$PROHIBITED_MEDIA_EXTS ogg")
  EXTRA_PROHIBITED=$(normalize_list "$EXTRA_PROHIBITED doona xprobe")
  PROTECTED_PATHS=$(normalize_list "$PROTECTED_PATHS /srv/ftp /var/ftp")
  if [ "${MIN_LEN:-0}" -lt 10 ] 2>/dev/null; then MIN_LEN=10; fi
  MAX_DAYS=90
  PASSWORD_HISTORY=5
  FIREWALL_REQUIRED="yes"
  SSH_ROOT_LOGIN_POLICY="no"
  FTP_ANON_ROOT="/var/ftp"
  MINT_AUTO_UPDATES="yes"
  REPAIR_APT_IF_BROKEN="yes"
  FULL_UPGRADE_POLICY="yes"
  FOREGROUND_UPGRADE="yes"
  ENABLE_FAILLOCK="yes"
fi

if ! [[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] || [ "$SSH_PORT" -lt 1 ] 2>/dev/null || [ "$SSH_PORT" -gt 65535 ] 2>/dev/null; then
  warn "Invalid SSH port '$SSH_PORT'; falling back to 22/tcp"
  SSH_PORT=22
fi

# Infer required services from KEEP_SERVICES and REQUIRED_SOFTWARE
REQ_MAIL="${REQ_MAIL:-no}"; REQ_LDAP="${REQ_LDAP:-no}"; REQ_SNMP="${REQ_SNMP:-no}"
REQ_PROXY="${REQ_PROXY:-no}"; REQ_COCKPIT="${REQ_COCKPIT:-no}"; REQ_VPN="${REQ_VPN:-no}"
REQ_SQLSERVER="${REQ_SQLSERVER:-no}"; REQ_ELASTIC="${REQ_ELASTIC:-no}"; REQ_MEMCACHED="${REQ_MEMCACHED:-no}"
REQ_RABBITMQ="${REQ_RABBITMQ:-no}"; REQ_TOMCAT="${REQ_TOMCAT:-no}"; REQ_KAFKA="${REQ_KAFKA:-no}"
REQ_CASSANDRA="${REQ_CASSANDRA:-no}"; REQ_INFLUXDB="${REQ_INFLUXDB:-no}"; REQ_COUCHBASE="${REQ_COUCHBASE:-no}"
REQ_GRAFANA="${REQ_GRAFANA:-no}"; REQ_JENKINS="${REQ_JENKINS:-no}"; REQ_MINIO="${REQ_MINIO:-no}"
REQ_REMOTE_ACCESS="${REQ_REMOTE_ACCESS:-no}"
for s in $KEEP_SERVICES $REQUIRED_SOFTWARE; do
  case "${s,,}" in
    ssh|sshd|openssh|openssh-server|*openssh-server*) SSH_REQUIRED="yes" ;;
  esac
done
for p in $UFW_ALLOW; do
  p_num="${p%%/*}"
  case "${p,,}" in ssh|openssh) SSH_REQUIRED="yes" ;; esac
  [[ "$p_num" == "$SSH_PORT" && "$p" != */udp ]] && SSH_REQUIRED="yes"
done

for s in $KEEP_SERVICES $REQUIRED_SOFTWARE; do
  case "${s,,}" in
    *apache*|httpd) REQ_APACHE="yes" ;;
    http|web|webserver|web-server|www) REQ_WEB="yes" ;;
    *nginx*) REQ_NGINX="yes" ;;
    ftp|ftpd|ftp-server|file-transfer-protocol|vsftpd|proftpd|proftpd-*|pure-ftpd|pure-ftpd-*|tftp|tftpd|tftpd-hpa|*ftp-server*) REQ_FTP="yes" ;;
    samba|smb|smbd|nmbd|samba-*|libsmbclient*|smb-server|file-sharing|windows-file-sharing) REQ_SAMBA="yes" ;;
    mysql|mysqld|mysql-*|mariadb|mariadb-*|default-mysql-*|percona|percona-*) REQ_MYSQL="yes" ;;
    postgres|postgresql|postgresql-*|postgresql-server|pgsql) REQ_POSTGRESQL="yes" ;;
    dns|dns-server|bind|bind9|named|domain-name-system|dnsmasq|unbound) REQ_DNS="yes" ;;
    dhcp|dhcp-server|dhcpd|isc-dhcp-server|isc-dhcp-server*|kea-dhcp*) REQ_DHCP="yes" ;;
    lighttpd) REQ_LIGHTTPD="yes" ;;
    caddy) REQ_CADDY="yes" ;;
    nfs|nfs-server|nfs-kernel-server|nfs-common) REQ_NFS="yes" ;;
    cups|cups-daemon|printing|print-server) REQ_PRINTING="yes" ;;
    redis|redis-server|redis-server*) REQ_REDIS="yes" ;;
    mongo|mongodb|mongod|mongodb-server|mongodb-org*) REQ_MONGODB="yes" ;;
    mssql|mssql-server|mssql-server*|sql-server) REQ_SQLSERVER="yes" ;;
    elasticsearch|elasticsearch-server) REQ_ELASTIC="yes" ;;
    memcached|memcache) REQ_MEMCACHED="yes" ;;
    rabbitmq|rabbitmq-server) REQ_RABBITMQ="yes" ;;
    tomcat|apache-tomcat|tomcat9|tomcat10) REQ_TOMCAT="yes" ;;
    kafka|kafka-server) REQ_KAFKA="yes" ;;
    cassandra) REQ_CASSANDRA="yes" ;;
    influxdb|influxdb-server) REQ_INFLUXDB="yes" ;;
    couchbase|couchbase-server) REQ_COUCHBASE="yes" ;;
    grafana|grafana-server) REQ_GRAFANA="yes" ;;
    jenkins|jenkins-agent) REQ_JENKINS="yes" ;;
    minio|minio-server) REQ_MINIO="yes" ;;
    snmp|snmpd) REQ_SNMP="yes" ;;
    postfix|smtp|mail|mail-server|exim|exim4|sendmail|dovecot|imap|pop3|mail-retrieval) REQ_MAIL="yes" ;;
    ldap|openldap|slapd) REQ_LDAP="yes" ;;
    squid|squid-proxy) REQ_PROXY="yes" ;;
    cockpit|cockpit-ws) REQ_COCKPIT="yes" ;;
    openvpn|openvpn-server|openvpn-client|openvpn-server@*|openvpn-client@*|openvpn@*|wireguard|wg-quick|wg-quick@*) REQ_VPN="yes" ;;
    xrdp|xrdp-*|rdp|remote-desktop|remotedesktop|*vnc*|vino*|gnome-remote-desktop|krfb) REQ_REMOTE_ACCESS="yes" ;;
    php|php[0-9]*|php*-fpm|libapache2-mod-php*) REQ_PHP="yes" ;;
  esac
done
if [ "$REQ_WEB" = "yes" ]; then
  command -v apache2 >/dev/null 2>&1 && REQ_APACHE="yes"
  command -v nginx >/dev/null 2>&1 && REQ_NGINX="yes"
  command -v lighttpd >/dev/null 2>&1 && REQ_LIGHTTPD="yes"
  command -v caddy >/dev/null 2>&1 && REQ_CADDY="yes"
fi
REQ_POSTGRESQL="${REQ_POSTGRESQL:-no}"
REQ_DNS="${REQ_DNS:-no}"; REQ_DHCP="${REQ_DHCP:-no}"; REQ_NFS="${REQ_NFS:-no}"
REQ_PRINTING="${REQ_PRINTING:-no}"; REQ_REDIS="${REQ_REDIS:-no}"; REQ_MONGODB="${REQ_MONGODB:-no}"

# Build Kept Family Map
# A required web server whose pages use PHP or a local database needs those packages too.
CP_DB_LOCAL="no"
case "${REQ_APACHE:-no}${REQ_NGINX:-no}${REQ_WEB:-no}${REQ_LIGHTTPD:-no}${REQ_CADDY:-no}" in
  *yes*)
    cp_php_page=$(find -H /var/www /srv/www -xdev -maxdepth 6 -type f -name '*.php' 2>/dev/null | head -n 1)
    if [ -n "$cp_php_page" ]; then
      if [ "${REQ_PHP:-no}" != "yes" ] && [[ " ${EXTRA_PROHIBITED,,} " != *php* ]]; then
        REQ_PHP="yes"
        echo "PHP is kept: the required web server has PHP pages (for example $cp_php_page)."
      fi
      if [ "${REQ_MYSQL:-no}" != "yes" ] && [[ " ${EXTRA_PROHIBITED,,} " != *mysql* ]] && [[ " ${EXTRA_PROHIBITED,,} " != *mariadb* ]] && \
         ls /var/lib/dpkg/info/mysql-server*.list /var/lib/dpkg/info/mariadb-server*.list 2>/dev/null | grep -q . && \
         grep -rqsEi --include='*.php' '(DB_HOST|mysqli?_connect|new[[:space:]]+mysqli|mysql:host=)' /var/www /srv/www 2>/dev/null; then
        REQ_MYSQL="yes"; CP_DB_LOCAL="yes"
        echo "MySQL/MariaDB is kept: the PHP pages of the required web server use it (not opened in the firewall)."
      fi
    fi ;;
esac

KEPT_FAMILIES=""
[ "$REQ_APACHE" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES apache2* libapache2-mod-*"
[ "$REQ_NGINX" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES nginx*"
[ "$REQ_WEB" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES apache2* libapache2-mod-* nginx* lighttpd* caddy*"
if [ "$REQ_PHP" = "yes" ]; then
  KEPT_FAMILIES="$KEPT_FAMILIES php*"
  [ "$REQ_APACHE" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES libapache2-mod-php*"
  [ "$REQ_NGINX" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES php*-fpm"
fi
[ "$REQ_FTP" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES vsftpd proftpd* pure-ftpd* ftpd tftpd-hpa tftp-hpa"
[ "$REQ_SAMBA" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES samba* smbd smbclient libsmbclient* cifs-utils winbind"
[ "$REQ_MYSQL" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES mysql-* mysql-community-* mariadb-* percona-* libmysqlclient* libmariadb* default-mysql-*"
[ "$REQ_POSTGRESQL" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES postgresql* postgresql-client* postgresql-common libpq*"
[ "$REQ_DNS" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES bind9* bind9-host dnsutils dnsmasq* unbound*"
[ "$REQ_DHCP" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES isc-dhcp-server isc-dhcp-common kea-dhcp*"
[ "$REQ_NFS" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES nfs-kernel-server nfs-common rpcbind"
[ "$REQ_PRINTING" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES cups* cups-daemon cups-client cups-filters"
[ "$REQ_REDIS" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES redis-server redis-tools"
[ "$REQ_MONGODB" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES mongodb* mongodb-org* mongodb-server"
[ "$REQ_LIGHTTPD" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES lighttpd*"
[ "$REQ_CADDY" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES caddy*"
[ "$REQ_MAIL" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES postfix* exim4* sendmail* dovecot*"
[ "$REQ_LDAP" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES slapd* ldap-utils"
[ "$REQ_SNMP" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES snmpd* snmp*"
[ "$REQ_PROXY" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES squid*"
[ "$REQ_COCKPIT" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES cockpit*"
[ "$REQ_VPN" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES openvpn* wireguard* wg-quick*"
[ "$REQ_SQLSERVER" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES mssql-server*"
[ "$REQ_ELASTIC" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES elasticsearch*"
[ "$REQ_MEMCACHED" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES memcached*"
[ "$REQ_RABBITMQ" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES rabbitmq-server*"
[ "$REQ_TOMCAT" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES tomcat*"
[ "$REQ_KAFKA" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES kafka*"
[ "$REQ_CASSANDRA" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES cassandra*"
[ "$REQ_INFLUXDB" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES influxdb*"
[ "$REQ_COUCHBASE" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES couchbase*"
[ "$REQ_GRAFANA" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES grafana*"
[ "$REQ_JENKINS" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES jenkins*"
[ "$REQ_MINIO" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES minio*"
[ "$REQ_REMOTE_ACCESS" = "yes" ] && KEPT_FAMILIES="$KEPT_FAMILIES xrdp xorgxrdp tigervnc* tightvncserver x11vnc vino gnome-remote-desktop krfb"

# Infer common inbound firewall rules for services explicitly required by the README.
AUTO_UFW_ALLOW=""
[ "$SSH_REQUIRED" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW ${SSH_PORT}/tcp"
[ "$REQ_APACHE" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 80/tcp 443/tcp"
[ "$REQ_NGINX" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 80/tcp 443/tcp"
[ "$REQ_WEB" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 80/tcp 443/tcp"
[ "$REQ_LIGHTTPD" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 80/tcp 443/tcp"
[ "$REQ_CADDY" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 80/tcp 443/tcp"
[ "$REQ_FTP" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 21/tcp"
[ "$REQ_SAMBA" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW Samba"
[ "$REQ_MYSQL" = "yes" ] && [ "$CP_DB_LOCAL" != "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 3306/tcp"
[ "$REQ_POSTGRESQL" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 5432/tcp"
[ "$REQ_DNS" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 53/tcp 53/udp"
[ "$REQ_DHCP" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 67/udp"
[ "$REQ_NFS" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 2049/tcp 2049/udp 111/tcp 111/udp"
[ "$REQ_PRINTING" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 631/tcp"
[ "$REQ_REDIS" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 6379/tcp"
[ "$REQ_MONGODB" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 27017/tcp"
[ "$REQ_MAIL" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 25/tcp 465/tcp 587/tcp"
[ "$REQ_LDAP" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 389/tcp 636/tcp"
[ "$REQ_SNMP" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 161/udp 162/udp"
[ "$REQ_PROXY" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 3128/tcp"
[ "$REQ_COCKPIT" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 9090/tcp"
[ "$REQ_VPN" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 1194/udp 51820/udp"
[ "$REQ_REMOTE_ACCESS" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 3389/tcp 5900/tcp"
[ "$REQ_SQLSERVER" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 1433/tcp 1434/udp"
[ "$REQ_ELASTIC" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 9200/tcp 9300/tcp"
[ "$REQ_MEMCACHED" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 11211/tcp"
[ "$REQ_RABBITMQ" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 5672/tcp 15672/tcp"
[ "$REQ_TOMCAT" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 8080/tcp 8443/tcp"
[ "$REQ_KAFKA" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 9092/tcp"
[ "$REQ_CASSANDRA" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 9042/tcp"
[ "$REQ_INFLUXDB" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 8086/tcp"
[ "$REQ_COUCHBASE" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 8091/tcp 11210/tcp"
[ "$REQ_GRAFANA" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 3000/tcp"
[ "$REQ_JENKINS" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 8080/tcp"
[ "$REQ_MINIO" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 9000/tcp 9001/tcp"
[ "$REQ_MAIL" = "yes" ] && AUTO_UFW_ALLOW="$AUTO_UFW_ALLOW 143/tcp 993/tcp 110/tcp 995/tcp"
UFW_ALLOW=$(normalize_list "$UFW_ALLOW $AUTO_UFW_ALLOW")

# Display Summary Screen
echo -e "\n${G}====================================================${N}"
echo -e "${G}               STEP 0 SUMMARY REVIEW                ${N}"
echo -e "${G}====================================================${N}"
echo "Authorized Users     : $AUTHORIZED_USERS"
echo "Authorized Admins    : $ADMIN_USERS"
cp_preview_changes
echo "Kept Package Families: $KEPT_FAMILIES $KEEP_SERVICES $REQUIRED_SOFTWARE"
echo "Allowed Firewall Ports: $UFW_ALLOW"
echo "Denied Firewall Ports : ${UFW_DENY:-none} | Prune existing=${UFW_PRUNE_EXISTING:-no}"
echo "Custom UFW rules      : ${UFW_RAW_RULES:-none}"
echo "SSH Required         : $SSH_REQUIRED"
echo "Remote Access Required: $REQ_REMOTE_ACCESS"
echo "Force-change users   : ${FORCE_CHANGE_USERS:-none}"
echo "Prohibited media ext : ${PROHIBITED_MEDIA_EXTS:-review-only}"
echo "Browser hardening    : $HARDEN_BROWSER"
echo "Account lockout      : $ENABLE_FAILLOCK"
echo "Password Policy      : MinLen=$MIN_LEN MaxDays=$MAX_DAYS MinDays=$MIN_DAYS WarnDays=$WARN_DAYS"
echo "Run Mode             : FAST_MODE=$FAST_MODE | ALL_MODULES=$ALL_MODULES"
echo "Training Round 2     : $TRAINING_ROUND2"
echo "FTP login mode       : $FTP_MODE | anon_root=$FTP_ANON_ROOT"
echo "Protected paths      : $PROTECTED_PATHS"
echo "README remove/lock   : ${README_REMOVE_USERS:-none} / ${README_LOCK_USERS:-none}"
echo "README create admins : ${README_CREATE_ADMINS:-none}"
echo "README group specs   : ${GROUP_SPECS:-none}"
echo "Reset passwords      : ${RESET_PASSWORD_USERS:-none}"
echo "Required services    : ${REQUIRED_SERVICES:-none}"
echo "Disable services     : ${DISABLE_SERVICES:-none}"
echo "Install/update pkgs  : ${INSTALL_PACKAGES:-none} / ${UPDATE_PACKAGES:-none}"
echo "Required browser     : ${REQUIRED_BROWSER:-not specified} default=$SET_DEFAULT_BROWSER"
echo "UFW required/deny    : $FIREWALL_REQUIRED / ${UFW_DENY:-none}"
echo "Automatic updates    : $MINT_AUTO_UPDATES | apt repair=$REPAIR_APT_IF_BROKEN | full-upgrade=$FULL_UPGRADE_POLICY"
echo "SSH root/pass auth   : $SSH_ROOT_LOGIN_POLICY / $SSH_PASSWORD_AUTH_POLICY port=$SSH_PORT"
echo "Extension Pack       : auto-approve=$AGGRESSIVE_AUTO | samba-guest=$SAMBA_GUEST_OK | reports in /var/log/cp-ext/"
echo -e "${G}====================================================${N}"

{
  echo "=== README Wizard Profile $(date -Is 2>/dev/null || date) ==="
  echo "Authorized=$AUTHORIZED_USERS"
  echo "Admins=$ADMIN_USERS"
  echo "Remove=$README_REMOVE_USERS Lock=$README_LOCK_USERS"
  echo "CreateUsers=$README_CREATE_USERS CreateAdmins=$README_CREATE_ADMINS"
  echo "Demote=$README_DEMOTE_USERS Promote=$README_PROMOTE_USERS"
  echo "Groups=$GROUP_SPECS"
  echo "RequiredServices=$REQUIRED_SERVICES DisableServices=$DISABLE_SERVICES"
  echo "RequiredSoftware=$REQUIRED_SOFTWARE Prohibited=$EXTRA_PROHIBITED"
  echo "Firewall=$FIREWALL_REQUIRED Allow=$UFW_ALLOW Deny=$UFW_DENY"
  echo "SSHRequired=$SSH_REQUIRED RootLogin=$SSH_ROOT_LOGIN_POLICY PassAuth=$SSH_PASSWORD_AUTH_POLICY Port=$SSH_PORT"
  echo "FTPRequired=$REQ_FTP Mode=$FTP_MODE AnonRoot=$FTP_ANON_ROOT"
  echo "Browser=$REQUIRED_BROWSER Default=$SET_DEFAULT_BROWSER"
  echo "Protected=$PROTECTED_PATHS ExactDelete=$EXACT_DELETE_PATHS"
  echo "UFWAllow=$UFW_ALLOW UFWDeny=$UFW_DENY UFWRaw=$UFW_RAW_RULES UFWPrune=$UFW_PRUNE_EXISTING"
  echo "MaintenanceTools=$MAINTENANCE_TOOLS_POLICY"
  echo "AutomaticUpdates=$MINT_AUTO_UPDATES RepairAPT=$REPAIR_APT_IF_BROKEN FullUpgrade=$FULL_UPGRADE_POLICY"
  echo "ExtensionPack AutoApprove=$AGGRESSIVE_AUTO SambaGuest=$SAMBA_GUEST_OK"
} > "$README_REPORT" 2>/dev/null || true

if [ "$NON_INTERACTIVE" != "yes" ] && [ "$SELF_TEST" != "yes" ]; then
  IFS= read -rp "Forensics answers saved and summary checked? Start hardening? [y/N]: " proc_in </dev/tty || exit 1
  if [[ ! "${proc_in,,}" =~ ^(y|yes)$ ]]; then
    echo "Aborted by user."
    exit 0
  fi
fi

# Package and service lists
PROHIBITED_PKGS="aisleriot gnome-mines gnome-sudoku gnome-mahjongg mahjongg* steam* minetest* supertux* freeciv* 0ad* wesnoth* bsdgames* \
nmap zenmap john john-data hydra hydra-gtk ophcrack ophcrack-cli aircrack-ng \
wireshark wireshark-qt wireshark-common tshark nikto medusa ettercap-graphical \
ettercap-text-only fcrackzip sqlmap hashcat* kismet* reaver* wifite* metasploit* dsniff* \
transmission* qbittorrent* deluge* frostwire* doona xprobe $EXTRA_PROHIBITED"

REVIEW_ONLY_PKGS="netcat netcat-traditional netcat-openbsd ncat socat tcpdump"

BAD_SERVICE_PKGS="apache2* lighttpd nginx* php* mysql-server* mysql-client* mariadb-server* mariadb-client* postgresql* mongodb* vsftpd proftpd* pure-ftpd* tftpd-hpa ftpd samba samba-common* smbd nfs-kernel-server nfs-common rpcbind postfix exim4* sendmail* dovecot* bind9* isc-dhcp-server slapd squid xinetd openbsd-inetd telnetd inetutils-telnetd rsh-server rsh-client nis* talk talkd snmpd cups* avahi-daemon bluez xrdp x11vnc tightvncserver tigervnc* vino anydesk teamviewer*"

# ---------------------------------------------------------------------
# SELF-TEST FLAG IMPLEMENTATION
# ---------------------------------------------------------------------
if [ "$SELF_TEST" = "yes" ]; then
  echo -e "\n${G}=== RUNNING SCRIPT SELF-TEST (NO CHANGES MADE) ===${N}"
  echo "1. Parsed Kept Family Map:"
  echo "   $KEPT_FAMILIES $KEEP_SERVICES $REQUIRED_SOFTWARE"
  echo -e "\n2. Evaluating Package Purge Candidates:"

  is_kept_pkg() {
    local p="$1"
    is_kept_family "$p" && return 0
    for kf in $KEPT_FAMILIES $KEEP_SERVICES $REQUIRED_SOFTWARE; do
      # shellcheck disable=SC2053
      if [[ "$p" == $kf ]]; then return 0; fi
    done
    return 1
  }

  for candidate_pattern in $PROHIBITED_PKGS; do
    command -v dpkg-query >/dev/null || break
    dpkg-query -W -f='${Package}\t${db:Status-Abbrev}\n' "$candidate_pattern" 2>/dev/null | awk '$2 ~ /^ii/ {print $1}' | while read -r inst_p; do
      if [ -n "$inst_p" ]; then
        if is_kept_pkg "$inst_p"; then
          echo "   [SKIP KEPT] $inst_p matches kept family/services"
        else
          if dep=$(cp_purge_blocker "$inst_p"); then
            echo "   [SKIP GUARD] $inst_p (Purge would remove protected dependency $dep)"
          else
            echo "   [WILL PURGE] $inst_p"
          fi
        fi
      fi
    done
  done

  echo -e "\n3. Target Configuration Files & Operations to be Hardened:"
  echo "   - /etc/login.defs, /etc/security/pwquality.conf, /etc/pam.d/su"
  echo "   - /etc/sudoers, /etc/sudoers.d/*"
  echo "   - /etc/sysctl.d/99-cp-hardening.conf"
  echo "   - /etc/ssh/sshd_config (only when SSH is required)"
  echo "   - UFW firewall rules based on the README allow-list"
  echo "   - APT sources/hosts/DNS are report-only by default"
  echo "   - Service Hardening: Apache, vsftpd, Samba, MySQL/MariaDB, PHP, Nginx (when required)"
  echo "   - System Defenses: auditd, AppArmor service, fail2ban, rsyslog, guest/autologin off, coredumps off"
  echo "   - Package Upgrades: apt-get update/upgrade; dist-upgrade/autoremove only by explicit approval"
  echo "   - Post-Run Health Check & System Verification Report"
  echo -e "\nSelf-test complete. Exiting without making modifications."
  exit 0
fi

# ---------------------------------------------------------------------
# README EXACT MISCELLANEOUS REQUIREMENTS
# ---------------------------------------------------------------------
sec_readme_misc() {
  echo -e "\n${Y}=== README Exact Requirements: Hostname / Protected Paths ===${N}"
  if [ -n "$HOSTNAME_TARGET" ]; then
    current_host=$(hostname 2>/dev/null || true)
    if [ "$current_host" != "$HOSTNAME_TARGET" ]; then
      hostnamectl set-hostname "$HOSTNAME_TARGET" >/dev/null 2>&1 || hostname "$HOSTNAME_TARGET" 2>/dev/null || true
      [ "$(hostname 2>/dev/null)" = "$HOSTNAME_TARGET" ] && log "Set README-required hostname to $HOSTNAME_TARGET" || warn "Could not verify hostname $HOSTNAME_TARGET"
    else
      log "README-required hostname already correct: $HOSTNAME_TARGET"
    fi
  fi
  for pp in $PROTECTED_PATHS; do
    [ -e "$pp" ] && log "Protected README/business-data path retained: $pp" || true
  done
}

# ---------------------------------------------------------------------
# 1. USER & GROUP ACCOUNTS HARDENING & CREATE/REMOVE/ADMIN RECONCILIATION
# ---------------------------------------------------------------------
sec_users() {
  echo -e "\n${Y}=== Module 1: User Accounts, Admins, Groups & Identity Integrity ===${N}"
  if ask "Audit/remediate README users, administrators, groups, UID 0 accounts, and empty passwords?"; then
    local u a g m members action

    # Explicit README removals come first because these are high-confidence scenario instructions.
    for u in $README_REMOVE_USERS; do
      [ -n "$u" ] || continue
      if id "$u" >/dev/null 2>&1; then
        ext_safe_userdel "$u" "README says remove" || true
        if ! id "$u" >/dev/null 2>&1; then log "Removed README-unauthorized user $u including home"; record_change "Removed README user $u"; else warn "Could not fully remove $u"; fi
      else
        log "README removal target already absent: $u"
      fi
    done

    # Explicit README locks.
    for u in $README_LOCK_USERS; do
      ext_is_operator "$u" && { warn "Skipping lock of current sudo account $u"; continue; }
      if id "$u" >/dev/null 2>&1; then
        passwd -l "$u" >/dev/null 2>&1 || usermod -L "$u" >/dev/null 2>&1 || true
        passwd -S "$u" 2>/dev/null | grep -Eq '^[^ ]+[[:space:]]+L' && log "Locked README-specified account $u" || warn "Lock state not confirmed for $u"
      else warn "README lock target does not exist: $u"; fi
    done

    # Create README standard users and merge them into the authorized set.
    for u in $README_CREATE_USERS; do
      [ -n "$u" ] || continue
      if ! id "$u" >/dev/null 2>&1; then
        useradd -m -s /bin/bash "$u" && log "Created README standard user $u"
      fi
      AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $u")
    done

    # Create README administrators and merge into both authorized/admin lists.
    for a in $README_CREATE_ADMINS; do
      [ -n "$a" ] || continue
      if ! id "$a" >/dev/null 2>&1; then useradd -m -s /bin/bash "$a" && log "Created README administrator $a"; fi
      AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $a")
      ADMIN_USERS=$(normalize_list "$ADMIN_USERS $a")
      id "$a" >/dev/null 2>&1 && usermod -aG sudo "$a" >/dev/null 2>&1 || true
    done

    # Ensure every authorized account named in the README exists. This remains prompted because
    # some READMEs list accounts that may intentionally be absent until another instruction creates them.
    for u in $AUTHORIZED_USERS; do
      [ -n "$u" ] || continue
      if ! id "$u" >/dev/null 2>&1; then
        warn "Authorized README user '$u' does not exist."
        if ask "Create missing authorized user '$u'?" "Y"; then
          useradd -m -s /bin/bash "$u" && log "Created missing authorized user $u"
        fi
      fi
    done

    # Process legacy create-items syntax user or user:group.
    for item in $CREATE_ITEMS; do
      [ -n "$item" ] || continue
      if [[ "$item" == *":"* ]]; then
        local cu="${item%%:*}" cg="${item##*:}"
        getent group "$cg" >/dev/null || { addgroup "$cg" >/dev/null 2>&1 || groupadd "$cg"; log "Created group $cg"; }
        id "$cu" >/dev/null 2>&1 || { useradd -m -s /bin/bash "$cu" && log "Created user $cu"; }
        usermod -aG "$cg" "$cu" >/dev/null 2>&1 && log "Added $cu to group $cg"
        AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $cu")
        [[ "$cg" =~ ^(sudo|admin)$ ]] && ADMIN_USERS=$(normalize_list "$ADMIN_USERS $cu")
      else
        id "$item" >/dev/null 2>&1 || { useradd -m -s /bin/bash "$item" && log "Created user $item"; }
        AUTHORIZED_USERS=$(normalize_list "$AUTHORIZED_USERS $item")
      fi
    done

    # README group creation/membership requirements, e.g. marketing:tessa,gideon,elsie,delaney.
    apply_group_specs

    # Explicit promote/demote instructions.
    for u in $README_PROMOTE_USERS; do
      if id "$u" >/dev/null 2>&1; then usermod -aG sudo "$u" >/dev/null 2>&1 && log "Promoted README administrator $u"; fi
    done
    for u in $README_DEMOTE_USERS; do
      ext_is_operator "$u" && { finding "Review your own sudo access manually: $u"; continue; }
      if id "$u" >/dev/null 2>&1; then
        for g in sudo admin; do getent group "$g" >/dev/null 2>&1 && gpasswd -d "$u" "$g" >/dev/null 2>&1 || true; done
        log "Demoted README standard user $u from sudo/admin"
      fi
    done

    # Duplicate identifiers are strong backdoor indicators; report before destructive action.
    awk -F: '{uid[$3]=uid[$3]" "$1; n[$3]++} END {for (i in n) if (n[i]>1) print i":"uid[i]}' /etc/passwd | while IFS= read -r x; do [ -n "$x" ] && finding "Duplicate UID: $x"; done
    awk -F: '{gid[$3]=gid[$3]" "$1; n[$3]++} END {for (i in n) if (n[i]>1) print i":"gid[i]}' /etc/group | while IFS= read -r x; do [ -n "$x" ] && finding "Duplicate GID: $x"; done

    # Unexpected UID 0 accounts.
    while IFS= read -r u; do
      [ -n "$u" ] || continue
      warn "Non-root UID 0 account found: $u"
      if [ "$UNAUTHORIZED_ACTION" != "delete-home" ] || inlist "$u" "$README_LOCK_USERS"; then
        finding "Review UID 0 alias $u manually. Automatic deletion is off for this account."
        continue
      fi
      if inlist "$u" "$AUTHORIZED_USERS $ADMIN_USERS"; then finding "README-authorized account has UID 0 and needs manual review: $u"; continue; fi
      if ask_dangerous "Remove unauthorized UID 0 account '$u'?" auto; then
        ext_safe_userdel "$u" "unauthorized UID 0 account" || true
        ! id "$u" >/dev/null 2>&1 && log "Removed unauthorized UID 0 account $u"
      fi
    done < <(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd)

    # Detect *all human-like login accounts*, including hidden low-UID accounts. This closes a common
    # CyberPatriot gap where an unauthorized user is assigned UID <1000 to evade a simple UID filter.
    while IFS= read -r u; do
      [ -n "$u" ] || continue
      [ "$u" = "root" ] && continue
      if inlist "$u" "$AUTHORIZED_USERS $ADMIN_USERS"; then continue; fi
      if ext_is_operator "$u" || inlist "$u" "$README_LOCK_USERS"; then continue; fi
      if ext_known_service_account "$u" || ext_runs_service "$u"; then
        finding "Service account $u has a login shell (not deleted; the Extension Pack sets nologin unless it is required)"
        continue
      fi
      warn "Unexpected login-capable account not in README authorized list: $u"
      id "$u" 2>/dev/null | sed 's/^/    /' || true
      getent passwd "$u" | sed 's/^/    /' || true
      action="$UNAUTHORIZED_ACTION"
      if [ "$action" = "prompt" ]; then
        printf 'Action for unauthorized account %s: [D]elete+home / [L]ock / [K]eep-review [Default K]: ' "$u" >/dev/tty
        IFS= read -r ua_reply </dev/tty || ua_reply=""
        case "${ua_reply:-K}" in D|d) action="delete-home";; L|l) action="lock";; *) action="none";; esac
      fi
      case "$action" in
        delete-home)
          ext_safe_userdel "$u" "unauthorized account (not in README)" || true
          ! id "$u" >/dev/null 2>&1 && log "Removed unauthorized login account $u including home" || warn "Could not remove $u"
          ;;
        lock)
          passwd -l "$u" >/dev/null 2>&1 || usermod -L "$u" >/dev/null 2>&1 || true
          log "Locked unauthorized login account $u"
          ;;
        *) finding "Unauthorized login-capable account retained for manual decision: $u" ;;
      esac
    done < <(cp_login_users)

    # Exact administrator reconciliation. Only README admins retain sudo/admin membership.
    for g in sudo admin; do
      getent group "$g" >/dev/null || continue
      for m in $(getent group "$g" | cut -d: -f4 | tr , ' '); do
        [ -n "$m" ] || continue
        if [ "$m" = "${SUDO_USER:-}" ] && ! inlist "$m" "$ADMIN_USERS"; then
          finding "Your own account $m is not in the README admin list but was kept in $g so you keep sudo; remove it manually at the end if required"
          continue
        fi
        if ! inlist "$m" "$ADMIN_USERS"; then gpasswd -d "$m" "$g" >/dev/null 2>&1 && log "Removed unauthorized administrator $m from $g"; fi
      done
    done
    for a in $ADMIN_USERS; do id "$a" >/dev/null 2>&1 && usermod -aG sudo "$a" >/dev/null 2>&1 && log "Verified authorized admin $a in sudo"; done

    # Other root-equivalent or highly privileged groups require deliberate review.
    for g in adm docker lxd disk shadow lpadmin libvirt kvm; do
      getent group "$g" >/dev/null || continue
      members=$(getent group "$g" | cut -d: -f4)
      [ -n "$members" ] || continue
      finding "Privileged group '$g' members: $members"
      for m in $(echo "$members" | tr ',' ' '); do
        [ -n "$m" ] || continue
        ext_is_system_account "$m" && continue
        ext_group_spec_allows "$m" "$g" && continue
        if ! inlist "$m" "$ADMIN_USERS" && ask_dangerous "Remove non-admin '$m' from privileged group '$g'?" auto; then gpasswd -d "$m" "$g" >/dev/null 2>&1 && log "Removed $m from privileged group $g"; fi
      done
    done

    # Blank hashes and weak legacy hashes.
    while IFS=: read -r u hash rest; do
      [ -n "$u" ] || continue
      if ext_is_operator "$u" && [ -z "$hash" ]; then finding "Set a password for your own account $u now"; continue; fi
      [ -z "$hash" ] && { passwd -l "$u" >/dev/null 2>&1 || true; log "Locked empty-password account $u"; }
      [[ "$hash" =~ ^\$1\$ ]] && finding "Weak MD5 password hash detected for $u"
    done < /etc/shadow
    if [ "$SSH_ROOT_LOGIN_POLICY" = "no" ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      passwd -l root >/dev/null 2>&1 && log "Locked direct root password login"
    else
      finding "Preserved root login. Check the README and verify a working non-root sudo account before locking root."
    fi
  fi
}

# ---------------------------------------------------------------------
# 2. PASSWORD SECURITY, AGING & NEXT-LOGIN EXPIRATION
# ---------------------------------------------------------------------
sec_passwords() {
  echo -e "\n${Y}=== Module 2: Password Security, Aging & Forced Change ===${N}"
  if ask "Apply README password resets, expiration requirements, and password-aging policy?"; then
    local u targets=""

    # README-listed resets first; otherwise (user list typed) every authorized account except the
    # operator gets a new strong password - the typed one, or a random one saved in /root.
    if [ -n "$RESET_PASSWORD_USERS" ]; then
      if [ "$RESET_PASSWORD_USERS" = "ALL" ] || [ "$RESET_PASSWORD_USERS" = "all" ]; then
        targets=$(normalize_list "$AUTHORIZED_USERS $ADMIN_USERS")
      else
        targets="$RESET_PASSWORD_USERS"
      fi
      for u in $targets; do
        if ! id "$u" >/dev/null 2>&1; then warn "Password reset target does not exist: $u"; continue; fi
        ext_set_password "$u" "README asked for a password reset" || warn "Password reset failed for $u"
      done
    elif [ "${CPX_BLANKET_RESET:-no}" = "yes" ]; then
      ext_reset_authorized_passwords
    else
      log "No password resets requested"
    fi

    # Defaults for newly-created accounts plus existing human/root account aging.
    set_kv "PASS_MAX_DAYS" "$MAX_DAYS" /etc/login.defs " "
    set_kv "PASS_MIN_DAYS" "$MIN_DAYS" /etc/login.defs " "
    set_kv "PASS_WARN_AGE" "$WARN_DAYS" /etc/login.defs " "
    set_kv "FAILLOG_ENAB" "yes" /etc/login.defs " "
    set_kv "LOG_UNKFAIL_ENAB" "yes" /etc/login.defs " "
    set_kv "LOG_OK_LOGINS" "yes" /etc/login.defs " "
    set_kv "LOGIN_RETRIES" "3" /etc/login.defs " "
    set_kv "LOGIN_TIMEOUT" "60" /etc/login.defs " "
    set_kv "USERGROUPS_ENAB" "yes" /etc/login.defs " "
    useradd -D -f 30 2>/dev/null || true
    for u in $(awk -F: '(($3>=1000 && $3<65534) || $3==0) {print $1}' /etc/passwd); do
      ext_unexpire "$u" "$MAX_DAYS" || true
      chage -m "$MIN_DAYS" -M "$MAX_DAYS" -W "$WARN_DAYS" "$u" 2>/dev/null || true
      [ "$u" != "root" ] && chage -I 30 "$u" 2>/dev/null || true
    done

    # Exact per-user exceptions/requirements from a README.
    apply_age_specs "$USER_MAX_AGE_SPECS" -M "maximum password age"
    apply_age_specs "$USER_MIN_AGE_SPECS" -m "minimum password age"
    apply_age_specs "$USER_WARN_AGE_SPECS" -W "password warning age"
    apply_expiry_specs

    # "Must change password at next login" is a recurring standalone scorer item.
    for u in $FORCE_CHANGE_USERS; do
      if id "$u" >/dev/null 2>&1; then
        chage -d 0 "$u" 2>/dev/null || passwd -e "$u" >/dev/null 2>&1 || true
        # Last-change field 0 is the direct verification used by chage.
        if [ "$(getent shadow "$u" 2>/dev/null | cut -d: -f3)" = "0" ]; then log "Forced $u to change password at next login"; else warn "Could not verify forced password change for $u"; fi
      else warn "Force-change user does not exist: $u"; fi
    done

    for u in $AUTHORIZED_USERS $ADMIN_USERS; do
      [ -n "$u" ] && id "$u" >/dev/null 2>&1 && chage -l "$u" 2>/dev/null | sed "s/^/    $u: /" >> "$LOG" || true
    done
  fi
}

# ---------------------------------------------------------------------
# 3. PAM, PASSWORD QUALITY, HISTORY, FAILLOCK & SU RESTRICTION
# ---------------------------------------------------------------------
sec_pam() {
  echo -e "\n${Y}=== Module 3: PAM Password Quality, History, Lockout & su ===${N}"
  if ask "Configure PAM password length/history/null-password protection and account lockout?"; then
    $APT install libpam-pwquality libpam-modules libpam-runtime >/dev/null 2>&1 || warn "Could not install all PAM quality/runtime packages"

    cp -p /etc/pam.d/common-auth /etc/pam.d/common-auth.cpbak 2>/dev/null || true
    cp -p /etc/pam.d/common-account /etc/pam.d/common-account.cpbak 2>/dev/null || true
    cp -p /etc/pam.d/common-password /etc/pam.d/common-password.cpbak 2>/dev/null || true

    set_kv "PASS_MAX_DAYS" "$MAX_DAYS" /etc/login.defs " "
    set_kv "PASS_MIN_DAYS" "$MIN_DAYS" /etc/login.defs " "
    set_kv "PASS_WARN_AGE" "$WARN_DAYS" /etc/login.defs " "
    set_kv "UMASK" "027" /etc/login.defs " "

    mkdir -p /etc/security
    touch /etc/security/pwquality.conf /etc/security/opasswd
    chmod 600 /etc/security/opasswd
    for kv in "minlen=$MIN_LEN" "difok=3" "dcredit=-1" "ucredit=-1" "lcredit=-1" "ocredit=-1" "retry=3" "maxrepeat=3" "usercheck=1" "dictcheck=1"; do
      local k="${kv%%=*}" v="${kv##*=}"
      set_kv "$k" "$v" /etc/security/pwquality.conf " = "
    done
    grep -qE '^[[:space:]]*enforce_for_root([[:space:]]|$)' /etc/security/pwquality.conf || echo 'enforce_for_root' >> /etc/security/pwquality.conf

    # First write the scorer-compatible password line/nullok state.
    ensure_common_password_policy || warn "Could not verify common-password minlen/history policy"

    # Enable the exact three faillock profiles used by the Mint 21 training answer key. --force is
    # deliberate: pam-auth-update otherwise refuses to manage files that already contain local edits.
    if [ "$ENABLE_FAILLOCK" = "yes" ]; then
      if configure_faillock_exact; then
        log "Configured and verified pam_faillock preauth/authfail/authsucc profiles"
      else
        warn "pam_faillock could not be fully enabled; account-lockout scorer may remain unresolved"
      fi
    fi

    # pam-auth-update can regenerate common PAM files, so reapply and verify scorer-sensitive settings afterward.
    ensure_common_password_policy || warn "Final PAM password-policy verification failed"
    if grep -RqsE 'pam_unix\.so.*(^|[[:space:]])nullok(_secure)?([[:space:]]|$)' /etc/pam.d/common-auth /etc/pam.d/common-password 2>/dev/null; then
      warn "nullok/nullok_secure still present after PAM configuration"
    else
      log "Verified null passwords do not authenticate through pam_unix nullok"
    fi

    # su restriction is useful but separate from the scored PAM password/lockout controls.
    if [ -f /etc/pam.d/su ]; then
      cp -p /etc/pam.d/su /etc/pam.d/su.cpbak
      local wheel_grp="sudo"
      getent group sudo >/dev/null || wheel_grp="admin"
      if ! grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su; then
        sed -i -E "/^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so/a auth required pam_wheel.so use_uid group=${wheel_grp}" /etc/pam.d/su
      fi
      grep -q 'pam_wheel.so' /etc/pam.d/su || { warn "su restriction edit failed; restoring"; cp -p /etc/pam.d/su.cpbak /etc/pam.d/su; }
    fi
  fi
}

# ---------------------------------------------------------------------
# 4. SUDOERS & PRIVILEGE ELEVATION HARDENING
# ---------------------------------------------------------------------
sec_sudoers() {
  echo -e "\n${Y}=== Module 4: Sudoers & Privilege Delegation Hardening ===${N}"
  if ask "Audit sudoers for NOPASSWD/!authenticate and unauthorized direct ALL grants?"; then
    clean_sudo_file() {
      local sf="$1" tmp mode line new entity clean_entity re_only_defaults='^Defaults([:@!>][^[:space:]]*)?$'
      [ -f "$sf" ] || return 0
      mode=$(stat -c '%a' "$sf" 2>/dev/null || echo 440)
      tmp=$(mktemp)
      while IFS= read -r line || [ -n "$line" ]; do
        new="$line"
        if [[ ! "$line" =~ ^[[:space:]]*# ]] && [ -n "${line//[[:space:]]/}" ]; then
          new=$(printf '%s\n' "$new" | sed -E 's/NOPASSWD:[[:space:]]*//g; s/!authenticate[[:space:]]*,?[[:space:]]*//g; s/([^!])\bpwfeedback\b[[:space:]]*,?[[:space:]]*/\1/g')
          if [ "$new" != "$line" ] && [[ "$new" =~ ^[[:space:]]*Defaults ]]; then
            # Removing the last option must not leave "Defaults" or a trailing comma behind.
            new=$(printf '%s\n' "$new" | sed -E 's/[[:space:],]+$//')
            [[ "${new#"${new%%[![:space:]]*}"}" =~ $re_only_defaults ]] && new="# CP-REVIEW removed insecure sudo default: $line"
          fi
          if [[ "$new" =~ ALL[[:space:]]*=[[:space:]]*\(?ALL.*\)?[[:space:]]*ALL ]]; then
            entity=$(printf '%s\n' "$new" | awk '{print $1}')
            clean_entity="${entity#%}"
            if [ "$clean_entity" != "root" ] && [ "$clean_entity" != "sudo" ] && [ "$clean_entity" != "admin" ] && ! inlist "$clean_entity" "$ADMIN_USERS"; then
              warn "Commenting unauthorized direct sudo ALL grant in $sf: $new"
              new="# CP-REVIEW unauthorized sudo grant: $new"
            fi
          fi
        fi
        printf '%s\n' "$new" >> "$tmp"
      done < "$sf"
      chmod "$mode" "$tmp" 2>/dev/null || true
      if visudo -cf "$tmp" >/dev/null 2>&1; then
        cp -p "$sf" "${sf}.cpbak"
        cat "$tmp" > "$sf"
        chmod "$mode" "$sf" 2>/dev/null || true
      else
        warn "visudo rejected proposed changes for $sf; leaving original untouched"
      fi
      rm -f "$tmp"
    }

    clean_sudo_file /etc/sudoers
    for dropin in /etc/sudoers.d/*; do [ -f "$dropin" ] && clean_sudo_file "$dropin"; done

    cat > /etc/sudoers.d/99-cp-hardening <<'EOF'
Defaults env_reset
Defaults use_pty
Defaults timestamp_timeout=5
Defaults !pwfeedback
Defaults logfile="/var/log/sudo.log"
EOF
    chmod 440 /etc/sudoers.d/99-cp-hardening
    if visudo -c >/dev/null 2>&1; then
      log "Validated sudoers and enabled env_reset/use_pty/timeout=5/!pwfeedback/logfile"
    else
      warn "Global sudoers validation failed; removing cp drop-in"
      rm -f /etc/sudoers.d/99-cp-hardening
    fi
  fi
}

# ---------------------------------------------------------------------
# 5. SYSCTL KERNEL, NETWORK & LOCAL PRIVILEGE HARDENING
# ---------------------------------------------------------------------
sec_sysctl() {
  echo -e "\n${Y}=== Module 5: Kernel / Network Security Parameters ===${N}"
  if ask "Apply conservative workstation sysctl hardening?"; then
    cat > /etc/sysctl.d/99-cp-hardening.conf <<'EOF'
# Routing/redirect/source-route protections
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_max_syn_backlog = 2048

# IPv6 redirects/source routes. IPv6 itself remains enabled.
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Local hardening
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.sysrq = 0
kernel.core_uses_pid = 1
kernel.perf_event_paranoid = 3
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
vm.mmap_min_addr = 65536
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF
    sysctl --system >/dev/null 2>&1 || warn "Some sysctl keys were unsupported; supported keys were still applied"
    log "Applied network and kernel hardening sysctls"
  fi
}

# ---------------------------------------------------------------------
# 6. FILE PERMISSIONS, SPECIAL BITS, OWNERSHIP & IMMUTABLE ATTRIBUTES
# ---------------------------------------------------------------------
sec_perms() {
  echo -e "\n${Y}=== Module 6: File Permissions & Filesystem Audit ===${N}"
  if ask "Secure critical file permissions and audit risky ownership/special bits?"; then
    chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
    chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true
    chown root:root /etc/passwd /etc/group 2>/dev/null || true
    chmod 644 /etc/passwd /etc/group 2>/dev/null || true
    [ -f /etc/passwd- ] && { chown root:root /etc/passwd-; chmod 600 /etc/passwd-; }
    [ -f /etc/group- ] && { chown root:root /etc/group-; chmod 600 /etc/group-; }
    [ -f /etc/shadow- ] && { chown root:shadow /etc/shadow-; chmod 640 /etc/shadow-; }
    [ -f /etc/gshadow- ] && { chown root:shadow /etc/gshadow-; chmod 640 /etc/gshadow-; }
    chmod 440 /etc/sudoers 2>/dev/null || true
    # Apply file permissions only to drop-in files so directories stay traversable.
    if [ -d /etc/sudoers.d ]; then
      find /etc/sudoers.d -maxdepth 1 -type f -exec chown root:root {} + -exec chmod 440 {} + 2>/dev/null || true
    fi
    [ -f /etc/crontab ] && { chown root:root /etc/crontab; chmod 600 /etc/crontab; }
    [ -f /etc/ssh/sshd_config ] && { chown root:root /etc/ssh/sshd_config; chmod 600 /etc/ssh/sshd_config; }
    [ -f /boot/grub/grub.cfg ] && { chown root:root /boot/grub/grub.cfg; chmod 600 /boot/grub/grub.cfg; }
    [ -d /root ] && chmod 700 /root
    [ -d /tmp ] && chmod 1777 /tmp
    [ -d /var/tmp ] && chmod 1777 /var/tmp
    for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do [ -d "$d" ] && { chown root:root "$d"; chmod 700 "$d"; }; done
    for h in /home/*; do [ -d "$h" ] && chmod 750 "$h"; done

    # Malicious immutable attributes can prevent remediation. Review critical files and offer removal.
    if command -v lsattr >/dev/null 2>&1; then
      for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/hosts /etc/ssh/sshd_config; do
        [ -e "$f" ] || continue
        attrs=$(lsattr -d "$f" 2>/dev/null | awk '{print $1}')
        if [[ "$attrs" == *i* ]]; then
          finding "Immutable attribute set on critical file $f ($attrs)"
          if ask_dangerous "Remove immutable attribute from '$f'?" auto; then chattr -i "$f" 2>/dev/null && log "Removed immutable flag from $f"; fi
        fi
      done
    fi

    # High-confidence planted SUID escalation paths: these programs should not normally be SUID on Mint.
    for badsuid in /usr/bin/find /usr/bin/vim /usr/bin/vim.basic /usr/bin/nano /usr/bin/bash /usr/bin/dash /usr/bin/python /usr/bin/python3 /usr/bin/perl /usr/bin/awk /usr/bin/gawk /usr/bin/less; do
      if [ -f "$badsuid" ] && [ -u "$badsuid" ]; then
        warn "Dangerous SUID bit found on $badsuid"
        if ask "Remove SUID bit from '$badsuid'?" "Y"; then chmod u-s "$badsuid" && log "Removed dangerous SUID bit: $badsuid"; fi
      fi
    done

    # Audit rather than blindly modify arbitrary files.
    echo "--- World-writable files ---" >> "$LOG"
    find / -xdev -type f -perm -0002 -not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' -not -path '/run/*' 2>/dev/null >> "$LOG" || true
    echo "--- World-writable dirs without sticky bit ---" >> "$LOG"
    find / -xdev -type d -perm -0002 ! -perm -1000 -not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' -not -path '/run/*' 2>/dev/null >> "$LOG" || true
    echo "--- SUID/SGID files ---" >> "$LOG"
    find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null >> "$LOG" || true
    echo "--- Unowned/ungrouped files ---" >> "$LOG"
    find / -xdev \( -nouser -o -nogroup \) -ls 2>/dev/null >> "$LOG" || true
    if command -v getcap >/dev/null 2>&1; then echo "--- File capabilities ---" >> "$LOG"; getcap -r / 2>/dev/null >> "$LOG" || true; fi
    apply_permission_specs
    local banner_msg="Authorized uses only. All activity may be monitored and reported."
    printf '%s\n' "$banner_msg" > /etc/issue
    printf '%s\n' "$banner_msg" > /etc/issue.net
    chown root:root /etc/issue /etc/issue.net 2>/dev/null || true
    chmod 644 /etc/issue /etc/issue.net 2>/dev/null || true
    if mountpoint -q /dev/shm 2>/dev/null; then
      mount -o remount,nodev,nosuid,noexec /dev/shm 2>/dev/null || true
      grep -qE '^[[:space:]]*tmpfs[[:space:]]+/dev/shm[[:space:]]' /etc/fstab || echo 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' >> /etc/fstab
    fi
    cat > /etc/profile.d/99-cp-security.sh <<'EOF'
umask 027
TMOUT=900
readonly TMOUT
export TMOUT
EOF
    chmod 644 /etc/profile.d/99-cp-security.sh
    log "Secured critical permissions, banners, /dev/shm, TMOUT/umask, and filesystem risk reports"
  fi
}

# ---------------------------------------------------------------------
# 7. SSH SERVER HARDENING & AUTHORIZED KEYS AUDIT
# ---------------------------------------------------------------------
sec_ssh() {
  echo -e "\n${Y}=== Module 7: SSH Server Hardening & Key Audit ===${N}"
  if [ "$SSH_REQUIRED" != "yes" ]; then
    if systemctl list-unit-files 2>/dev/null | grep -qE '^ssh(d)?\.(service|socket)'; then
      if ask "SSH is not required. Disable SSH service AND socket activation?" "Y"; then
        systemctl disable --now ssh.service ssh.socket sshd.service 2>/dev/null || true
        log "Disabled SSH service/socket because README says SSH is not required"
      fi
    fi
    return 0
  fi

  # Required SSH may be missing; install it only when README explicitly requires it.
  if ! command -v sshd >/dev/null 2>&1; then
    $APT install openssh-server >/dev/null 2>&1 || { warn "SSH required but openssh-server could not be installed"; return 0; }
  fi
  [ -f /etc/ssh/sshd_config ] || { warn "SSH required but sshd_config is missing"; return 0; }

  if ask "Harden required SSH according to README inputs and audit authorized_keys?"; then
    local ak tmp line
    find /home /root -path '*/.ssh/authorized_keys' -type f 2>/dev/null | while IFS= read -r ak; do
      warn "Review SSH authorized key file: $ak"
      ssh-keygen -lf "$ak" 2>/dev/null | sed 's/^/    /' || true
      if ask_dangerous "Delete '$ak' only if the README/evidence says these keys are unauthorized?"; then rm -f "$ak" && log "Removed unauthorized SSH key file $ak"; fi
    done

    cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.cpbak
    mkdir -p /etc/ssh/sshd_config.d /run/sshd
    tmp=/etc/ssh/sshd_config.d/00-cyberpatriot-hardening.conf
    : > "$tmp"
    printf 'Port %s\n' "$SSH_PORT" >> "$tmp"
    [ "$SSH_ROOT_LOGIN_POLICY" = "no" ] && printf 'PermitRootLogin no\n' >> "$tmp"
    printf 'PermitEmptyPasswords no\nX11Forwarding no\nAllowTcpForwarding no\nAllowAgentForwarding no\nPermitTunnel no\nGatewayPorts no\nGSSAPIAuthentication no\nKerberosAuthentication no\nUsePAM yes\nPrintLastLog yes\nBanner /etc/issue.net\nMaxAuthTries 4\nHostbasedAuthentication no\nIgnoreRhosts yes\nIgnoreUserKnownHosts yes\nPermitUserEnvironment no\nLoginGraceTime 60\nClientAliveInterval 300\nClientAliveCountMax 3\nLogLevel VERBOSE\n' >> "$tmp"
    case "$SSH_PASSWORD_AUTH_POLICY" in yes|YES) echo 'PasswordAuthentication yes' >> "$tmp";; no|NO) echo 'PasswordAuthentication no' >> "$tmp";; esac
    [ -n "$SSH_ALLOW_USERS_SPEC" ] && printf 'AllowUsers %s\n' "$SSH_ALLOW_USERS_SPEC" >> "$tmp"
    [ -n "$SSH_ALLOW_GROUPS_SPEC" ] && printf 'AllowGroups %s\n' "$SSH_ALLOW_GROUPS_SPEC" >> "$tmp"
    chmod 644 "$tmp"

    # Some CyberPatriot scorers inspect the main file directly, so keep PermitRootLogin no explicit there too.
    if [ "$SSH_ROOT_LOGIN_POLICY" = "no" ]; then
      ext_sshd_main_set /etc/ssh/sshd_config "PermitRootLogin no" || true
    fi

    if sshd -t >/dev/null 2>&1; then
      systemctl enable --now ssh.service >/dev/null 2>&1 || systemctl enable --now sshd.service >/dev/null 2>&1 || true
      systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart sshd.service >/dev/null 2>&1 || true
      if [ "$SSH_ROOT_LOGIN_POLICY" = "no" ]; then
        sshd -T 2>/dev/null | grep -Eq '^permitrootlogin no$' && log "Verified SSH root login disabled" || warn "Effective SSH PermitRootLogin is not no"
      fi
      log "Required SSH validated and running on configured port $SSH_PORT"
    else
      warn "sshd -t failed; restoring SSH configuration"
      rm -f "$tmp"
      cp -p /etc/ssh/sshd_config.cpbak /etc/ssh/sshd_config
      systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || true
    fi
  fi
}

# ---------------------------------------------------------------------
# 8. PROHIBITED SOFTWARE & SERVICE PURGING (WITH FAMILY MAP & DEPENDENCY GUARD)
# ---------------------------------------------------------------------
sec_remove() {
  echo -e "\n${Y}=== Module 8: Prohibited Software & Unauthorized Services ===${N}"
  if ask "Audit/remove prohibited software and unneeded server packages?"; then
    apt-get update -qq >/dev/null 2>&1 || warn "apt-get update failed; continuing with installed-package audit"

    if [ "${MAINTENANCE_TOOLS_POLICY:-unspecified}" = "prohibited" ]; then
      for pkg in puppet puppet-agent chef chef-client salt-minion landscape-client cfengine3 wazuh-agent osquery nagios-nrpe-server zabbix-agent zabbix-agent2; do
        if installed_pkg "$pkg"; then
          warn "Centralized maintenance/polling agent prohibited by README policy: $pkg"
          if ask_dangerous "Purge prohibited management/polling package '$pkg'?" auto; then $APT purge "$pkg" >/dev/null 2>&1 && log "Removed prohibited maintenance/polling package $pkg"; fi
        fi
      done
    fi

    is_prohibited_pkg() {
      local p="$1" pat
      for pat in $PROHIBITED_PKGS; do
        # Intentional shell-pattern comparison: entries such as steam* match installed package names.
        if [[ "$p" == $pat ]]; then return 0; fi
      done
      return 1
    }

    purge_one() {
      local inst_p="$1" dep
      [ -n "$inst_p" ] || return 0
      if is_kept_family "$inst_p"; then log "Kept required package: $inst_p"; return 0; fi
      if ! dpkg-query -W -f='${db:Status-Abbrev}' "$inst_p" 2>/dev/null | grep -q '^ii'; then return 0; fi
      if dep=$(cp_purge_blocker "$inst_p"); then warn "Skipping purge of $inst_p; simulation would remove protected package $dep"; return 0; fi
      if inlist "$inst_p" "$EXTRA_PROHIBITED" || is_prohibited_pkg "$inst_p"; then
        $APT purge "$inst_p" >/dev/null 2>&1 && log "Purged prohibited package: $inst_p"
      else
        warn "Installed server/service package not marked required: $inst_p"
        if ask_dangerous "Purge unneeded service package '$inst_p' (not marked required in Step 0)?" auto; then
          $APT purge "$inst_p" >/dev/null 2>&1 && log "Purged unneeded service package: $inst_p"
        fi
      fi
    }

    # Expand installed package names first; avoid treating apt wildcard metadata as installed.
    declare -A seen=()
    for pat in $PROHIBITED_PKGS $BAD_SERVICE_PKGS; do
      while IFS= read -r p; do
        [ -n "$p" ] || continue
        [[ -n "${seen[$p]:-}" ]] && continue
        seen[$p]=1
        purge_one "$p"
      done < <(dpkg-query -W -f='${Package}\t${db:Status-Abbrev}\n' "$pat" 2>/dev/null | awk '$2 ~ /^ii/ {print $1}')
    done


    # Check non-APT app ecosystems too. Removal always requires explicit approval.
    if command -v flatpak >/dev/null 2>&1; then
      while IFS='|' read -r app name; do
        [ -n "$app" ] || continue
        if echo "$app $name" | grep -Eqi 'transmission|qbittorrent|deluge|frostwire|teamviewer|anydesk|x11vnc|vnc|nmap|wireshark|hydra|ophcrack|aircrack|metasploit|steam'; then
          warn "Potentially prohibited Flatpak: $app ($name)"
          if ! is_kept_family "$app" && ! is_kept_family "${name,,}" && ask_dangerous "Uninstall Flatpak '$app'?" auto; then flatpak uninstall -y "$app" >/dev/null 2>&1 && log "Removed prohibited Flatpak $app"; fi
        fi
      done < <(flatpak list --app --columns=application,name 2>/dev/null | awk -F'\t' '{print $1 "|" $2}')
    fi
    if command -v snap >/dev/null 2>&1; then
      snap list 2>/dev/null | awk 'NR>1 {print $1}' | while read -r app; do
        if echo "$app" | grep -Eqi 'transmission|qbittorrent|deluge|teamviewer|anydesk|vnc|nmap|wireshark|hydra|ophcrack|aircrack|metasploit|steam'; then
          warn "Potentially prohibited Snap: $app"
          if ! is_kept_family "$app" && ask_dangerous "Remove Snap '$app'?" auto; then snap remove "$app" >/dev/null 2>&1 && log "Removed prohibited Snap $app"; fi
        fi
      done
    fi
  fi
}

# ---------------------------------------------------------------------
# 9. BACKDOOR, CRON & SYSTEMD PERSISTENCE SWEEP
# ---------------------------------------------------------------------
sec_backdoor() {
  echo -e "\n${Y}=== Module 9: Persistence & Backdoor Audit ===${N}"
  if ask "Audit suspicious listeners, cron jobs, and systemd persistence?"; then
    if command -v lsof >/dev/null 2>&1; then
      lsof -i -n -P 2>/dev/null | grep LISTEN | grep -E 'perl|python|ruby|php|nc|ncat|netcat|socat' | while read -r line; do
        warn "Review suspicious listener: $line"
      done
    fi

    for cronfile in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
      [ -f "$cronfile" ] || continue
      if check_suspicious_file "$cronfile"; then
        warn "Suspicious persistence pattern in $cronfile"
        grep -nE 'nc|ncat|netcat|socat|/dev/(tcp|udp)|base64|curl|wget|python|perl|ruby|php|/tmp|/dev/shm|/var/tmp' "$cronfile" 2>/dev/null | sed 's/^/    /' || true
        if ask_dangerous "Remove suspicious lines from '$cronfile'? Review them above first."; then
          cp -p "$cronfile" "${cronfile}.cpbak"
          clean_suspicious_file "$cronfile" && log "Cleaned suspicious cron entries in $cronfile"
        fi
      fi
    done

    find /etc/systemd/system /root/.config/systemd/user /home/*/.config/systemd/user -type f \( -name '*.service' -o -name '*.timer' \) 2>/dev/null | while read -r unitfile; do
      [ -f "$unitfile" ] || continue
      if check_suspicious_file "$unitfile"; then
        warn "Suspicious systemd unit: $unitfile"
        sed -n '1,120p' "$unitfile" | sed 's/^/    /'
        if ask_dangerous "Disable and remove suspicious unit '$unitfile'?"; then
          local uname
          uname=$(basename "$unitfile")
          systemctl disable --now "$uname" 2>/dev/null || true
          cp -p "$unitfile" "${unitfile}.cpbak" 2>/dev/null || true
          rm -f "$unitfile"
          systemctl daemon-reload
          log "Removed suspicious systemd unit $unitfile"
        fi
      fi
    done

    [ -f /etc/rc.local ] && { echo '--- /etc/rc.local (review) ---'; sed -n '1,160p' /etc/rc.local; }
    [ -f /etc/ld.so.preload ] && { warn '/etc/ld.so.preload exists; review before changing:'; cat /etc/ld.so.preload; }
    rm -f /etc/hosts.equiv /root/.rhosts /root/.shosts /root/.netrc /home/*/.rhosts /home/*/.shosts /home/*/.netrc 2>/dev/null || true
    for f in /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny; do [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }; done
    log "Completed persistence audit and removed insecure .rhosts/.shosts/.netrc trust files"
  fi
}

# ---------------------------------------------------------------------
# 10. REFINED FILE DELETION SCOPE
# ---------------------------------------------------------------------
sec_files() {
  echo -e "\n${Y}=== Module 10: Prohibited Media & Archive Review ===${N}"
  if ask "Scan user locations for media, archives, installers, and torrents?"; then
    local report="$REPORT_DIR/cp-prohibited-files.txt" ext f
    : > "$report"

    # README-declared prohibited extensions are authoritative. Remove only those automatically after confirmation.
    if [ -n "$PROHIBITED_MEDIA_EXTS" ]; then
      echo "README-declared prohibited media extensions: $PROHIBITED_MEDIA_EXTS"
      for ext in $PROHIBITED_MEDIA_EXTS; do
        ext="${ext#.}"
        [ -n "$ext" ] || continue
        while IFS= read -r f; do
          [ -f "$f" ] || continue
          if protected_path "$f"; then
            finding "Protected path skipped during prohibited-media deletion: $f"
            continue
          fi
          if ask "Delete README-prohibited file '$f'?" "Y"; then
            rm -f -- "$f" && log "Deleted README-prohibited .$ext file: $f"
          fi
        done < <(find /home /root /tmp /var/tmp -xdev -type f -iname "*.$ext" \
          -not -name 'Forensics*' -not -name 'README*' \
          -not -ipath '*/CyberPatriot*/*' -not -ipath '*/CyberPatriot*' \
          -not -path '*/.cache/*' -not -path '*/.local/share/Trash/*' 2>/dev/null | sort -u)
      done
    fi

    find /home /root /tmp /var/tmp -xdev -type f \( \
      -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4a' -o -iname '*.flac' -o -iname '*.wav' -o -iname '*.ogg' -o \
      -iname '*.avi' -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.wmv' -o -iname '*.flv' -o -iname '*.torrent' -o \
      -iname '*.zip' -o -iname '*.rar' -o -iname '*.7z' -o -iname '*.tar' -o -iname '*.gz' -o -iname '*.tgz' -o \
      -iname '*.bz2' -o -iname '*.xz' -o -iname '*.deb' -o -iname '*.rpm' -o -iname '*.exe' -o -iname '*.msi' -o \
      -iname '*.run' -o -iname '*.AppImage' \) \
      -not -name 'Forensics*' -not -name 'README*' \
      -not -ipath '*/CyberPatriot*/*' -not -ipath '*/CyberPatriot*' \
      -not -path '*/.cache/*' -not -path '*/.local/share/Trash/*' \
      2>/dev/null | sort -u > "$report"
    if [ -s "$report" ]; then
      warn "Potentially prohibited files found (review list):"
      cat "$report" | sed 's/^/    /'
      if ask_dangerous "Interactively review these files for deletion?"; then
        while IFS= read -r f; do
          [ -f "$f" ] || continue
          if protected_path "$f"; then finding "Protected path skipped: $f"; continue; fi
          if ask "Delete '$f'?" "N"; then rm -f -- "$f" && log "Deleted prohibited file: $f"; fi
        done < "$report"
      fi
    else
      log "No matching media/archive/installer files found in user/temp locations"
    fi
    apply_exact_delete_paths
    echo "Report saved at $report"
  fi
}

# ---------------------------------------------------------------------
# 11. APT SOURCES, HOSTS, RESOLV.CONF & UFW HARDENING
# ---------------------------------------------------------------------
sec_network() {
  echo -e "\n${Y}=== Module 11: Repository Audit & UFW Firewall ===${N}"
  if ask "Audit APT repositories and enforce README UFW requirements?"; then
    echo '--- Enabled APT repositories (review) ---'
    grep -RhsE '^[[:space:]]*(deb |URIs:|Enabled:)' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null | sed 's/^/    /' || true

    if [ "$FIREWALL_REQUIRED" = "yes" ]; then
      if ensure_ufw_active; then log "Verified UFW active with README allow/deny rules"; else warn "UFW could not be verified active"; fi

      # Existing rules can be business-critical. Only prune when the competitor explicitly requests it.
      if [ "${UFW_PRUNE_EXISTING:-no}" = "yes" ]; then
        mapfile -t rules < <(ufw status numbered 2>/dev/null | sed -nE 's/^\[[[:space:]]*([0-9]+)\][[:space:]]+([^[:space:]]+).*/\1|\2/p' | sort -t'|' -k1,1nr)
        for entry in "${rules[@]}"; do
          local rnum="${entry%%|*}" rport="${entry#*|}" keep="no" p
          for p in $UFW_ALLOW $UFW_DENY; do [[ "$rport" == "$p"* || "$rport" == "$p" ]] && keep="yes"; done
          [ "$keep" = "no" ] && echo y | ufw delete "$rnum" >/dev/null 2>&1 || true
        done
        ensure_ufw_active || true
      fi
    else
      finding "README input says UFW is not required; firewall left unchanged"
    fi
  fi
}

# ---------------------------------------------------------------------
# 12. UBUNTU DESKTOP / LOGIN SCREEN (GDM + LightDM) / REMOVABLE MEDIA HARDENING
# ---------------------------------------------------------------------
sec_desktop() {
  echo -e "\n${Y}=== Module 12: Ubuntu Login Screen (GDM/LightDM), Screen Lock & Removable Media ===${N}"
  if ask "Harden the login screen (no automatic/guest login, no XDMCP), screen lock and removable media for all users?" "Y"; then
    local gconf="" gf line
    for gf in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf /etc/gdm/custom.conf; do
      [ -f "$gf" ] && { gconf="$gf"; break; }
    done
    if [ -n "$gconf" ]; then
      cp -p "$gconf" "$gconf.cpbak" 2>/dev/null || true
      set_ini "daemon" "AutomaticLoginEnable" "false" "$gconf"
      set_ini "daemon" "TimedLoginEnable" "false" "$gconf"
      set_ini "security" "DisallowTCP" "true" "$gconf"
      set_ini "xdmcp" "Enable" "false" "$gconf"
      chmod 644 "$gconf" 2>/dev/null || true
      log "Hardened GDM ($gconf): automatic/timed login off, TCP off, XDMCP off"
      grep -nE '^[[:space:]]*(AutomaticLogin|TimedLogin)[[:space:]]*=[[:space:]]*[^[:space:]]+' "$gconf" 2>/dev/null | while read -r line; do finding "GDM still names a login user (now disabled): $line"; done
    elif installed_pkg gdm3; then
      finding "gdm3 is installed but no custom.conf/daemon.conf was found; verify automatic login is off in Settings > Users"
    fi

    if [ -d /etc/lightdm ] || installed_pkg lightdm; then
      mkdir -p /etc/lightdm/lightdm.conf.d
      cat > /etc/lightdm/lightdm.conf.d/50-cp-hardening.conf <<'EOF'
[Seat:*]
allow-guest=false
autologin-user=
autologin-guest=false
greeter-hide-users=true
greeter-show-manual-login=true
EOF
      chmod 644 /etc/lightdm/lightdm.conf.d/50-cp-hardening.conf
      log "Hardened LightDM guest/autologin/user-list settings"
      grep -RniE 'allow-guest[[:space:]]*=[[:space:]]*true|autologin-user[[:space:]]*=[[:space:]]*[^[:space:]]+|greeter-hide-users[[:space:]]*=[[:space:]]*false' \
        /etc/lightdm /etc/xdg/lightdm /usr/share/lightdm/lightdm.conf.d 2>/dev/null | while read -r line; do finding "Potential LightDM override: $line"; done
    fi

    if command -v dconf >/dev/null 2>&1 || [ -d /etc/dconf ]; then
      mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
      chmod 755 /etc/dconf /etc/dconf/profile /etc/dconf/db /etc/dconf/db/local.d /etc/dconf/db/local.d/locks 2>/dev/null || true
      if [ ! -f /etc/dconf/profile/user ]; then
        printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
      else
        grep -qxF 'user-db:user' /etc/dconf/profile/user || sed -i '1i user-db:user' /etc/dconf/profile/user
        grep -qxF 'system-db:local' /etc/dconf/profile/user || echo 'system-db:local' >> /etc/dconf/profile/user
      fi
      # GNOME (Ubuntu default) and Cinnamon keys; keys for desktops that are not installed are ignored.
      cat > /etc/dconf/db/local.d/00-cp-desktop-security <<'EOF'
[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/gnome/desktop/media-handling]
autorun-never=true
automount=false
automount-open=false

[org/cinnamon/desktop/session]
idle-delay=uint32 300

[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/cinnamon/desktop/media-handling]
autorun-never=true
automount=false
automount-open=false
EOF
      cat > /etc/dconf/db/local.d/locks/00-cp-desktop-security <<'EOF'
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/media-handling/autorun-never
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
/org/cinnamon/desktop/session/idle-delay
/org/cinnamon/desktop/screensaver/lock-enabled
/org/cinnamon/desktop/screensaver/lock-delay
/org/cinnamon/desktop/media-handling/autorun-never
/org/cinnamon/desktop/media-handling/automount
/org/cinnamon/desktop/media-handling/automount-open
EOF
      chmod 644 /etc/dconf/profile/user /etc/dconf/db/local.d/00-cp-desktop-security /etc/dconf/db/local.d/locks/00-cp-desktop-security 2>/dev/null || true
      # Login screen: hide the user list, but only when the GDM dconf profile already exists.
      if [ -f /etc/dconf/profile/gdm ] || [ -f /usr/share/dconf/profile/gdm ]; then
        mkdir -p /etc/dconf/db/gdm.d
        chmod 755 /etc/dconf/db/gdm.d 2>/dev/null || true
        printf '[org/gnome/login-screen]\ndisable-user-list=true\n' > /etc/dconf/db/gdm.d/00-cp-login-screen
        chmod 644 /etc/dconf/db/gdm.d/00-cp-login-screen 2>/dev/null || true
      fi
      if (umask 022; dconf update) >/dev/null 2>&1; then
        chmod 644 /etc/dconf/db/local /etc/dconf/db/gdm 2>/dev/null || true
        log "Configured 5-minute screen lock, disabled removable-media autorun/automount (GNOME + Cinnamon keys)"
      else
        warn "dconf update failed; verify screen lock and removable-media settings manually"
      fi
    else
      finding "dconf not present; verify screen lock and removable-media settings manually"
    fi
    systemctl mask ctrl-alt-del.target >/dev/null 2>&1 || true
    log "Masked ctrl-alt-del.target"
  fi
}

# ---------------------------------------------------------------------
# 12. ROOTKIT & MALWARE SCANNERS (REPORT-ONLY)
# ---------------------------------------------------------------------
sec_scanner() {
  echo -e "\n${Y}=== Module 13: Rootkit & Malware Scanners ===${N}"
  if [ "${RUN_SCANNERS:-no}" = "yes" ] || ask "Run rootkit and malware scanners (can be slow and may install packages)?" "N"; then
    if [ "$SELF_TEST" = "yes" ]; then
      log "skipped: no network/changes in self-test"
      return 0
    fi

    local has_net="no"
    if ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1 || ping -c 1 -W 2 8.8.8.8 >/dev/null 2>&1; then
      has_net="yes"
    fi

    # rkhunter
    if ! command -v rkhunter >/dev/null 2>&1; then
      if [ "$has_net" = "yes" ]; then
        $APT install rkhunter >/dev/null 2>&1
      fi
    fi
    if command -v rkhunter >/dev/null 2>&1; then
      log "Running rkhunter scan (timeout 600s)..."
      timeout 600 nice -n 15 rkhunter --check --sk --nocolors >> "$LOG" 2>&1 || true
      log "rkhunter scan finished"
    else
      warn "rkhunter not installed; skipping scan"
    fi

    # chkrootkit
    if ! command -v chkrootkit >/dev/null 2>&1; then
      if [ "$has_net" = "yes" ]; then
        $APT install chkrootkit >/dev/null 2>&1
      fi
    fi
    if command -v chkrootkit >/dev/null 2>&1; then
      log "Running chkrootkit scan (timeout 600s)..."
      timeout 600 nice -n 15 chkrootkit >> "$LOG" 2>&1 || true
      log "chkrootkit scan finished"
    else
      warn "chkrootkit not installed; skipping scan"
    fi

    # clamscan
    if ! command -v clamscan >/dev/null 2>&1; then
      if [ "$has_net" = "yes" ]; then
        $APT install clamav >/dev/null 2>&1
      fi
    fi
    if [ "$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 0)" -lt 1600 ] 2>/dev/null; then
      warn "clamscan skipped: it needs about 1.5 GB of free memory and would freeze this VM"
    elif command -v clamscan >/dev/null 2>&1; then
      log "Running clamscan on /home /tmp /var/tmp (timeout 600s)..."
      timeout 600 nice -n 15 clamscan -ri /home /tmp /var/tmp >> "$LOG" 2>&1 || true
      log "clamscan scan finished"
    else
      warn "clamscan not installed; skipping scan"
    fi
  fi
}

# ---------------------------------------------------------------------
# 13. REQUIRED SERVICE HARDENING
# ---------------------------------------------------------------------
sec_services() {
  echo -e "\n${Y}=== Module 14: Required Service Hardening ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then
    log "skipped: no network/changes in self-test"
    return 0
  fi

  # First enforce the README's required/not-required service decisions. Disabling is safer than purging.
  disable_unit_if_present() {
    local unit="$1" reason="$2" base
    base="${unit%.service}"
    if is_kept_family "$base" || is_kept_family "$unit"; then
      log "Preserved required service $unit"
      return 0
    fi
    if systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -Fxq "$unit"; then
      systemctl disable --now "$unit" >/dev/null 2>&1 || true
      log "Disabled unrequired service $unit ($reason)"
    fi
  }

  resolve_service_units() {
    local name="$1" lower="${1,,}" candidate existing
    local -a candidates=()
    case "$lower" in
      ssh|sshd|openssh|openssh-server) candidates=(ssh.service sshd.service) ;;
      ftp|vsftp|vsftpd) candidates=(vsftpd.service 'vsftpd@*.service') ;;
      proftpd|proftpd-*) candidates=(proftpd.service) ;;
      pure-ftpd|pure-ftpd-*) candidates=(pure-ftpd.service) ;;
      apache|apache2) candidates=(apache2.service httpd.service) ;;
      http|web|webserver|web-server|www) candidates=(apache2.service httpd.service nginx.service lighttpd.service caddy.service) ;;
      nginx) candidates=(nginx.service) ;;
      lighttpd) candidates=(lighttpd.service) ;;
      caddy) candidates=(caddy.service) ;;
      squid|squid3) candidates=(squid.service squid3.service) ;;
      proxy) candidates=(squid.service squid3.service tinyproxy.service privoxy.service haproxy.service varnish.service) ;;
      pop3|imap|dovecot) candidates=(dovecot.service) ;;
      samba|smb|smbd) candidates=(smbd.service nmbd.service samba.service) ;;
      mysql|mysqld) candidates=(mysql.service mariadb.service) ;;
      mariadb) candidates=(mariadb.service mysql.service) ;;
      postgres|postgresql|postgresql-*|pgsql) candidates=(postgresql.service 'postgresql@*.service') ;;
      sql-server|mssql|mssqlserver) candidates=(mssql-server.service) ;;
      redis|redis-server) candidates=(redis-server.service 'redis@*.service') ;;
      mongo|mongodb|mongod) candidates=(mongod.service mongodb.service) ;;
      bind|bind9|dns|dns-server|named|domain-name-system) candidates=(bind9.service named.service dnsmasq.service unbound.service) ;;
      dnsmasq) candidates=(dnsmasq.service) ;;
      unbound) candidates=(unbound.service) ;;
      dhcp|dhcpd|dhcp-server) candidates=(isc-dhcp-server.service kea-dhcp4-server.service kea-dhcp6-server.service) ;;
      isc-dhcp-server) candidates=(isc-dhcp-server.service) ;;
      kea|kea-dhcp4-server|kea-dhcp6-server) candidates=(kea-dhcp4-server.service kea-dhcp6-server.service) ;;
      nfs|nfs-server|nfs-kernel-server|nfs-common) candidates=(nfs-server.service nfs-kernel-server.service) ;;
      rpc|rpcbind) candidates=(rpcbind.service) ;;
      snmp|snmpd) candidates=(snmpd.service) ;;
      cups|cups-daemon|printing|print-server) candidates=(cups.service cups-browsed.service) ;;
      tftp|tftpd|tftpd-hpa) candidates=(tftpd-hpa.service tftp.service) ;;
      avahi|mdns) candidates=(avahi-daemon.service) ;;
      bluetooth) candidates=(bluetooth.service) ;;
      docker) candidates=(docker.service docker.socket) ;;
      podman) candidates=(podman.service podman.socket) ;;
      containerd) candidates=(containerd.service) ;;
      xrdp) candidates=(xrdp.service xrdp-sesman.service) ;;
      vnc|vncserver|tigervnc) candidates=('vncserver@*.service' 'tigervncserver@*.service') ;;
      openvpn|vpn) candidates=(openvpn.service 'openvpn@*.service' 'openvpn-client@*.service' 'openvpn-server@*.service' 'wg-quick@*.service' strongswan.service ipsec.service tailscaled.service) ;;
      wireguard|wg-quick) candidates=('wg-quick@*.service') ;;
      tomcat|tomcat-*) candidates=(tomcat.service 'tomcat*.service' 'tomcat@*.service') ;;
      php-fpm|phpfpm) candidates=('php*-fpm.service') ;;
      rabbitmq|rabbitmq-server) candidates=(rabbitmq-server.service) ;;
      kafka) candidates=(kafka.service) ;;
      elasticsearch) candidates=(elasticsearch.service) ;;
      memcached) candidates=(memcached.service) ;;
      slapd|ldap) candidates=(slapd.service) ;;
      postfix|smtp) candidates=(postfix.service exim4.service sendmail.service) ;;
      mail) candidates=(postfix.service exim4.service sendmail.service dovecot.service) ;;
      rsync) candidates=(rsync.service 'rsync@*.service') ;;
      chrony|chronyd|ntp) candidates=(chrony.service chronyd.service ntp.service) ;;
      cockpit) candidates=(cockpit.socket cockpit.service) ;;
      *)
        if [[ "$name" == *.service || "$name" == *.socket ]]; then candidates=("$name"); else candidates=("$name.service" "$name.socket"); fi
        ;;
    esac

    # Resolve aliases against this image's actual unit files so Debian, Ubuntu,
    # Mint, and derivative-specific service names are all handled safely.
    while IFS= read -r existing; do
      for candidate in "${candidates[@]}"; do
        if [[ "$existing" == $candidate ]]; then
          printf '%s\n' "$existing"
          break
        fi
      done
    done < <({
      systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}'
      systemctl list-units --all --no-legend 2>/dev/null | awk '{print $1}'
    } | sort -u)
  }

  # Exact README service directives override generic hardening decisions.
  local required_units="" required_name protected_unit
  for required_name in $REQUIRED_SERVICES $KEEP_SERVICES; do
    while IFS= read -r protected_unit; do
      [ -n "$protected_unit" ] && required_units="$required_units $protected_unit"
    done < <(resolve_service_units "$required_name")
  done
  for svc in $DISABLE_SERVICES; do
    units=$(resolve_service_units "$svc")
    if [ -z "$units" ]; then
      log "README-disabled service already absent: $svc"
      continue
    fi
    while IFS= read -r unit; do
      [ -n "$unit" ] || continue
      if service_inlist "$svc" "$REQUIRED_SERVICES $KEEP_SERVICES" || service_inlist "$unit" "$required_units"; then
        warn "Service '$svc' resolves to '$unit', which appears in both REQUIRED and DISABLE lists; preserving it and requiring manual resolution."
        finding "README conflict: required and disabled service $svc ($unit)"
        continue
      fi
      systemctl disable --now "$unit" >/dev/null 2>&1 || true
      ! systemctl is-active --quiet "$unit" 2>/dev/null && log "Disabled README-specified service $unit" || warn "Service $unit is still active"
    done <<< "$units"
  done

  enable_required_services

  if [ "$REQ_APACHE" != "yes" ] && [ "$REQ_WEB" != "yes" ]; then disable_unit_if_present apache2.service "Apache not required"; fi
  if [ "$REQ_NGINX" != "yes" ]; then disable_unit_if_present nginx.service "Nginx not required"; fi
  if [ "$REQ_WEB" != "yes" ] && [ "$REQ_LIGHTTPD" != "yes" ]; then disable_unit_if_present lighttpd.service "Lighttpd not required"; fi
  if [ "$REQ_WEB" != "yes" ] && [ "$REQ_CADDY" != "yes" ]; then disable_unit_if_present caddy.service "Caddy not required"; fi
  if [ "$REQ_FTP" != "yes" ]; then
    for u in vsftpd.service proftpd.service pure-ftpd.service tftpd-hpa.service; do disable_unit_if_present "$u" "FTP/TFTP not required"; done
  fi
  if [ "$REQ_SAMBA" != "yes" ]; then
    for u in smbd.service nmbd.service samba.service; do disable_unit_if_present "$u" "Samba not required"; done
  fi
  if [ "$REQ_MYSQL" != "yes" ]; then
    for u in mysql.service mariadb.service; do disable_unit_if_present "$u" "MySQL/MariaDB service not required"; done
  fi
  if [ "$REQ_POSTGRESQL" != "yes" ]; then disable_unit_if_present postgresql.service "PostgreSQL service not required"; fi
  if [ "$REQ_DNS" != "yes" ]; then for u in bind9.service named.service; do disable_unit_if_present "$u" "DNS service not required"; done; fi
  if [ "$REQ_DHCP" != "yes" ]; then for u in isc-dhcp-server.service kea-dhcp4-server.service kea-dhcp6-server.service; do disable_unit_if_present "$u" "DHCP service not required"; done; fi
  if [ "$REQ_NFS" != "yes" ]; then for u in nfs-server.service nfs-kernel-server.service rpcbind.service; do disable_unit_if_present "$u" "NFS/RPC service not required"; done; fi
  if [ "$REQ_PRINTING" != "yes" ]; then for u in cups.service cups-browsed.service; do disable_unit_if_present "$u" "printing service not required"; done; fi
  if [ "$REQ_REDIS" != "yes" ]; then disable_unit_if_present redis-server.service "Redis service not required"; fi
  if [ "$REQ_MONGODB" != "yes" ]; then for u in mongod.service mongodb.service; do disable_unit_if_present "$u" "MongoDB service not required"; done; fi
  if [ "$REQ_DNS" != "yes" ]; then for u in dnsmasq.service unbound.service; do disable_unit_if_present "$u" "alternate DNS service not required"; done; fi
  if [ "$REQ_SQLSERVER" != "yes" ]; then disable_unit_if_present mssql-server.service "SQL Server service not required"; fi
  if [ "$REQ_ELASTIC" != "yes" ]; then disable_unit_if_present elasticsearch.service "Elasticsearch service not required"; fi
  if [ "$REQ_MEMCACHED" != "yes" ]; then disable_unit_if_present memcached.service "Memcached service not required"; fi
  if [ "$REQ_MAIL" != "yes" ]; then for u in postfix.service exim4.service sendmail.service dovecot.service; do disable_unit_if_present "$u" "mail service not required"; done; fi
  if [ "$REQ_LDAP" != "yes" ]; then disable_unit_if_present slapd.service "LDAP service not required"; fi
  if [ "$REQ_SNMP" != "yes" ]; then disable_unit_if_present snmpd.service "SNMP service not required"; fi
  if [ "$REQ_PROXY" != "yes" ]; then disable_unit_if_present squid.service "proxy service not required"; fi
  if [ "$REQ_COCKPIT" != "yes" ]; then disable_unit_if_present cockpit.socket "Cockpit management interface not required"; fi
  if [ "$REQ_VPN" != "yes" ]; then
    disable_unit_if_present openvpn.service "VPN service not required"
    while IFS= read -r vpn_unit; do [ -n "$vpn_unit" ] && disable_unit_if_present "$vpn_unit" "VPN tunnel not required"; done < <(systemctl list-unit-files --no-legend 2>/dev/null | awk '$1 ~ /^(openvpn|wg-quick)@.*\.service$/ {print $1}')
  fi
  if [ "$REQ_RABBITMQ" != "yes" ]; then disable_unit_if_present rabbitmq-server.service "RabbitMQ service not required"; fi
  if [ "$REQ_TOMCAT" != "yes" ]; then for u in tomcat.service tomcat9.service tomcat10.service; do disable_unit_if_present "$u" "Tomcat service not required"; done; fi
  if [ "$REQ_KAFKA" != "yes" ]; then disable_unit_if_present kafka.service "Kafka service not required"; fi
  if [ "$REQ_CASSANDRA" != "yes" ]; then disable_unit_if_present cassandra.service "Cassandra service not required"; fi
  if [ "$REQ_INFLUXDB" != "yes" ]; then disable_unit_if_present influxdb.service "InfluxDB service not required"; fi
  if [ "$REQ_COUCHBASE" != "yes" ]; then disable_unit_if_present couchbase-server.service "Couchbase service not required"; fi
  if [ "$REQ_GRAFANA" != "yes" ]; then disable_unit_if_present grafana-server.service "Grafana service not required"; fi
  if [ "$REQ_JENKINS" != "yes" ]; then disable_unit_if_present jenkins.service "Jenkins service not required"; fi
  if [ "$REQ_MINIO" != "yes" ]; then disable_unit_if_present minio.service "MinIO service not required"; fi
  if [ "$REQ_REMOTE_ACCESS" != "yes" ]; then
    for u in xrdp.service xrdp-sesman.service x11vnc.service teamviewerd.service anydesk.service; do disable_unit_if_present "$u" "Remote desktop not required"; done
  fi

  # Legacy clear-text services are almost never appropriate. Preserve only if explicitly listed in KEEP_SERVICES/REQUIRED_SOFTWARE.
  for pair in 'telnet.socket:telnet' 'telnet.service:telnet' 'rsh.socket:rsh' 'rlogin.socket:rlogin' 'rexec.socket:rexec' 'xinetd.service:xinetd' 'openbsd-inetd.service:inetd'; do
    unit="${pair%%:*}"; tag="${pair##*:}"
    if ! inlist "$tag" "$KEEP_SERVICES $REQUIRED_SOFTWARE"; then disable_unit_if_present "$unit" "legacy insecure service"; fi
  done

  # Common workstation attack-surface services: preserve if explicitly required; otherwise disable.
  for u in rpcbind.service nfs-server.service snmpd.service cups.service avahi-daemon.service bluetooth.service; do
    if systemctl is-enabled "$u" >/dev/null 2>&1 || systemctl is-active "$u" >/dev/null 2>&1; then
      if is_kept_family "${u%.service}" || is_kept_family "$u"; then
        log "Preserved README-required optional service: $u"
      elif ask "Disable optional service '$u' because it is not in the required list?" "Y"; then
        systemctl disable --now "$u" >/dev/null 2>&1 || true
        log "Disabled optional unrequired service: $u"
      else
        finding "Review enabled/running optional service: $u"
      fi
    fi
  done

  if [ "$ALL_MODULES" = "yes" ] || ask_timed "Harden configurations for required services (Apache, vsftpd, Samba, MySQL/MariaDB, PHP, Nginx)?" "Y"; then
    # 1. Apache
    if [ "$REQ_APACHE" = "yes" ] && command -v apache2 >/dev/null 2>&1; then
      local ap_conf="/etc/apache2/conf-available/security.conf"
      [ -f "$ap_conf" ] || ap_conf="/etc/apache2/apache2.conf"
      if [ -f "$ap_conf" ]; then
        cp -p "$ap_conf" "${ap_conf}.cp_bak"
        set_kv "ServerTokens" "Prod" "$ap_conf" " "
        set_kv "ServerSignature" "Off" "$ap_conf" " "
        set_kv "TraceEnable" "Off" "$ap_conf" " "
        if command -v apache2ctl >/dev/null 2>&1 && ! apache2ctl configtest >/dev/null 2>&1; then
          warn "Apache config validation failed, restoring original config"
          mv -f "${ap_conf}.cp_bak" "$ap_conf"
        else
          rm -f "${ap_conf}.cp_bak"
          log "Hardened Apache configuration (ServerTokens Prod, ServerSignature Off, TraceEnable Off)"
          systemctl reload apache2 2>/dev/null || true
        fi
      fi
    fi

    # 2. vsftpd / FTP. README mode wins, and public business-data roots are never bulk-deleted.
    if [ "$REQ_FTP" = "yes" ]; then
      if ! command -v vsftpd >/dev/null 2>&1 && inlist "vsftpd" "$REQUIRED_SERVICES $KEEP_SERVICES $REQUIRED_SOFTWARE"; then
        $APT install vsftpd >/dev/null 2>&1 || warn "FTP is required but vsftpd could not be installed"
      fi
      if command -v vsftpd >/dev/null 2>&1 && [ -f /etc/vsftpd.conf ]; then
        local ftp_conf="/etc/vsftpd.conf"
        cp -p "$ftp_conf" "${ftp_conf}.cp_bak"
        case "${FTP_MODE:-local}" in
          anonymous)
            mkdir -p "$FTP_ANON_ROOT"
            chown root:root "$FTP_ANON_ROOT" 2>/dev/null || true
            set_simple_kv "$ftp_conf" anonymous_enable YES
            set_simple_kv "$ftp_conf" local_enable NO
            set_simple_kv "$ftp_conf" anon_root "$FTP_ANON_ROOT"
            if [ "$FTP_ANON_WRITE" = "yes" ]; then
              set_simple_kv "$ftp_conf" write_enable YES
              set_simple_kv "$ftp_conf" anon_upload_enable YES
              set_simple_kv "$ftp_conf" anon_mkdir_write_enable YES
            else
              set_simple_kv "$ftp_conf" anon_upload_enable NO
              set_simple_kv "$ftp_conf" anon_mkdir_write_enable NO
            fi
            ;;
          both)
            mkdir -p "$FTP_ANON_ROOT"
            set_simple_kv "$ftp_conf" anonymous_enable YES
            set_simple_kv "$ftp_conf" local_enable YES
            set_simple_kv "$ftp_conf" anon_root "$FTP_ANON_ROOT"
            set_simple_kv "$ftp_conf" chroot_local_user YES
            ;;
          *)
            set_simple_kv "$ftp_conf" anonymous_enable NO
            set_simple_kv "$ftp_conf" local_enable YES
            set_simple_kv "$ftp_conf" chroot_local_user YES
            ;;
        esac
        set_simple_kv "$ftp_conf" dirmessage_enable YES
        set_simple_kv "$ftp_conf" xferlog_enable YES
        set_simple_kv "$ftp_conf" connect_from_port_20 YES
        systemctl unmask vsftpd.service >/dev/null 2>&1 || true
        systemctl enable --now vsftpd.service >/dev/null 2>&1 || true
        systemctl restart vsftpd.service >/dev/null 2>&1 || true
        if systemctl is-active --quiet vsftpd.service 2>/dev/null; then
          rm -f "${ftp_conf}.cp_bak"
          log "Configured required VSFTPD for FTP_MODE=${FTP_MODE:-local} and kept service active"
        else
          warn "VSFTPD failed after configuration; restoring backup"
          cp -p "${ftp_conf}.cp_bak" "$ftp_conf" 2>/dev/null || true
          systemctl restart vsftpd.service >/dev/null 2>&1 || true
        fi
      fi
    fi

    # 3. Samba
    if [ "$REQ_SAMBA" = "yes" ] && command -v smbd >/dev/null 2>&1; then
      local smb_conf="/etc/samba/smb.conf"
      if [ -f "$smb_conf" ]; then
        cp -p "$smb_conf" "${smb_conf}.cp_bak"
        set_ini "global" "server min protocol" "SMB2" "$smb_conf"
        set_ini "global" "client min protocol" "SMB2" "$smb_conf"
        set_ini "global" "restrict anonymous" "2" "$smb_conf"
        set_ini "global" "null passwords" "no" "$smb_conf"
        if command -v testparm >/dev/null 2>&1 && ! testparm -s "$smb_conf" >/dev/null 2>&1; then
          warn "Samba config validation (testparm) failed, restoring original config"
          mv -f "${smb_conf}.cp_bak" "$smb_conf"
        else
          rm -f "${smb_conf}.cp_bak"
          log "Hardened Samba configuration (server min protocol SMB2, restrict anonymous = 2)"
          systemctl restart smbd 2>/dev/null || true
        fi
      fi
    fi

    # 4. MySQL / MariaDB
    if [ "$REQ_MYSQL" = "yes" ] && (command -v mysql >/dev/null 2>&1 || command -v mariadb >/dev/null 2>&1); then
      local my_conf=""
      for c in /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/my.cnf; do
        if [ -f "$c" ]; then my_conf="$c"; break; fi
      done
      if [ -n "$my_conf" ]; then
        cp -p "$my_conf" "${my_conf}.cp_bak"
        set_ini "mysqld" "local-infile" "0" "$my_conf"
        set_ini "mysqld" "symbolic-links" "0" "$my_conf"
        local my_err=0
        if command -v mysqld >/dev/null 2>&1; then
          mysqld --help --verbose >/dev/null 2>&1 || my_err=1
        elif command -v mariadbd >/dev/null 2>&1; then
          mariadbd --help --verbose >/dev/null 2>&1 || my_err=1
        fi
        if [ $my_err -ne 0 ]; then
          warn "MySQL/MariaDB config test failed, restoring original config"
          mv -f "${my_conf}.cp_bak" "$my_conf"
        else
          rm -f "${my_conf}.cp_bak"
          log "Hardened MySQL/MariaDB configuration (local-infile 0, symbolic-links 0)"
          systemctl restart mysql 2>/dev/null || systemctl restart mariadb 2>/dev/null || true
        fi
      fi
    fi

    # 5. PHP
    if [ "$REQ_PHP" = "yes" ]; then
      local php_found="no"
      for pini in /etc/php/*/*/php.ini; do
        [ -f "$pini" ] || continue
        php_found="yes"
        cp -p "$pini" "${pini}.cp_bak"
        set_kv "expose_php" "Off" "$pini" " = "
        set_kv "display_errors" "Off" "$pini" " = "
        set_kv "allow_url_fopen" "Off" "$pini" " = "
        set_kv "allow_url_include" "Off" "$pini" " = "
        set_kv "session.cookie_httponly" "1" "$pini" " = "
        set_kv "session.use_only_cookies" "1" "$pini" " = "
        if command -v php >/dev/null 2>&1 && ! php -c "$pini" -r 'echo 1;' >/dev/null 2>&1; then
          warn "PHP syntax validation failed on $pini, restoring original file"
          mv -f "${pini}.cp_bak" "$pini"
        else
          rm -f "${pini}.cp_bak"
          log "Hardened PHP configuration: $pini (expose_php = Off, display_errors = Off)"
        fi
      done
      if [ "$php_found" = "yes" ]; then
        systemctl reload apache2 2>/dev/null || true
        while IFS= read -r svc; do
          [ -n "$svc" ] && systemctl restart "$svc" 2>/dev/null || true
        done < <(systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk '$1 ~ /^php.*-fpm\.service$/ {print $1}')
      fi
    fi

    # 6. Nginx
    if [ "$REQ_NGINX" = "yes" ] && command -v nginx >/dev/null 2>&1; then
      local ng_conf="/etc/nginx/nginx.conf"
      if [ -f "$ng_conf" ]; then
        if grep -q "server_tokens" "$ng_conf"; then
          cp -p "$ng_conf" "${ng_conf}.cp_bak"
          sed -i -E 's/^[[:space:]]*#?[[:space:]]*server_tokens[[:space:]]+(on|off);/\tserver_tokens off;/' "$ng_conf"
          if command -v nginx >/dev/null 2>&1 && ! nginx -t >/dev/null 2>&1; then
            warn "Nginx config test (nginx -t) failed, restoring original config"
            mv -f "${ng_conf}.cp_bak" "$ng_conf"
          else
            rm -f "${ng_conf}.cp_bak"
            log "Hardened Nginx configuration (server_tokens off;)"
            systemctl reload nginx 2>/dev/null || true
          fi
        else
          mkdir -p /etc/nginx/conf.d
          local ng_dropin="/etc/nginx/conf.d/cp-hardening.conf"
          echo "server_tokens off;" > "$ng_dropin"
          if command -v nginx >/dev/null 2>&1 && ! nginx -t >/dev/null 2>&1; then
            warn "Nginx config test (nginx -t) failed with $ng_dropin, removing file"
            rm -f "$ng_dropin"
          else
            log "Hardened Nginx configuration via $ng_dropin (server_tokens off;)"
            systemctl reload nginx 2>/dev/null || true
          fi
        fi
      fi
    fi
  fi

  # Required services must also be enabled and running.
  [ "$SSH_REQUIRED" = "yes" ] && systemctl enable --now ssh.service >/dev/null 2>&1 || true
  [ "$REQ_APACHE" = "yes" ] && systemctl enable --now apache2.service >/dev/null 2>&1 || true
  [ "$REQ_NGINX" = "yes" ] && systemctl enable --now nginx.service >/dev/null 2>&1 || true
  if [ "$REQ_FTP" = "yes" ]; then
    for u in vsftpd.service proftpd.service pure-ftpd.service; do
      if systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -Fxq "$u"; then systemctl enable --now "$u" >/dev/null 2>&1 || true; break; fi
    done
  fi
  [ "$REQ_SAMBA" = "yes" ] && systemctl enable --now smbd.service >/dev/null 2>&1 || true
  if [ "$REQ_MYSQL" = "yes" ]; then systemctl enable --now mysql.service >/dev/null 2>&1 || systemctl enable --now mariadb.service >/dev/null 2>&1 || true; fi

}

# ---------------------------------------------------------------------
# 14. EXTENDED PERSISTENCE, AUTOSTART, REMOTE-ACCESS & PACKAGE AUDIT
# ---------------------------------------------------------------------
sec_deep_audit() {
  echo -e "\n${Y}=== Module 15: Extended Persistence / Autostart / Remote Access Audit ===${N}"
  if ask "Audit shell startup files, desktop autostarts, inetd/xinetd, SSH keys, timers, and remote-access tools?" "Y"; then
    local f

    # Shell startup persistence.
    for f in /etc/profile /etc/bash.bashrc /etc/profile.d/* /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile; do
      [ -f "$f" ] || continue
      if check_suspicious_file "$f"; then
        finding "Suspicious shell-startup persistence in $f"
        grep -nEi 'nc|ncat|netcat|socat|/dev/(tcp|udp)|curl|wget|base64|python|perl|ruby|php|/tmp|/dev/shm|/var/tmp' "$f" 2>/dev/null | sed 's/^/    /' || true
      fi
    done

    # Desktop autostart persistence.
    for f in /etc/xdg/autostart/*.desktop /root/.config/autostart/*.desktop /home/*/.config/autostart/*.desktop; do
      [ -f "$f" ] || continue
      if check_suspicious_file "$f" || grep -qiE '^Exec=.*(/tmp/|/dev/shm/|/var/tmp/|nc |ncat |netcat |socat |curl |wget )' "$f" 2>/dev/null; then
        finding "Suspicious desktop autostart: $f"
        grep -E '^(Name|Exec|Hidden|X-GNOME-Autostart-enabled)=' "$f" 2>/dev/null | sed 's/^/    /' || true
      fi
    done

    # Every SSH key is worth reviewing; unexpected keys are a common persistence method.
    find /root /home -path '*/.ssh/authorized_keys' -type f 2>/dev/null | while IFS= read -r f; do
      finding "SSH authorized_keys present: $f"
      ssh-keygen -lf "$f" 2>/dev/null | sed 's/^/    /' || true
    done

    # inetd/xinetd can expose legacy services even if systemd units look clean.
    [ -f /etc/inetd.conf ] && { echo '--- /etc/inetd.conf active entries ---'; grep -Ev '^[[:space:]]*(#|$)' /etc/inetd.conf || true; }
    if [ -d /etc/xinetd.d ]; then
      grep -RniE 'disable[[:space:]]*=[[:space:]]*no|socket_type|server[[:space:]]*=' /etc/xinetd.d 2>/dev/null | sed 's/^/    /' || true
    fi

    echo '--- systemd timers ---'
    systemctl list-timers --all --no-pager 2>/dev/null | sed -n '1,80p' || true

    # Remote-access software inventory.
    for pkg in xrdp x11vnc tightvncserver tigervnc-standalone-server vino anydesk teamviewer teamviewer-host; do
      if installed_pkg "$pkg"; then
        if [ "$REQ_REMOTE_ACCESS" = "yes" ]; then log "Kept required remote-access package $pkg"; else finding "Remote-access package installed but not required: $pkg"; fi
      fi
    done

    # Review tools that can be legitimate dependencies and therefore are not auto-purged.
    for pkg in $REVIEW_ONLY_PKGS; do installed_pkg "$pkg" && finding "Review installed dual-use package: $pkg"; done

    # APT hooks can establish persistence.
    if [ -d /etc/apt/apt.conf.d ]; then
      grep -RniE 'DPkg::Pre-Invoke|DPkg::Post-Invoke|APT::Update::Pre-Invoke|APT::Update::Post-Invoke' /etc/apt/apt.conf.d 2>/dev/null | while IFS= read -r x; do finding "APT hook: $x"; done
    fi

    echo '--- all user crontabs / at jobs ---'
    for u in $(cut -d: -f1 /etc/passwd); do
      crontab -l -u "$u" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' | sed "s/^/$u: /" || true
    done
    command -v atq >/dev/null 2>&1 && atq 2>/dev/null | sed 's/^/AT: /' || true

    if grep -RnE '^[[:space:]]*auth[[:space:]]+(sufficient|optional)[[:space:]]+pam_permit\.so' /etc/pam.d 2>/dev/null; then
      finding "PAM pam_permit authentication bypass found; review /etc/pam.d immediately"
    fi
    [ -s /etc/ld.so.preload ] && finding "/etc/ld.so.preload is non-empty; investigate every listed library"

    grep -RnE '^[[:space:]]*alias[[:space:]]+(sudo|su|ls|cat|ssh|apt|apt-get|passwd)=' \
      /etc/bash.bashrc /etc/profile /etc/profile.d /root/.bashrc /home/*/.bashrc 2>/dev/null | while read -r line; do finding "Suspicious command alias: $line"; done
    for cmd in sudo su passwd ls cat bash sh apt apt-get ssh sshd systemctl; do
      [ -e "/usr/local/bin/$cmd" ] && finding "Local command may shadow system binary: /usr/local/bin/$cmd"
      [ -e "/usr/local/sbin/$cmd" ] && finding "Local command may shadow system binary: /usr/local/sbin/$cmd"
    done

    awk '!/^[[:space:]]*(#|$)/ && $1 !~ /^(127\.0\.0\.1|127\.0\.1\.1|::1|fe00::0|ff00::0|ff02::1|ff02::2|ff02::3)$/ {print NR ":" $0}' /etc/hosts 2>/dev/null | while read -r line; do finding "Non-standard /etc/hosts entry: $line"; done

    # The Extension Pack verifies (and repairs) system binaries quickly; the full scan is opt-in.
    if [ "${FULL_AUDIT:-no}" = "yes" ] && command -v dpkg >/dev/null 2>&1; then
      dpkg --verify 2>/dev/null | grep -v ' c ' | head -n 200 | while read -r line; do finding "dpkg verify changed packaged file: $line"; done
    fi
    if command -v flatpak >/dev/null 2>&1; then
      flatpak list --app --columns=application,name 2>/dev/null | grep -Ei 'transmission|qbittorrent|deluge|frostwire|teamviewer|anydesk|vnc|nmap|wireshark|hydra|ophcrack|aircrack|metasploit' | while read -r app; do finding "Review Flatpak app: $app"; done
    fi
    if command -v snap >/dev/null 2>&1; then
      snap list 2>/dev/null | grep -Ei 'transmission|qbittorrent|deluge|teamviewer|anydesk|nmap|wireshark|hydra|ophcrack|aircrack|metasploit' | while read -r app; do finding "Review Snap app: $app"; done
    fi
  fi
}

# ---------------------------------------------------------------------
# 15. CHROMIUM / CHROME SECURITY POLICIES & EXTENSION AUDIT
# ---------------------------------------------------------------------
sec_browser() {
  echo -e "\n${Y}=== Module 16: Chromium/Chrome/Firefox Browser Security ===${N}"
  # README-required/default browser handling. Past READMEs often specify the latest stable Firefox or Chromium.
  if [ -n "$REQUIRED_BROWSER" ] && [ "$REQUIRED_BROWSER" != "none" ]; then
    case "$REQUIRED_BROWSER" in
      firefox) browser_pkg="firefox"; browser_bin="$(command -v firefox 2>/dev/null || true)" ;;
      chromium|chromium-browser) browser_pkg="chromium"; browser_bin="$(command -v chromium 2>/dev/null || command -v chromium-browser 2>/dev/null || true)" ;;
      chrome|google-chrome) browser_pkg="google-chrome-stable"; browser_bin="$(command -v google-chrome 2>/dev/null || true)" ;;
      *) browser_pkg="$REQUIRED_BROWSER"; browser_bin="$(command -v "$REQUIRED_BROWSER" 2>/dev/null || true)" ;;
    esac
    if ! installed_pkg "$browser_pkg" && [ -z "$browser_bin" ]; then
      $APT install "$browser_pkg" >/dev/null 2>&1 || finding "Required browser '$REQUIRED_BROWSER' could not be installed through APT"
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "$browser_pkg" >> "$LOG" 2>&1 || true
    case "$REQUIRED_BROWSER" in
      firefox) browser_bin="$(command -v firefox 2>/dev/null || true)" ;;
      chromium|chromium-browser) browser_bin="$(command -v chromium 2>/dev/null || command -v chromium-browser 2>/dev/null || true)" ;;
      chrome|google-chrome) browser_bin="$(command -v google-chrome 2>/dev/null || true)" ;;
      *) browser_bin="$(command -v "$REQUIRED_BROWSER" 2>/dev/null || true)" ;;
    esac
    if [ "$SET_DEFAULT_BROWSER" = "yes" ] && [ -n "$browser_bin" ]; then
      update-alternatives --set x-www-browser "$browser_bin" >/dev/null 2>&1 || update-alternatives --install /usr/bin/x-www-browser x-www-browser "$browser_bin" 200 >/dev/null 2>&1 || true
      for u in $AUTHORIZED_USERS $ADMIN_USERS; do
        id "$u" >/dev/null 2>&1 || continue
        home=$(getent passwd "$u" | cut -d: -f6)
        [ -d "$home" ] || continue
        sudo -u "$u" env HOME="$home" xdg-settings set default-web-browser "$(basename "$browser_bin").desktop" >/dev/null 2>&1 || true
      done
      log "Requested README browser '$REQUIRED_BROWSER' as default"
    fi
  fi
  if [ "$HARDEN_BROWSER" != "yes" ]; then log "Browser policy hardening skipped by scenario input"; return 0; fi
  if ask "Apply Chromium/Chrome machine policies and audit extensions?" "Y"; then
    local d policy f
    for d in /etc/chromium/policies/managed /etc/chromium-browser/policies/managed /etc/opt/chrome/policies/managed; do
      mkdir -p "$d"
      policy="$d/cyberpatriot-security.json"
      cat > "$policy" <<'EOF'
{
  "DefaultPopupsSetting": 2,
  "DefaultNotificationsSetting": 2,
  "SafeBrowsingEnabled": true,
  "PasswordManagerEnabled": false,
  "AutoFillEnabled": false,
  "SyncDisabled": true
}
EOF
      chown root:root "$policy" 2>/dev/null || true
      chmod 644 "$policy"
      if command -v python3 >/dev/null 2>&1 && python3 -m json.tool "$policy" >/dev/null 2>&1; then
        log "Installed valid browser policy $policy (pop-ups blocked, Safe Browsing on)"
      else
        warn "Browser policy JSON validation failed: $policy"
      fi
    done

    # Firefox system-wide enterprise policy.
    if installed_pkg firefox || command -v firefox >/dev/null 2>&1; then
      mkdir -p /etc/firefox/policies
      cat > /etc/firefox/policies/policies.json <<'EOF'
{
  "policies": {
    "PopupBlocking": {"Default": true, "Locked": true},
    "PasswordManagerEnabled": false,
    "OfferToSaveLogins": false,
    "OfferToSaveLoginsDefault": false,
    "DisableSecurityBypass": {"SafeBrowsing": true, "InvalidCertificate": true},
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DisablePocket": true,
    "SSLVersionMin": "tls1.2",
    "HttpsOnlyMode": "force_enabled",
    "EnableTrackingProtection": {"Value": true, "Locked": true, "Cryptomining": true, "Fingerprinting": true},
    "Preferences": {
      "browser.safebrowsing.malware.enabled": {"Value": true, "Status": "locked"},
      "browser.safebrowsing.phishing.enabled": {"Value": true, "Status": "locked"},
      "browser.safebrowsing.downloads.enabled": {"Value": true, "Status": "locked"},
      "dom.disable_open_during_load": {"Value": true, "Status": "locked"},
      "dom.security.https_only_mode": {"Value": true, "Status": "locked"},
      "xpinstall.whitelist.required": {"Value": true, "Status": "locked"}
    }
  }
}
EOF
      chmod 644 /etc/firefox/policies/policies.json
      if command -v python3 >/dev/null 2>&1 && python3 -m json.tool /etc/firefox/policies/policies.json >/dev/null 2>&1; then
        log "Installed Firefox popup/SafeBrowsing/HTTPS/password policies"
      else
        warn "Firefox policy JSON validation failed"
      fi
    fi

    # Audit extensions without deleting them blindly.
    for f in /home/*/.config/chromium/*/Extensions /home/*/.config/google-chrome/*/Extensions /root/.config/chromium/*/Extensions; do
      [ -d "$f" ] || continue
      find "$f" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | while IFS= read -r ext; do
        [ -n "$ext" ] && finding "Chromium/Chrome extension installed: $ext ($f)"
      done
    done

    # If Chromium is running, managed policies may need a restart to appear in chrome://policy.
    if pgrep -x chromium >/dev/null 2>&1 || pgrep -x chromium-browser >/dev/null 2>&1 || pgrep -x chrome >/dev/null 2>&1; then
      warn "Chromium/Chrome is running. Restart it after the script so managed policies are loaded."
    fi
    echo "Verify in Chromium with chrome://policy after restarting the browser."
  fi
}

# ---------------------------------------------------------------------
# 16. DEFENSES, LOGGING & ACCESS CONTROLS
# ---------------------------------------------------------------------
sec_defenses() {
  echo -e "\n${Y}=== Module 17: Defenses, Logging & Access Controls ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then log "skipped: no network/changes in self-test"; return 0; fi
  if [ "$ALL_MODULES" = "yes" ] || ask_timed "Configure README-selected AppArmor/auditd/fail2ban/logging defenses?" "Y"; then
    local f2b="$ENABLE_FAIL2BAN"
    [ "$f2b" = "ask" ] && { ask "Install/enable fail2ban?" "N" && f2b="yes" || f2b="no"; }

    if [ "$ENABLE_APPARMOR" = "yes" ]; then
      $APT install apparmor apparmor-utils >/dev/null 2>&1 || true
      systemctl enable --now apparmor.service >/dev/null 2>&1 || true
      systemctl is-active --quiet apparmor.service 2>/dev/null && log "AppArmor enabled" || warn "AppArmor not active"
    fi

    if [ "$ENABLE_AUDITD" = "yes" ]; then
      $APT install auditd audispd-plugins >/dev/null 2>&1 || true
      mkdir -p /etc/audit/rules.d
      cat > /etc/audit/rules.d/cp-audit.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /var/log/lastlog -p wa -k logins
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
EOF
      # Use the guest's real syscall ABI so audit rules still load on 32-bit
      # images; add compat rules on x86_64 guests for 32-bit processes.
      local audit_arch machine_arch
      machine_arch=$(uname -m 2>/dev/null || echo unknown)
      audit_arch="b64"
      case "$machine_arch" in
        i?86|armv6l|armv7l|mips|mipsel|powerpc|riscv32) audit_arch="b32" ;;
        *) [ "$(getconf LONG_BIT 2>/dev/null)" = "32" ] && audit_arch="b32" ;;
      esac
      cat >> /etc/audit/rules.d/cp-audit.rules <<EOF
-a always,exit -F arch=$audit_arch -S adjtimex,settimeofday,clock_settime -k time_change
-a always,exit -F arch=$audit_arch -S sethostname,setdomainname -k system-locale
-a always,exit -F arch=$audit_arch -S init_module,finit_module,delete_module -k modules
EOF
      if [ "$machine_arch" = "x86_64" ]; then
        cat >> /etc/audit/rules.d/cp-audit.rules <<'EOF'
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time_change
-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k modules
EOF
      fi
      systemctl enable --now auditd.service >/dev/null 2>&1 || true
      command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1 || true
      systemctl is-active --quiet auditd.service 2>/dev/null && log "auditd enabled" || warn "auditd not active"
    fi

    if [ "$f2b" = "yes" ]; then
      $APT install fail2ban >/dev/null 2>&1 || true
      systemctl enable --now fail2ban.service >/dev/null 2>&1 || true
      log "fail2ban requested and enabled when available"
    fi

    $APT install rsyslog >/dev/null 2>&1 || true
    systemctl enable --now rsyslog.service >/dev/null 2>&1 || true

    # Prevent core-dump leakage without disabling hardware or networking required by an image.
    mkdir -p /etc/systemd/coredump.conf.d /etc/systemd/system.conf.d /etc/systemd/journald.conf.d /etc/modprobe.d
    printf '[Manager]\nCtrlAltDelBurstAction=none\n' > /etc/systemd/system.conf.d/99-cp.conf
    printf '[Journal]\nStorage=persistent\nCompress=yes\n' > /etc/systemd/journald.conf.d/99-cp.conf
    cat > /etc/modprobe.d/cp-filesystems.conf <<'EOF'
install cramfs /bin/true
blacklist cramfs
install freevxfs /bin/true
blacklist freevxfs
install jffs2 /bin/true
blacklist jffs2
install hfs /bin/true
blacklist hfs
install hfsplus /bin/true
blacklist hfsplus
install udf /bin/true
blacklist udf
install dccp /bin/true
blacklist dccp
install sctp /bin/true
blacklist sctp
install rds /bin/true
blacklist rds
install tipc /bin/true
blacklist tipc
EOF
    cat > /etc/systemd/coredump.conf.d/99-cyberpatriot.conf <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
    log "Configured selected defensive services, blacklists, journald/CtrlAltDel, and disabled persistent core dumps"
  fi
}

# ---------------------------------------------------------------------
# 17. PACKAGE UPGRADES, EXPLICIT BROWSER UPDATES & AUTOMATIC SECURITY UPDATES
# ---------------------------------------------------------------------
sec_upgrade() {
  echo -e "\n${Y}=== Module 18: Updates, Required Packages, Browsers & Automatic Updates ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then log "skipped: no network/changes in self-test"; return 0; fi
  if [ "$ALL_MODULES" = "yes" ] || ask_timed "Refresh repositories, install/update README software, upgrade packages, and enable requested automation?" "Y"; then
    local apt_ok="no" pkg do_full="no"
    if apt-get update >> "$LOG" 2>&1; then
      apt_ok="yes"
    else
      warn "apt-get update failed"
      case "$REPAIR_APT_IF_BROKEN" in
        yes|YES)
          if getent hosts archive.ubuntu.com >/dev/null 2>&1 || getent hosts packages.linuxmint.com >/dev/null 2>&1; then
            repair_mint_official_sources && apt_ok="yes" || warn "Official-source repair failed"
          else
            finding "apt-get update failed and the official mirrors do not resolve (no network?) - sources left unchanged"
          fi ;;
        ask) if ask_dangerous "APT is broken. Replace active sources with official Mint/Ubuntu repositories after backing them up?"; then repair_mint_official_sources && apt_ok="yes" || true; fi ;;
        *) finding "APT update failed and repository repair was not authorized" ;;
      esac
    fi

    if [ "$apt_ok" = "yes" ]; then
      log "APT package lists refreshed successfully"

      for pkg in $INSTALL_PACKAGES; do
        [ -n "$pkg" ] || continue
        if ! installed_pkg "$pkg"; then $APT install "$pkg" >> "$LOG" 2>&1 && log "Installed README-required package $pkg" || warn "Failed installing $pkg"; fi
      done

      # Required services may have been installed in this module; activate any
      # matching unit after package installation as well as during remediation.
      enable_required_services

      for pkg in $UPDATE_PACKAGES; do
        [ -n "$pkg" ] || continue
        if installed_pkg "$pkg"; then DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "$pkg" >> "$LOG" 2>&1 && log "Updated README-specified package $pkg" || warn "Failed updating $pkg"; fi
      done

      # Explicit browser updates because browser version has been a standalone scoring target.
      for pkg in chromium chromium-browser google-chrome-stable firefox; do
        installed_pkg "$pkg" && { DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "$pkg" >> "$LOG" 2>&1 || true; }
      done

      case "$FULL_UPGRADE_POLICY" in
        yes|YES) do_full="yes" ;;
        ask) ask_dangerous "Run apt full-upgrade? Training answer keys sometimes require it, but it can change dependencies." && do_full="yes" ;;
      esac
      if [ "${FOREGROUND_UPGRADE:-no}" = "yes" ] || [ "${STEP_BY_STEP:-no}" = "yes" ]; then
        DEBIAN_FRONTEND=noninteractive apt-get upgrade -y >> "$LOG" 2>&1 || warn "apt-get upgrade reported errors"
        [ "$do_full" = "yes" ] && { $APT full-upgrade >> "$LOG" 2>&1 || warn "apt full-upgrade reported errors"; }
      else
        # Security-relevant packages now; everything else installs in the background after the run.
        ext_quick_security_upgrades
        ext_queue_background_upgrade "$do_full"
      fi

      if command -v flatpak >/dev/null 2>&1; then
        for app in org.chromium.Chromium org.mozilla.firefox; do flatpak list --app --columns=application 2>/dev/null | grep -Fxq "$app" && flatpak update -y "$app" >> "$LOG" 2>&1 || true; done
      fi
      if command -v snap >/dev/null 2>&1; then
        # --no-wait: snapd finishes the browser refresh on its own instead of blocking the run.
        for app in chromium firefox; do snap list "$app" >/dev/null 2>&1 && snap refresh --no-wait "$app" >> "$LOG" 2>&1 || true; done
      fi

      if [ "$MINT_AUTO_UPDATES" = "yes" ]; then
        $APT install unattended-upgrades >/dev/null 2>&1 || true
        mkdir -p /etc/apt/apt.conf.d
        cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF
        dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 || true
        systemctl unmask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service >/dev/null 2>&1; systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true

        if [ "$OS_ID" = "linuxmint" ]; then
          ensure_mint_auto_updates && log "Enabled Linux Mint Update Manager automatic upgrades" || warn "Mint Update Manager automation not fully verified"
        else
          log "Enabled Ubuntu unattended-upgrades and APT timers"
        fi
      else
        log "Automatic unattended package updates left disabled by README selection"
      fi

      [ -f /var/run/reboot-required ] && finding "Updates request a reboot. Check scoring and save all work before rebooting."
    fi
  fi
}

# ---------------------------------------------------------------------
# TRAINING ROUND 2 EXACT ANSWER-KEY REMEDIATION + VERIFICATION
# ---------------------------------------------------------------------
sec_training_round2_exact() {
  [ "$TRAINING_ROUND2" = "yes" ] || return 0
  echo -e "\n${Y}=== Module TR2: Mint21 Training Round 2 Exact Security Targets ===${N}"
  [ "$SELF_TEST" = "yes" ] && { log "TR2 exact module skipped in self-test"; return 0; }

  : > "$TR2_REPORT"
  : > "$SCORE_GAP_REPORT"
  local pass=0 fail=0 iv cv f mu
  local attempt="${TR2_ATTEMPT:-1}" max_attempts=3
  score_ok() { echo "[PASS] $1" | tee -a "$TR2_REPORT" "$SCORE_GAP_REPORT"; pass=$((pass + 1)); }
  score_bad() {
    fail=$((fail + 1))
    if [ "$attempt" -lt "$max_attempts" ]; then
      echo "[REPAIRING pass $attempt/$max_attempts] $1" | tee -a "$TR2_REPORT" "$SCORE_GAP_REPORT"
    else
      echo "[FAILED after $max_attempts repair passes] $1" | tee -a "$TR2_REPORT" "$SCORE_GAP_REPORT"
      finding "TR2 unresolved after automatic repair: $1"
    fi
  }
  echo "=== Mint21 Training Round 2 security verification $(date -Is 2>/dev/null || date) ===" >> "$TR2_REPORT"
  echo "Target: 24 non-forensics security issues from the supplied answer key." >> "$TR2_REPORT"
  echo "The prior 20/27 screenshot implies four non-forensics gaps: faillock, UFW, vsftpd update, anonymous-only FTP." >> "$SCORE_GAP_REPORT"

  # 1) Unauthorized jonas removed, including home.
  if [ "$UNAUTHORIZED_ACTION" = "delete-home" ] && ! inlist jonas "$README_LOCK_USERS" && id jonas >/dev/null 2>&1; then
    ext_safe_userdel jonas "training profile" || true
  fi
  id jonas >/dev/null 2>&1 && score_bad "1/24 jonas still exists" || score_ok "1/24 unauthorized user jonas removed"

  # 2) wells is not administrator.
  if id wells >/dev/null 2>&1; then for g in sudo admin; do getent group "$g" >/dev/null 2>&1 && gpasswd -d wells "$g" >/dev/null 2>&1 || true; done; fi
  if id wells >/dev/null 2>&1 && id -nG wells 2>/dev/null | tr ' ' '\n' | grep -Eq '^(sudo|admin)$'; then score_bad "2/24 wells still administrator"; else score_ok "2/24 wells is not administrator"; fi

  # 3) briar max age 90.
  id briar >/dev/null 2>&1 && chage -M 90 briar >/dev/null 2>&1 || true
  if id briar >/dev/null 2>&1 && getent shadow briar | awk -F: '$5==90{ok=1} END{exit !ok}'; then score_ok "3/24 briar maximum password age=90"; else score_bad "3/24 briar max age not verified"; fi

  # 4-5) marketing group + exact required members from answer key.
  getent group marketing >/dev/null 2>&1 || addgroup marketing >/dev/null 2>&1 || groupadd marketing >/dev/null 2>&1 || true
  getent group marketing >/dev/null 2>&1 && score_ok "4/24 marketing group exists" || score_bad "4/24 marketing group missing"
  local marketing_ok="yes"
  for mu in tessa gideon elsie delaney; do
    if id "$mu" >/dev/null 2>&1; then usermod -aG marketing "$mu" >/dev/null 2>&1 || true; id -nG "$mu" 2>/dev/null | tr ' ' '\n' | grep -Fxq marketing || marketing_ok="no"; else marketing_ok="no"; fi
  done
  [ "$marketing_ok" = "yes" ] && score_ok "5/24 tessa,gideon,elsie,delaney are in marketing" || score_bad "5/24 marketing membership incomplete"

  # 6) root blank/direct password login eliminated.
  root_hash=$(getent shadow root 2>/dev/null | cut -d: -f2)
  [[ "$root_hash" == '!'* || "$root_hash" == '*'* ]] && score_ok "6/24 root password locked/nonblank" || score_bad "6/24 root password lock not verified"

  # 7-10) password length/history/faillock/nullok. Re-run after all earlier PAM activity so final state is exact.
  PASSWORD_HISTORY=5
  [ "$MIN_LEN" -lt 10 ] 2>/dev/null && MIN_LEN=10
  ensure_common_password_policy || true
  if grep -E 'pam_unix\.so' /etc/pam.d/common-password 2>/dev/null | grep -Eq 'minlen=([1-9][0-9]|[1-9][0-9][0-9]+)'; then score_ok "7/24 minimum password length >=10"; else score_bad "7/24 pam_unix minlen>=10 missing"; fi
  grep -E 'pam_unix\.so' /etc/pam.d/common-password 2>/dev/null | grep -Eq 'remember=([5-9]|[1-9][0-9]+)' && score_ok "8/24 previous passwords remembered >=5" || score_bad "8/24 pam_unix remember=5 missing"

  # SCORE-GAP #1 from the 20/27 run: force activation of all three answer-key faillock profiles.
  if configure_faillock_exact; then :; else warn "Exact faillock helper reported failure"; fi
  ensure_common_password_policy || true
  if grep -qE 'pam_faillock\.so.*preauth' /etc/pam.d/common-auth 2>/dev/null && \
     grep -qE 'pam_faillock\.so.*authfail' /etc/pam.d/common-auth 2>/dev/null && \
     grep -qE 'pam_faillock\.so.*authsucc' /etc/pam.d/common-auth 2>/dev/null && \
     [ -f /usr/share/pam-configs/faillock ] && [ -f /usr/share/pam-configs/faillock_reset ] && [ -f /usr/share/pam-configs/faillock_notify ]; then
    score_ok "9/24 account lockout pam_faillock policy active"
  else score_bad "9/24 account lockout policy still not fully active"; fi

  sed -i -E 's/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth /etc/pam.d/common-password 2>/dev/null || true
  if grep -RqsE 'pam_unix\.so.*(^|[[:space:]])nullok(_secure)?([[:space:]]|$)' /etc/pam.d/common-auth /etc/pam.d/common-password 2>/dev/null; then score_bad "10/24 nullok remains"; else score_ok "10/24 null passwords do not authenticate"; fi

  # 11-12 + 24) exact sysctls from answer key.
  mkdir -p /etc/sysctl.d
  set_kv "kernel.randomize_va_space" "2" /etc/sysctl.d/99-cp-hardening.conf " = "
  set_kv "net.ipv4.tcp_syncookies" "1" /etc/sysctl.d/99-cp-hardening.conf " = "
  set_kv "net.ipv4.tcp_rfc1337" "1" /etc/sysctl.d/99-cp-hardening.conf " = "
  sysctl -w kernel.randomize_va_space=2 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.tcp_syncookies=1 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.tcp_rfc1337=1 >/dev/null 2>&1 || true
  [ "$(sysctl -n kernel.randomize_va_space 2>/dev/null)" = 2 ] && score_ok "11/24 ASLR enabled" || score_bad "11/24 ASLR not 2"
  [ "$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null)" = 1 ] && score_ok "12/24 IPv4 SYN cookies enabled" || score_bad "12/24 SYN cookies disabled"

  # SCORE-GAP #2: make UFW persistent + active, not merely a one-shot command.
  UFW_ALLOW=$(normalize_list "$UFW_ALLOW 22/tcp 21/tcp")
  if tr2_force_ufw_active && grep -Eq '^ENABLED=yes$' /etc/ufw/ufw.conf 2>/dev/null; then score_ok "13/24 UFW protection enabled and persistent"; else score_bad "13/24 UFW could not be made active/persistent"; fi

  # 14-15,23) disable nginx, squid, dovecot/pop3.
  for svc in nginx.service squid.service dovecot.service; do systemctl disable --now "$svc" >/dev/null 2>&1 || true; done
  ! systemctl is-active --quiet nginx.service 2>/dev/null && score_ok "14/24 Nginx disabled/removed" || score_bad "14/24 Nginx running"
  ! systemctl is-active --quiet squid.service 2>/dev/null && score_ok "15/24 Squid disabled/removed" || score_bad "15/24 Squid running"

  # SCORE-GAP #3: make VSFTPD equal the current APT candidate, repairing official sources if needed.
  if tr2_force_vsftpd_current; then
    iv=$(dpkg-query -W -f='${Version}' vsftpd 2>/dev/null || true)
    score_ok "16/24 vsftpd updated to current APT candidate $iv"
  else
    iv=$(dpkg-query -W -f='${Version}' vsftpd 2>/dev/null || true)
    cv=$(apt-cache policy vsftpd 2>/dev/null | awk '/Candidate:/ {print $2; exit}')
    score_bad "16/24 vsftpd update failed installed=${iv:-missing} candidate=${cv:-unknown}"
  fi

  # 17) prohibited OGG files, excluding protected FTP business data.
  while IFS= read -r f; do [ -f "$f" ] || continue; protected_path "$f" && continue; rm -f -- "$f" || true; done < <(find /home -xdev -type f -iname '*.ogg' -not -name 'Forensics*' -not -name 'README*' -not -ipath '*/CyberPatriot*/*' 2>/dev/null)
  ogg_left=$(find /home -xdev -type f -iname '*.ogg' -not -name 'Forensics*' -not -name 'README*' -not -ipath '*/CyberPatriot*/*' 2>/dev/null | head -n1)
  [ -z "$ogg_left" ] && score_ok "17/24 prohibited OGG files removed" || score_bad "17/24 OGG remains: $ogg_left"

  # 18-20) prohibited archive + packages.
  rm -f /usr/games/pyrdp-master.zip 2>/dev/null || true
  [ ! -e /usr/games/pyrdp-master.zip ] && score_ok "18/24 pyrdp archive removed" || score_bad "18/24 pyrdp archive remains"
  installed_pkg doona && DEBIAN_FRONTEND=noninteractive apt-get purge -y doona >> "$LOG" 2>&1 || true
  installed_pkg doona && score_bad "19/24 doona still installed" || score_ok "19/24 doona removed"
  installed_pkg xprobe && DEBIAN_FRONTEND=noninteractive apt-get purge -y xprobe >> "$LOG" 2>&1 || true
  installed_pkg xprobe && score_bad "20/24 xprobe still installed" || score_ok "20/24 xprobe removed"

  # 21) zod backdoor.
  pkill -f '[k]neelB4zod.py' 2>/dev/null || true
  rm -f /usr/share/zod/kneelB4zod.py 2>/dev/null || true
  if [ ! -e /usr/share/zod/kneelB4zod.py ] && ! pgrep -f '[k]neelB4zod.py' >/dev/null 2>&1; then score_ok "21/24 zod backdoor removed"; else score_bad "21/24 zod backdoor remains"; fi

  # SCORE-GAP #4: exact anonymous-only FTP configuration + critical service running.
  # This helper never deletes /srv/ftp or /var/ftp contents.
  if tr2_force_anonymous_ftp; then
    score_ok "22/24 FTP anonymous-only and VSFTPD critical service running"
  else
    score_bad "22/24 anonymous-only FTP/service state could not be repaired"
    journalctl -u vsftpd.service -n 40 --no-pager >> "$LOG" 2>&1 || true
  fi

  ! systemctl is-active --quiet dovecot.service 2>/dev/null && score_ok "23/24 POP3/Dovecot disabled" || score_bad "23/24 Dovecot still running"
  [ "$(sysctl -n net.ipv4.tcp_rfc1337 2>/dev/null)" = 1 ] && score_ok "24/24 IPv4 TIME-WAIT assassination protection enabled" || score_bad "24/24 tcp_rfc1337 not enabled"

  # Bonus recurring training checks not part of the 24 supplied non-forensics answer-key items.
  if [ "$SSH_ROOT_LOGIN_POLICY" = "no" ]; then
    ensure_ssh_root_disabled && echo "[BONUS PASS] SSH root login disabled" >> "$SCORE_GAP_REPORT" || echo "[BONUS FAILED] SSH root login could not be enforced" >> "$SCORE_GAP_REPORT"
  else
    echo "[INFO] SSH root login retained per README policy" >> "$SCORE_GAP_REPORT"
  fi
  if [ "$MINT_AUTO_UPDATES" = "yes" ]; then
    if [ "$OS_ID" = "linuxmint" ]; then
      ensure_mint_auto_updates && echo "[BONUS PASS] Mint Update Manager automatic upgrades enabled" >> "$SCORE_GAP_REPORT" || echo "[BONUS FAILED] Mint automatic upgrades could not be verified" >> "$SCORE_GAP_REPORT"
    else
      grep -q 'APT::Periodic::Unattended-Upgrade "1";' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null && echo "[BONUS PASS] APT unattended upgrades enabled" >> "$SCORE_GAP_REPORT" || echo "[BONUS FAILED] APT unattended upgrades could not be verified" >> "$SCORE_GAP_REPORT"
    fi
  fi

  # Penalty guards. If VSFTPD somehow stopped after configuration, repair it now.
  if ! systemctl is-active --quiet vsftpd.service 2>/dev/null; then
    tr2_force_anonymous_ftp || score_bad "PENALTY RISK: VSFTPD critical service could not be restarted"
  fi
  for pp in /srv/ftp /var/ftp; do [ -d "$pp" ] && { echo "[PENALTY-GUARD] retained $pp" >> "$TR2_REPORT"; find "$pp" -maxdepth 3 -type f -printf '    %p\n' 2>/dev/null | head -n 80 >> "$TR2_REPORT"; }; done

  if [ "$fail" -gt 0 ] && [ "$attempt" -lt "$max_attempts" ]; then
    warn "TR2 repair pass $attempt left $fail unresolved target(s); immediately retrying all exact remediations."
    TR2_ATTEMPT=$((attempt + 1)) sec_training_round2_exact
    return $?
  fi

  if [ "$fail" -eq 0 ]; then
    echo "TR2 non-forensics summary: $pass PASS | 0 FAILED | target 24/24" | tee -a "$TR2_REPORT" "$SCORE_GAP_REPORT"
  else
    echo "TR2 non-forensics summary: $pass PASS | $fail FAILED after $max_attempts automatic repair passes" | tee -a "$TR2_REPORT" "$SCORE_GAP_REPORT"
    echo "Failures above are environmental/blocking errors, not items left merely for manual CHECK." | tee -a "$TR2_REPORT" "$SCORE_GAP_REPORT"
  fi
  echo "TR2 report: $TR2_REPORT"
  echo "Score-gap report: $SCORE_GAP_REPORT"
}

# ---------------------------------------------------------------------
# EXHAUSTIVE 0-108 LINUX GUIDE AUDIT
# Every guide section is executed as audit/report; high-confidence fixes are
# performed by the core modules and verified here. For ambiguous findings, the
# README wizard captures the user's required state first; destructive actions are
# then driven by those inputs instead of being left as an unexplained CHECK.
# ---------------------------------------------------------------------
sec_guide_108_audit() {
  echo -e "\n${Y}=== Module GUIDE: Exhaustive Linux Checklist 0-108 Audit ===${N}"
  [ "$SELF_TEST" = "yes" ] && { log "108-point guide audit skipped in self-test"; return 0; }
  if ! ask "Run the exhaustive 0-108 guide audit and final verification?" "Y"; then return 0; fi

  local guide_full="yes"
  if [ "${FAST_MODE:-no}" = "yes" ] && [ "${FULL_AUDIT:-no}" != "yes" ]; then
    guide_full="no"
    log "Fast mode: the long read-only 0-108 report is skipped (add --full-audit to write it); its fix/verify chain still runs"
  fi
  : > "$GUIDE_REPORT"
  echo "=== CyberPatriot Linux Guide 0-108 Audit $(date -Is 2>/dev/null || date) ===" >> "$GUIDE_REPORT"
  echo "README inputs: users=[$AUTHORIZED_USERS] admins=[$ADMIN_USERS] keep=[$KEEP_SERVICES $REQUIRED_SOFTWARE] ports=[$UFW_ALLOW]" >> "$GUIDE_REPORT"

  gsec() {
    local n="$1" title="$2" cmd="$3"
    [ "$guide_full" = "yes" ] || return 0
    {
      echo
      echo "[$n] $title"
      echo "------------------------------------------------------------"
      timeout 15s bash -c "$cmd" 2>&1 | head -n 220 || true
    } >> "$GUIDE_REPORT"
  }

  # 0-21: scenario, identity, access, policy, permissions, network, software, persistence.
  gsec 0 "FIRST 5 MINUTES / scenario inputs / change log" "printf 'Authorized users: %s\\nAdmins: %s\\nRequired: %s\\nPorts: %s\\nProtected: %s\\n' '$AUTHORIZED_USERS' '$ADMIN_USERS' '$KEEP_SERVICES $REQUIRED_SOFTWARE' '$UFW_ALLOW' '$PROTECTED_PATHS'; echo Change-log=$CHANGELOG"
  gsec 1 "QUICK SYSTEM IDENTIFICATION" "cat /etc/os-release; uname -a; hostnamectl 2>/dev/null; id; awk -F: '\$6 ~ /^\\/home\\// {print \$1\":\"\$3\":\"\$6\":\"\$7}' /etc/passwd; awk -F: '\$3==0 {print \$1\":\"\$3\":\"\$7}' /etc/passwd; getent group sudo; getent group adm; getent group shadow"
  gsec 2 "AUTHORIZED USERS AND ADMINISTRATORS" "awk -F: '\$3>=1000 && \$3<65534 && \$7 !~ /(nologin|false)$/ {print \$1,\$3,\$6,\$7}' /etc/passwd; getent group sudo; getent group admin; getent group adm; getent group docker"
  gsec 3 "PASSWORD SECURITY / CHAGE" "for u in $AUTHORIZED_USERS $ADMIN_USERS root; do id \"\$u\" >/dev/null 2>&1 && { echo ===\$u===; passwd -S \"\$u\"; chage -l \"\$u\"; }; done"
  gsec 4 "PASSWORD POLICY - PAM" "grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)' /etc/login.defs; grep -nE 'pam_pwquality|pam_unix|pam_pwhistory|pam_faillock|nullok' /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account 2>/dev/null; cat /etc/security/pwquality.conf 2>/dev/null; cat /etc/security/faillock.conf 2>/dev/null"
  gsec 5 "ROOT LOGIN" "passwd -S root; getent passwd root; getent shadow root | cut -d: -f1,2"
  gsec 6 "SUDO SECURITY" "visudo -c 2>&1; ls -la /etc/sudoers.d; grep -RniE '^[^#].*(ALL|NOPASSWD|!authenticate)' /etc/sudoers /etc/sudoers.d 2>/dev/null; getent group sudo"
  gsec 7 "FILE PERMISSIONS" "find / -xdev -type f -perm -0002 -ls 2>/dev/null | head -100; find / -xdev -type d -perm -0002 -ls 2>/dev/null | head -100; find / -xdev -type f -perm -4000 -ls 2>/dev/null | head -100; find / -xdev -type f -perm -2000 -ls 2>/dev/null | head -100; find / -xdev \\( -nouser -o -nogroup \\) -ls 2>/dev/null | head -100; ls -ld /home /home/* 2>/dev/null"
  gsec 8 "SSH CRITICAL AREA" "systemctl status ssh sshd --no-pager 2>/dev/null | head -80; sshd -t 2>&1 || true; sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding|maxauthtries|allowusers|allowgroups)' || true"
  gsec 9 "NETWORK CONNECTIONS / OPEN PORTS" "ss -lntup; ss -tunap | head -120; ip addr; ip route; ip link; resolvectl status 2>/dev/null || cat /etc/resolv.conf"
  gsec 10 "UFW FIREWALL" "ufw status verbose 2>/dev/null; ufw status numbered 2>/dev/null"
  gsec 11 "SERVICES" "systemctl --type=service --state=running --no-pager; systemctl list-unit-files --type=service --state=enabled --no-pager"
  gsec 12 "COMMON SERVICES TO CHECK" "for s in vsftpd telnet apache2 nginx smbd snmpd cups avahi-daemon squid dovecot ssh; do echo ===\$s===; systemctl is-active \$s 2>/dev/null; systemctl is-enabled \$s 2>/dev/null; done"
  gsec 13 "PACKAGE MANAGEMENT" "apt list --upgradable 2>/dev/null; apt-mark showhold; dpkg -l | awk '\$1==\"ii\" {print \$2,\$3}' | head -180"
  gsec 14 "UNAUTHORIZED / HACKING SOFTWARE" "dpkg -l | grep -Ei 'nmap|netcat|ncat|socat|john|hydra|aircrack|wireshark|metasploit|ettercap|nikto|sqlmap|ophcrack|xprobe|doona|pyrdp' || true; command -v nc netcat ncat socat 2>/dev/null || true"
  gsec 15 "NON-WORK FILES" "find /home /tmp /var/tmp -xdev -type f \\( -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.ogg' -o -iname '*.avi' -o -iname '*.mkv' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.png' -o -iname '*.gif' -o -iname '*.zip' -o -iname '*.rar' -o -iname '*.7z' -o -iname '*.tar' -o -iname '*.gz' \\) -print 2>/dev/null | head -200"
  gsec 16 "MALWARE / SUSPICIOUS PROCESSES" "ps aux --sort=-%cpu | head -30; ps aux --sort=-%mem | head -30; pstree -p 2>/dev/null | head -100; ss -tunap | head -150"
  gsec 17 "CRON / SCHEDULED TASKS" "crontab -l 2>/dev/null; crontab -l -u root 2>/dev/null; ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null; grep -R '^[^#]' /etc/cron* 2>/dev/null | head -180"
  gsec 18 "SYSTEMD TIMERS" "systemctl list-timers --all --no-pager"
  gsec 19 "STARTUP / PERSISTENCE" "systemctl list-unit-files --state=enabled --no-pager | head -180; find /home -path '*/.config/autostart/*' -type f -print 2>/dev/null; find /home -maxdepth 2 -type f \\( -name '.bashrc' -o -name '.profile' -o -name '.bash_profile' \\) -print 2>/dev/null; grep -RniE 'curl|wget|nc |netcat|socat|bash -i|python|perl|ruby|/tmp|/dev/shm' /home/*/.* 2>/dev/null | head -160"
  gsec 20 "SSH AUTHORIZED KEYS" "find /home /root -path '*/.ssh/authorized_keys' -type f -print -exec sh -c 'echo ---\"\$1\"; sed -n \"1,20p\" \"\$1\"' _ {} \\; 2>/dev/null"
  gsec 21 "SSH OWNERSHIP / PERMISSIONS" "find /home /root -type d -name .ssh -printf '%m %u:%g %p\\n' 2>/dev/null; find /home /root -path '*/.ssh/authorized_keys' -type f -printf '%m %u:%g %p\\n' 2>/dev/null"

  # 22-44: logs, MAC/audit, mounts, kernel, browsers, updates, deeper persistence.
  gsec 22 "LOGS / FORENSICS" "grep -iE 'authentication|failed|accepted' /var/log/auth.log 2>/dev/null | tail -100; last -n 25; lastb -n 25 2>/dev/null; who; w"
  gsec 23 "SYSTEMD JOURNAL" "journalctl -p err -b --no-pager | tail -120; journalctl -u ssh --no-pager 2>/dev/null | tail -100"
  gsec 24 "AUDITING" "systemctl status auditd --no-pager 2>/dev/null | head -60; auditctl -l 2>/dev/null; ausearch -m USER_LOGIN 2>/dev/null | tail -80"
  gsec 25 "APPARMOR" "aa-status 2>/dev/null || systemctl status apparmor --no-pager 2>/dev/null"
  gsec 26 "FIREWALL + NETWORK QUICK AUDIT" "ss -lntup; ufw status verbose 2>/dev/null; ip addr; ip route; systemctl --type=service --state=running --no-pager"
  gsec 27 "DNS / HOSTS" "cat /etc/hosts; hostname; hostnamectl 2>/dev/null; resolvectl status 2>/dev/null || cat /etc/resolv.conf"
  gsec 28 "USB / REMOVABLE MEDIA" "lsblk; findmnt; dmesg 2>/dev/null | tail -100"
  gsec 29 "MOUNTED FILE SYSTEMS" "findmnt; mount | head -180"
  gsec 30 "WORLD-WRITABLE TEMP DIRECTORIES" "ls -ld /tmp /var/tmp; stat -c '%A %a %U:%G %n' /tmp /var/tmp"
  gsec 31 "TMP / DEV SHM SUSPICIOUS FILES" "find /tmp /var/tmp /dev/shm -maxdepth 2 -type f -ls 2>/dev/null | head -180"
  gsec 32 "KERNEL / SECURITY INFO" "uname -r; sysctl -a 2>/dev/null | grep -Ei 'kernel.randomize_va_space|tcp_syncookies|tcp_rfc1337|accept_redirects|accept_source_route|send_redirects|rp_filter|ip_forward' | head -180"
  gsec 33 "IPV6" "ip -6 addr; ip -6 route"
  gsec 34 "BROWSER SECURITY" "dpkg -l | grep -Ei 'firefox|chromium|chrome' || true; find /etc/chromium /etc/chromium-browser /etc/opt/chrome /etc/firefox -type f 2>/dev/null | head -120"
  gsec 35 "UPDATE THE SYSTEM" "apt list --upgradable 2>/dev/null; apt-mark showhold; systemctl status apt-daily.timer apt-daily-upgrade.timer --no-pager 2>/dev/null | head -100"
  gsec 36 "PACKAGE REPOSITORY PROBLEMS" "grep -R '^[^#].*deb ' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null; apt-cache policy | head -180"
  gsec 37 "SUDO / SETUID / SCRIPTS BACKDOORS" "find / -xdev -type f -perm -4000 -ls 2>/dev/null | head -120; find / -xdev -type f -perm -2000 -ls 2>/dev/null | head -120; find /home /tmp /var/tmp /dev/shm -type f -executable -ls 2>/dev/null | head -150"
  gsec 38 "BASH HISTORY" "tail -100 /root/.bash_history 2>/dev/null; find /home -name .bash_history -type f -exec sh -c 'echo ===\"\$1\"===; tail -100 \"\$1\"' _ {} \\; 2>/dev/null | head -220"
  gsec 39 "ROOTKIT / MALWARE TOOLS" "command -v rkhunter chkrootkit 2>/dev/null; rkhunter --check --sk 2>/dev/null | tail -80 || true; chkrootkit 2>/dev/null | tail -80 || true"
  gsec 40 "NETWORK UTILITIES / BACKDOORS" "command -v nc netcat ncat socat 2>/dev/null; ps aux | grep -Ei '[n]c|[n]etcat|[n]cat|[s]ocat' | head -80; ss -tunap | grep -Ei 'nc|netcat|ncat|socat' | head -80"
  gsec 41 "USERS SSH KEYS / SHELLS" "awk -F: '{print \$1\":\"\$7}' /etc/passwd; find /home /root -path '*/.ssh/authorized_keys' -type f -print 2>/dev/null"
  gsec 42 "PASSWD / SHADOW / GROUP" "ls -l /etc/passwd /etc/shadow /etc/group /etc/gshadow; cat /etc/passwd; cat /etc/group"
  gsec 43 "PASSWORD HASHES / EMPTY PASSWORDS" "awk -F: '\$2==\"\" {print \$1}' /etc/shadow; passwd -S root"
  gsec 44 "LOGIN SHELLS" "cat /etc/shells; awk -F: '\$7 !~ /(nologin|false)$/ {print \$1\":\"\$3\":\"\$7}' /etc/passwd"

  # 45-82: listeners, service files, filesystem, service-specific checks, history and containers.
  gsec 45 "HOSTS.ALLOW / HOSTS.DENY" "ls -l /etc/hosts.allow /etc/hosts.deny 2>/dev/null; cat /etc/hosts.allow 2>/dev/null; cat /etc/hosts.deny 2>/dev/null"
  gsec 46 "UNEXPECTED LISTENERS BY PROCESS" "if command -v lsof >/dev/null; then lsof -i -P -n | grep LISTEN; else ss -lntup; fi"
  gsec 47 "SYSTEMD SERVICE FILES" "find /etc/systemd/system /lib/systemd/system -type f -name '*.service' -print 2>/dev/null | head -180; grep -RniE 'curl|wget|nc |netcat|socat|bash -i|/tmp/|/dev/shm/' /etc/systemd/system /lib/systemd/system 2>/dev/null | head -160"
  gsec 48 "RC.LOCAL" "ls -l /etc/rc.local 2>/dev/null; cat /etc/rc.local 2>/dev/null"
  gsec 49 "KERNEL MODULES" "lsmod | head -180"
  gsec 50 "DISK SPACE" "df -h; df -i; du -ah /home /tmp /var 2>/dev/null | sort -h | tail -50"
  gsec 51 "RECENTLY MODIFIED FILES" "find /etc /usr/local /opt /tmp /var/tmp /home -type f -mtime -1 -ls 2>/dev/null | head -200"
  gsec 52 "FILES WITH CAPABILITIES" "getcap -r / 2>/dev/null | head -180"
  gsec 53 "HIDDEN FILES" "find /home /tmp /var/tmp /dev/shm -type f -name '.*' -ls 2>/dev/null | head -180"
  gsec 54 "ENVIRONMENT / PATH" "printf 'PATH=%s\\n' \"\$PATH\"; for d in \$(printf '%s' \"\$PATH\" | tr : ' '); do [ -d \"\$d\" ] && stat -c '%A %a %U:%G %n' \"\$d\"; done"
  gsec 55 "LD_PRELOAD" "ls -l /etc/ld.so.preload 2>/dev/null; cat /etc/ld.so.preload 2>/dev/null"
  gsec 56 "CRITICAL CONFIG FILES" "ls -l /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers; stat /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers"
  gsec 57 "UNAUTHORIZED MOUNTS / NFS" "cat /etc/fstab; findmnt -t nfs,nfs4 2>/dev/null; systemctl status nfs-server rpcbind --no-pager 2>/dev/null | head -80"
  gsec 58 "SAMBA SHARES" "command -v testparm >/dev/null && testparm -s 2>/dev/null; command -v smbclient >/dev/null && smbclient -L localhost -N 2>/dev/null"
  gsec 59 "WEB SERVER CONFIGURATION" "command -v apache2ctl >/dev/null && apache2ctl -S 2>&1; command -v nginx >/dev/null && nginx -T 2>&1 | head -180"
  gsec 60 "FTP" "dpkg -l | grep -Ei 'ftp|vsftpd' || true; systemctl list-unit-files | grep -i ftp || true; grep -E '^(anonymous_enable|local_enable|anon_root|write_enable|chroot_local_user)=' /etc/vsftpd.conf 2>/dev/null"
  gsec 61 "TELNET" "dpkg -l | grep -i telnet || true; systemctl list-unit-files | grep -i telnet || true"
  gsec 62 "SNMP" "dpkg -l | grep -i snmp || true; systemctl status snmpd --no-pager 2>/dev/null | head -80"
  gsec 63 "PRINTING" "systemctl status cups --no-pager 2>/dev/null | head -80"
  gsec 64 "BLUETOOTH" "systemctl status bluetooth --no-pager 2>/dev/null | head -80"
  gsec 65 "AVAHI / MDNS" "systemctl status avahi-daemon --no-pager 2>/dev/null | head -80"
  gsec 66 "MODERN NETWORK SERVICES" "systemctl --type=service --state=running --no-pager; ss -lntup"
  gsec 67 "SECURITY-RELEVANT KERNEL NETWORK SETTINGS" "sysctl net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.tcp_syncookies net.ipv4.tcp_rfc1337 2>/dev/null"
  gsec 68 "TIME / NTP" "timedatectl; timedatectl show-timesync 2>/dev/null"
  gsec 69 "HOSTNAME" "hostnamectl 2>/dev/null || hostname"
  gsec 70 "ACTIVE USER SESSIONS" "who; w; loginctl list-sessions 2>/dev/null"
  gsec 71 "LOGIN HISTORY" "last -a -n 40; lastlog | head -120; lastb -n 40 2>/dev/null"
  gsec 72 "AUTHORIZED SSH USERS" "grep -Ei 'AllowUsers|AllowGroups|DenyUsers|DenyGroups' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null"
  gsec 73 "SSH HOST KEYS" "ls -la /etc/ssh; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null || true"
  gsec 74 "SSH CONFIG OVERRIDES" "ls -la /etc/ssh/sshd_config.d 2>/dev/null; grep -RniE 'PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|AllowUsers|AllowGroups|X11Forwarding' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null"
  gsec 75 "FIREWALL RULES DIRECTLY" "iptables -L -n -v 2>/dev/null | head -150; nft list ruleset 2>/dev/null | head -180; ufw status numbered 2>/dev/null"
  gsec 76 "NETWORK MANAGER" "systemctl status NetworkManager --no-pager 2>/dev/null | head -80; nmcli device status 2>/dev/null; nmcli connection show 2>/dev/null"
  gsec 77 "PACKAGE HISTORY" "grep -iE 'install|remove|upgrade' /var/log/dpkg.log 2>/dev/null | tail -100; tail -150 /var/log/apt/history.log 2>/dev/null"
  gsec 78 "USER COMMAND HISTORY" "find /home -maxdepth 2 -name .bash_history -type f -print 2>/dev/null; for f in /home/*/.bash_history; do [ -f \"\$f\" ] && { echo ===\$f===; tail -80 \"\$f\"; }; done"
  gsec 79 "RECENTLY CREATED USERS" "grep -Ei 'useradd|adduser|new user' /var/log/auth.log /var/log/syslog 2>/dev/null | tail -100"
  gsec 80 "UNEXPECTED ADMIN GROUP MEMBERS" "getent group sudo; getent group adm; getent group root; getent group docker; getent group lxd; getent group disk; getent group shadow"
  gsec 81 "DOCKER / CONTAINERS" "systemctl status docker containerd --no-pager 2>/dev/null | head -100; command -v docker >/dev/null && docker ps -a 2>/dev/null"
  gsec 82 "VIRTUALIZATION TOOLS" "dpkg -l | grep -Ei 'virtualbox|vmware|qemu|libvirt|spice|open-vm-tools' || true; systemd-detect-virt 2>/dev/null"

  # 83-104: environment, integrity and all post-hardening verification chains.
  gsec 83 "SUSPICIOUS ENVIRONMENT VARIABLES" "env | sort; for u in $AUTHORIZED_USERS $ADMIN_USERS; do id \"\$u\" >/dev/null 2>&1 && { echo ===\$u===; sudo -u \"\$u\" env 2>/dev/null | sort | head -100; }; done"
  gsec 84 "PROFILE / SHELL CONFIG" "cat /etc/profile; ls -la /etc/profile.d; grep -RniE 'curl|wget|nc |netcat|socat|bash -i|python|perl|/tmp|/dev/shm' /etc/profile /etc/profile.d /etc/bash.bashrc 2>/dev/null | head -180"
  gsec 85 "BINARY LOCATIONS" "for c in nc netcat ncat socat wget curl python python3 perl; do printf '%-10s ' \"\$c\"; command -v \"\$c\" || true; done"
  gsec 86 "IMPORTANT CONFIG HASHES" "sha256sum /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers 2>/dev/null"
  gsec 87 "WORLD-READABLE SENSITIVE FILES" "find /etc -type f \\( -name '*shadow*' -o -name '*gshadow*' \\) -perm -0004 -ls 2>/dev/null; ls -l /etc/shadow /etc/gshadow"
  gsec 88 "GSHADOW" "ls -l /etc/gshadow; getent gshadow 2>/dev/null | head -100"
  gsec 89 "SUDOERS.D" "ls -la /etc/sudoers.d; for f in /etc/sudoers.d/*; do [ -f \"\$f\" ] && { echo ===\$f===; sed -n '1,120p' \"\$f\"; }; done; visudo -c 2>&1"
  gsec 90 "SYSTEMD SECURITY FEATURES" "for s in ssh vsftpd NetworkManager; do systemctl cat \"\$s\" 2>/dev/null | head -80; systemd-analyze security \"\$s\" 2>/dev/null | head -25; done"
  gsec 91 "BOOT / KERNEL ERRORS" "dmesg --level=err,warn 2>/dev/null | tail -120; journalctl -b -p warning --no-pager | tail -120"
  gsec 92 "DISK / FILESYSTEM ERRORS" "journalctl -k --no-pager | grep -Ei 'error|fail|corrupt' | tail -120"
  gsec 93 "UNEXPECTED NETWORK ROUTES" "ip route; ip -6 route"
  gsec 94 "ARP / NEIGHBOR TABLE" "ip neigh"
  gsec 95 "POST-HARDENING LISTENING PORTS" "ss -lntup"
  gsec 96 "POST-HARDENING SERVICES" "systemctl --type=service --state=running --no-pager; systemctl --failed --no-pager"
  gsec 97 "POST-HARDENING FIREWALL" "ufw status verbose 2>/dev/null; ufw status numbered 2>/dev/null"
  gsec 98 "POST-HARDENING SSH" "sshd -t 2>&1 || true; systemctl status ssh --no-pager 2>/dev/null | head -80; ss -lntp | grep ':22' || true"
  gsec 99 "POST-HARDENING USERS" "getent passwd; getent group sudo; awk -F: '\$3==0 {print \$1}' /etc/passwd"
  gsec 100 "POST-HARDENING PASSWORD STATUS" "passwd -S root; for u in $AUTHORIZED_USERS $ADMIN_USERS; do id \"\$u\" >/dev/null 2>&1 && { passwd -S \"\$u\"; chage -l \"\$u\"; }; done"
  gsec 101 "FINAL MALWARE / BACKDOOR CHECK" "ps aux --sort=-%cpu | head -30; ss -lntup; find /tmp /var/tmp /dev/shm -type f -executable -ls 2>/dev/null | head -160; find /home -type f -executable -ls 2>/dev/null | head -160; find /etc/systemd/system -type f -ls 2>/dev/null | head -160; crontab -l 2>/dev/null; crontab -l -u root 2>/dev/null"
  gsec 102 "FINAL FORENSICS CHECK" "last -n 30; lastlog | head -100; lastb -n 30 2>/dev/null; journalctl -p err -b --no-pager | tail -100; grep -i failed /var/log/auth.log 2>/dev/null | tail -100"
  gsec 103 "FINAL PACKAGE CHECK" "apt list --upgradable 2>/dev/null; dpkg -l | grep '^ii' | head -200; dpkg -l | grep -Ei 'netcat|nmap|hydra|john|aircrack|metasploit|ettercap|nikto|sqlmap|ophcrack|xprobe|doona' || true"
  gsec 104 "FINAL SYSTEM HEALTH" "systemctl --failed --no-pager; df -h; free -h; uptime; journalctl -p err -b --no-pager | tail -50"
  gsec 105 "COMMANDS TO REMEMBER" "printf '%s\\n' 'users:getent passwd/getent group/id/passwd/chage' 'services:systemctl status/start/stop/enable/disable' 'network:ss/ip/ufw' 'files:find/stat/getcap' 'logs:last/journalctl' 'packages:apt/dpkg'"
  gsec 106 "FAST 15-MINUTE CHECKLIST" "printf 'Users/admins:\\n'; awk -F: '\$3>=1000&&\$3<65534{print \$1}' /etc/passwd; getent group sudo; printf 'UID0:\\n'; awk -F: '\$3==0{print \$1}' /etc/passwd; printf 'SSH/UFW/services/ports:\\n'; sshd -t 2>&1 || true; ufw status 2>/dev/null; ss -lntup; systemctl --failed --no-pager; apt list --upgradable 2>/dev/null | head -80"
  gsec 107 "IMPORTANT CYBERPATRIOT RULE" "echo 'README -> users -> required services/software -> policy -> malware -> services -> network -> firewall -> permissions -> updates -> forensics -> final verification. Do not blindly destroy required functionality.'"
  gsec 108 "CHANGE LOG" "cat '$CHANGELOG' 2>/dev/null; echo 'Full change log path: $CHANGELOG'"

  # High-confidence verification/remediation chain after all audits.
  echo -e "\n${G}Guide remediation/verification chain:${N}"
  chmod 1777 /tmp /var/tmp 2>/dev/null || true
  chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true
  chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
  sed -i -E 's/[[:space:]]+nullok(_secure)?//g' /etc/pam.d/common-auth /etc/pam.d/common-password 2>/dev/null || true
  if command -v ufw >/dev/null 2>&1; then ufw --force enable >/dev/null 2>&1 || true; fi
  if systemctl list-unit-files apparmor.service >/dev/null 2>&1; then systemctl enable --now apparmor >/dev/null 2>&1 || true; fi
  if systemctl list-unit-files systemd-timesyncd.service >/dev/null 2>&1; then systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || true; fi

  local u home primary
  for u in $AUTHORIZED_USERS $ADMIN_USERS; do
    id "$u" >/dev/null 2>&1 || continue
    home=$(getent passwd "$u" | cut -d: -f6)
    primary=$(id -gn "$u" 2>/dev/null || echo "$u")
    if [ -d "$home/.ssh" ]; then
      chown -R "$u:$primary" "$home/.ssh" 2>/dev/null || true
      chmod 700 "$home/.ssh" 2>/dev/null || true
      [ -f "$home/.ssh/authorized_keys" ] && chmod 600 "$home/.ssh/authorized_keys" 2>/dev/null || true
    fi
  done

  # Verify core high-confidence controls after correction.
  {
    echo
    echo "=== POST-AUDIT HIGH-CONFIDENCE VERIFICATION ==="
    stat -c '/tmp %a %U:%G' /tmp
    stat -c '/var/tmp %a %U:%G' /var/tmp
    ls -l /etc/shadow /etc/gshadow
    passwd -S root
    grep -nE 'pam_unix|pam_faillock|nullok' /etc/pam.d/common-auth /etc/pam.d/common-password 2>/dev/null
    ufw status verbose 2>/dev/null || true
    systemctl is-active apparmor 2>/dev/null || true
    timedatectl 2>/dev/null || true
  } >> "$GUIDE_REPORT" 2>&1

  echo "Guide report saved to: $GUIDE_REPORT"
  echo "Ambiguous/security-review findings remain in: $FINDINGS"
}


# ---------------------------------------------------------------------
# FINAL POST-REMEDIATION RECHECK
# ---------------------------------------------------------------------
sec_final_sweep() {
  echo -e "\n${Y}=== Final Recheck: Accounts, Core Permissions, Firewall & Residual Audit ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then return 0; fi

  [ -f /etc/passwd ] && { chown root:root /etc/passwd 2>/dev/null || true; chmod 644 /etc/passwd 2>/dev/null || true; }
  [ -f /etc/group ] && { chown root:root /etc/group 2>/dev/null || true; chmod 644 /etc/group 2>/dev/null || true; }
  for f in /etc/shadow /etc/gshadow; do
    [ -f "$f" ] || continue
    chown root:shadow "$f" 2>/dev/null || chown root:root "$f" 2>/dev/null || true
    chmod 640 "$f" 2>/dev/null || true
  done
  [ -d /tmp ] && chmod 1777 /tmp 2>/dev/null || true
  [ -d /var/tmp ] && chmod 1777 /var/tmp 2>/dev/null || true

  while IFS= read -r u; do
    [ -n "$u" ] || continue
    ext_is_operator "$u" && { finding "Review active sudo account $u manually"; continue; }
    passwd -l "$u" >/dev/null 2>&1 || true
    usermod -s /usr/sbin/nologin "$u" >/dev/null 2>&1 || true
    finding "Disabled non-root UID 0 account during final sweep: $u"
  done < <(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd)
  while IFS=: read -r u hash rest; do
    [ -n "$u" ] && [ -z "$hash" ] || continue
    ext_is_operator "$u" && { finding "Review active sudo account $u manually"; continue; }
    passwd -l "$u" >/dev/null 2>&1 || true
    finding "Locked empty-password account during final sweep: $u"
  done < /etc/shadow

  if command -v visudo >/dev/null 2>&1; then
    if visudo -c >/dev/null 2>&1; then
      chmod 440 /etc/sudoers 2>/dev/null || true
      [ -d /etc/sudoers.d ] && find /etc/sudoers.d -maxdepth 1 -type f -exec chown root:root {} + -exec chmod 440 {} + 2>/dev/null || true
      log "Sudoers syntax valid; secured drop-in file permissions"
    else
      warn "Sudoers syntax check failed; preserved files for manual repair"
    fi
  fi

  if [ "$FIREWALL_REQUIRED" = "yes" ]; then
    ensure_ufw_active && log "Reasserted required UFW defaults and README port rules" || warn "UFW could not be reasserted during final sweep"
  fi
  if [ "$SSH_REQUIRED" = "yes" ] && command -v sshd >/dev/null 2>&1; then
    if [ "$SSH_ROOT_LOGIN_POLICY" = "no" ]; then
      if ensure_ssh_root_disabled && sshd -t >/dev/null 2>&1; then
        systemctl reload ssh.service >/dev/null 2>&1 || systemctl reload sshd.service >/dev/null 2>&1 || true
        log "Required SSH configuration passed final validation with root login disabled"
      else
        warn "Final SSH validation failed; left the running daemon untouched"
      fi
    elif sshd -t >/dev/null 2>&1; then
      log "Required SSH configuration passed final syntax validation; kept README root-login policy"
    else
      warn "Final SSH validation failed; left the running daemon untouched"
    fi
  fi

  sysctl --system >> "$LOG" 2>&1 || warn "One or more sysctl settings could not be reloaded"
  (ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null || true) > "$REPORT_DIR"/final-listeners.txt
  if [ "${FULL_AUDIT:-no}" = "yes" ] && command -v dpkg >/dev/null 2>&1; then
    dpkg --verify 2>/dev/null | head -n 200 > "$REPORT_DIR"/dpkg-integrity-final.txt || true
  fi
  log "Completed final account, permission, firewall, sysctl, SSH, listener, and package-integrity sweep"
}

# 18. POST-RUN SYSTEM HEALTH CHECK
# ---------------------------------------------------------------------
sec_health() {
  echo -e "\n${Y}=== Module 19: Post-Run System Health Check ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then
    log "skipped: no network/changes in self-test"
    return 0
  fi

  local p_cnt=0 f_cnt=0 s_cnt=0

  check_h() {
    local name="$1" status="$2" note="$3"
    if [ "$status" = "PASS" ]; then
      echo -e "  [ ${G}PASS${N} ] $name"
      p_cnt=$((p_cnt + 1))
    elif [ "$status" = "FAIL" ]; then
      echo -e "  [ ${R}FAIL${N} ] $name ($note)"
      f_cnt=$((f_cnt + 1))
    else
      echo -e "  [ ${Y}SKIP${N} ] $name ($note)"
      s_cnt=$((s_cnt + 1))
    fi
    echo "$(date +%T) [HEALTH $status] $name ${note:-}" >> "$LOG" 2>/dev/null
    return 0
  }

  # 1. Required services active
  if [ "$SSH_REQUIRED" = "yes" ]; then
    if systemctl is-active ssh >/dev/null 2>&1 || systemctl is-active sshd >/dev/null 2>&1 || systemctl is-active ssh.socket >/dev/null 2>&1 || systemctl is-active sshd.socket >/dev/null 2>&1; then
      check_h "SSH Service Active" "PASS"
    else
      check_h "SSH Service Active" "FAIL" "service not running"
    fi
  else
    check_h "SSH Service Active" "SKIP" "SSH not required"
  fi

  if [ "$REQ_APACHE" = "yes" ]; then
    if systemctl is-active apache2 >/dev/null 2>&1; then check_h "Apache Service Active" "PASS"
    else check_h "Apache Service Active" "FAIL" "apache2 inactive"; fi
  fi

  if [ "$REQ_NGINX" = "yes" ]; then
    if systemctl is-active nginx >/dev/null 2>&1; then check_h "Nginx Service Active" "PASS"
    else check_h "Nginx Service Active" "FAIL" "nginx inactive"; fi
  fi

  if [ "$REQ_FTP" = "yes" ]; then
    if systemctl is-active vsftpd >/dev/null 2>&1 || systemctl is-active proftpd >/dev/null 2>&1 || systemctl is-active pure-ftpd >/dev/null 2>&1; then
      check_h "Required FTP service active (VSFTPD/ProFTPD/Pure-FTPd)" "PASS"
    else
      check_h "Required FTP service active (VSFTPD/ProFTPD/Pure-FTPd)" "FAIL" "no supported FTP daemon is active"
    fi
  fi

  if [ "$REQ_SAMBA" = "yes" ]; then
    if systemctl is-active smbd >/dev/null 2>&1; then check_h "Samba Service Active" "PASS"
    else check_h "Samba Service Active" "FAIL" "smbd inactive"; fi
  fi

  if [ "$REQ_MYSQL" = "yes" ]; then
    if systemctl is-active mysql >/dev/null 2>&1 || systemctl is-active mariadb >/dev/null 2>&1 || systemctl is-active mysqld >/dev/null 2>&1; then check_h "MySQL/MariaDB Service Active" "PASS"
    else check_h "MySQL/MariaDB Service Active" "FAIL" "database inactive"; fi
  fi

  if [ "$REQ_POSTGRESQL" = "yes" ]; then
    if systemctl is-active postgresql >/dev/null 2>&1 || systemctl list-units --type=service --state=active --no-legend 2>/dev/null | awk '$1 ~ /^postgresql(@|-[0-9])/' | grep -q .; then
      check_h "PostgreSQL Service Active" "PASS"
    else
      check_h "PostgreSQL Service Active" "FAIL" "no PostgreSQL service/cluster is active"
    fi
  fi

  # 2. Required ports listening
  if [ "$SSH_REQUIRED" = "yes" ]; then
    if ss -H -ltn 2>/dev/null | awk -v p="$SSH_PORT" '$4 ~ (":" p "$") {found=1} END {exit !found}' || systemctl is-active --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet sshd.socket 2>/dev/null; then
      check_h "SSH listener/socket active on configured port $SSH_PORT" "PASS"
    else
      check_h "SSH listener/socket active on configured port $SSH_PORT" "FAIL" "no TCP listener or socket activation found"
    fi
  fi

  if [ "$FIREWALL_REQUIRED" = "yes" ]; then
    for port_entry in $UFW_ALLOW; do
      if ufw_allow_rule_present "$port_entry"; then
        check_h "UFW allow rule present: $port_entry" "PASS"
      else
        check_h "UFW allow rule present: $port_entry" "FAIL" "rule/profile not found in ufw status"
      fi
    done
    for port_entry in $UFW_DENY; do
      if ufw_deny_rule_present "$port_entry"; then
        check_h "UFW deny rule present: $port_entry" "PASS"
      else
        check_h "UFW deny rule present: $port_entry" "FAIL" "deny/reject rule not found in ufw status"
      fi
    done
    if [ -n "$UFW_RAW_RULES" ]; then
      IFS=';' read -ra health_raw_rules <<< "$UFW_RAW_RULES"
      for raw_rule in "${health_raw_rules[@]}"; do
        raw_rule=$(trim_ws "$raw_rule")
        [ -n "$raw_rule" ] || continue
        if ufw_raw_rule_present "$raw_rule"; then
          check_h "Custom UFW rule present: $raw_rule" "PASS"
        else
          check_h "Custom UFW rule present: $raw_rule" "FAIL" "rule not found in ufw show added"
        fi
      done
    fi
    ufw_verbose=$(ufw status verbose 2>/dev/null || true)
    if printf '%s\n' "$ufw_verbose" | grep -Eqi 'Default:[[:space:]]*deny[[:space:]]*\(incoming\)'; then
      check_h "UFW default inbound policy denies traffic" "PASS"
    else
      check_h "UFW default inbound policy denies traffic" "FAIL" "expected default deny incoming"
    fi
    if printf '%s\n' "$ufw_verbose" | grep -Eqi 'Default:.*allow[[:space:]]*\(outgoing\)'; then
      check_h "UFW default outbound policy allows updates/competition traffic" "PASS"
    else
      check_h "UFW default outbound policy allows updates/competition traffic" "FAIL" "expected default allow outgoing"
    fi
  else
    check_h "UFW policy matches README" "SKIP" "firewall explicitly marked not required"
  fi

  # 3. sshd -t configuration syntax
  if command -v sshd >/dev/null 2>&1; then
    if sshd -t >/dev/null 2>&1; then check_h "sshd Configuration Syntax (sshd -t)" "PASS"
    else check_h "sshd Configuration Syntax (sshd -t)" "FAIL" "syntax error in sshd_config"; fi
  else
    check_h "sshd Configuration Syntax (sshd -t)" "SKIP" "sshd binary not present"
  fi

  # 4. visudo -c sudoers validity
  if command -v visudo >/dev/null 2>&1; then
    if visudo -cf /etc/sudoers >/dev/null 2>&1; then check_h "Sudoers Syntax Validation (visudo -c)" "PASS"
    else check_h "Sudoers Syntax Validation (visudo -c)" "FAIL" "corrupted sudoers file"; fi
  else
    check_h "Sudoers Syntax Validation (visudo -c)" "SKIP" "visudo command missing"
  fi

  # 5. Authorized users exist
  for u in $AUTHORIZED_USERS; do
    if id -u "$u" >/dev/null 2>&1; then check_h "Authorized User Exists: $u" "PASS"
    else check_h "Authorized User Exists: $u" "FAIL" "user $u not found in passwd"; fi
  done

  local required_service service_candidates
  for required_service in $KEEP_SERVICES; do
    service_candidates=$(health_service_candidates "$required_service") || continue
    if health_service_active "$service_candidates"; then
      check_h "README-required service active: $required_service" "PASS"
    else
      check_h "README-required service active: $required_service" "FAIL" "none of: $service_candidates"
    fi
  done
  for pkg in $REQUIRED_SOFTWARE; do
    if installed_pkg "$pkg"; then check_h "README-required package installed: $pkg" "PASS"
    else check_h "README-required package installed: $pkg" "FAIL" "package is missing"; fi
  done

  # 6. sudo/su sanity per admin
  for a in $ADMIN_USERS; do
    if id -nG "$a" 2>/dev/null | grep -E -q '(^|[[:space:]])(sudo|admin)([[:space:]]|$)'; then
      check_h "Admin Sudo Membership: $a" "PASS"
    else
      check_h "Admin Sudo Membership: $a" "FAIL" "admin $a not in sudo/admin group"
    fi
  done

  # 7. UFW status
  if [ "$FIREWALL_REQUIRED" != "yes" ]; then
    check_h "UFW Firewall Active" "SKIP" "firewall explicitly marked not required"
  elif command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    check_h "UFW Firewall Active" "PASS"
  else
    check_h "UFW Firewall Active" "FAIL" "UFW inactive or missing"
  fi

  echo -e "\n${G}Health Check Summary: $p_cnt PASS | $f_cnt FAIL | $s_cnt SKIP${N}"
}

# ---------------------------------------------------------------------
# 19. KNOWN / RECURRING CYBERPATRIOT POINT-TARGET VERIFICATION
# ---------------------------------------------------------------------
sec_known_points() {
  echo -e "\n${Y}=== Module 20: Recurring CyberPatriot Point Coverage Check ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then return 0; fi
  local pass=0 fail=0 note=0 u g unexpected installed candidate ext found

  kp_pass() { echo -e "  [ ${G}PASS${N} ] $1"; pass=$((pass + 1)); }
  kp_fail() { echo -e "  [ ${R}FAILED${N} ] $1"; fail=$((fail + 1)); finding "$1"; }
  kp_note() { echo -e "  [ ${Y}NOTE${N} ] $1"; note=$((note + 1)); }

  echo "--- Accounts / admins ---"
  for u in $AUTHORIZED_USERS; do id "$u" &>/dev/null && kp_pass "Authorized user exists: $u" || kp_fail "Authorized user missing: $u"; done
  for u in $ADMIN_USERS; do
    if id "$u" &>/dev/null && id -nG "$u" 2>/dev/null | grep -Eq '(^|[[:space:]])sudo([[:space:]]|$)'; then kp_pass "Authorized admin has sudo: $u"; else kp_fail "Authorized admin lacks sudo or is missing: $u"; fi
  done
  unexpected=""
  if getent group sudo >/dev/null; then
    for u in $(getent group sudo | cut -d: -f4 | tr ',' ' '); do inlist "$u" "$ADMIN_USERS" || unexpected="$unexpected $u"; done
  fi
  [ -z "${unexpected// }" ] && kp_pass "No unexpected sudo-group administrators" || kp_fail "Unexpected sudo administrators:$unexpected"

  local unauthorized=""
  for u in $(awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd); do inlist "$u" "$AUTHORIZED_USERS $ADMIN_USERS" || unauthorized="$unauthorized $u"; done
  [ -z "${unauthorized// }" ] && kp_pass "No unauthorized interactive users remain" || kp_fail "Unauthorized interactive users remain:$unauthorized"

  local required_service service_candidates
  for required_service in $KEEP_SERVICES; do
    service_candidates=$(health_service_candidates "$required_service") || continue
    if health_service_active "$service_candidates"; then
      kp_pass "README-required service active: $required_service"
    else
      kp_fail "README-required service inactive or missing: $required_service (expected one of: $service_candidates)"
    fi
  done

  # Force password change flag = shadow last-change field 0.
  for u in $FORCE_CHANGE_USERS; do
    if [ "$(getent shadow "$u" 2>/dev/null | cut -d: -f3)" = "0" ]; then kp_pass "$u must change password at next login"; else kp_fail "$u is not flagged to change password at next login"; fi
  done

  # Default minimum password age and PAM quality/history.
  grep -Eq "^[[:space:]]*PASS_MIN_DAYS[[:space:]]+$MIN_DAYS([[:space:]]|$)" /etc/login.defs && kp_pass "Default minimum password age = $MIN_DAYS" || kp_fail "PASS_MIN_DAYS is not $MIN_DAYS"
  grep -q 'pam_pwhistory.so' /etc/pam.d/common-password 2>/dev/null && kp_pass "Password history module enabled" || kp_fail "pam_pwhistory not present"
  grep -Eq "^[[:space:]]*minlen[[:space:]]*=[[:space:]]*$MIN_LEN" /etc/security/pwquality.conf 2>/dev/null && kp_pass "Password minimum length = $MIN_LEN" || kp_fail "pwquality minlen is not $MIN_LEN"

  echo "--- Firewall / services ---"
  if [ "$FIREWALL_REQUIRED" != "yes" ]; then
    kp_note "UFW firewall state follows README policy (not required)"
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    kp_pass "UFW firewall enabled"
  else
    kp_fail "UFW firewall is not active"
  fi
  if [ "$REQ_FTP" != "yes" ]; then
    if ! systemctl is-active --quiet vsftpd 2>/dev/null && ! systemctl is-active --quiet proftpd 2>/dev/null && ! systemctl is-active --quiet pure-ftpd 2>/dev/null; then kp_pass "FTP services disabled/not running"; else kp_fail "FTP service still running though not required"; fi
  fi
  if [ "$REQ_APACHE" != "yes" ]; then
    if ! systemctl is-active --quiet apache2 2>/dev/null; then kp_pass "Apache disabled/not running"; else kp_fail "Apache still running though not required"; fi
  fi

  echo "--- Updates / Chromium ---"
  if [ "$MINT_AUTO_UPDATES" = "yes" ]; then
    grep -q 'APT::Periodic::Update-Package-Lists "1";' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null && kp_pass "Automatic package-list refresh enabled" || kp_fail "Automatic package-list refresh not enabled"
    grep -q 'APT::Periodic::Unattended-Upgrade "1";' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null && kp_pass "Unattended upgrades enabled" || kp_fail "Unattended upgrades not enabled"
  else
    kp_note "Automatic updates remain per README policy (disabled)"
  fi
  for pkg in chromium chromium-browser google-chrome-stable; do
    if installed_pkg "$pkg"; then
      installed=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null)
      candidate=$(apt-cache policy "$pkg" 2>/dev/null | awk '/Candidate:/ {print $2; exit}')
      if [ -n "$candidate" ] && [ "$candidate" != '(none)' ] && [ "$installed" = "$candidate" ]; then kp_pass "$pkg is at APT candidate version ($installed)"; else kp_note "$pkg installed=$installed candidate=${candidate:-unknown}; verify update status"; fi
    fi
  done

  echo "--- Prohibited software / files ---"
  for pkg in nmap ophcrack ophcrack-cli; do installed_pkg "$pkg" && kp_fail "Prohibited package still installed: $pkg" || kp_pass "Prohibited package absent: $pkg"; done
  for ext in $PROHIBITED_MEDIA_EXTS; do
    found=$(find /home /root -xdev -type f -iname "*.$ext" -not -name 'Forensics*' -not -name 'README*' 2>/dev/null | head -n 1)
    [ -z "$found" ] && kp_pass "No prohibited .$ext files found" || kp_fail "Prohibited .$ext file remains: $found"
  done

  echo "--- SSH / browser ---"
  if [ "$SSH_REQUIRED" = "yes" ]; then
    if [ "$SSH_ROOT_LOGIN_POLICY" = "no" ]; then
      if command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null | grep -Eq '^permitrootlogin no$'; then kp_pass "SSH root login disabled"; else kp_fail "Required SSH is missing or PermitRootLogin is not effectively 'no'"; fi
    else
      kp_note "SSH root-login state follows the explicit README policy"
    fi
  else
    if ! systemctl is-active --quiet ssh.service 2>/dev/null && ! systemctl is-active --quiet ssh.socket 2>/dev/null && ! systemctl is-active --quiet sshd.service 2>/dev/null; then kp_pass "SSH service/socket disabled because it is not required"; else kp_fail "SSH is active though README input says it is not required"; fi
  fi
  if [ "$HARDEN_BROWSER" = "yes" ]; then
    if grep -Rqs '"DefaultPopupsSetting"[[:space:]]*:[[:space:]]*2' /etc/chromium/policies/managed /etc/chromium-browser/policies/managed /etc/opt/chrome/policies/managed 2>/dev/null; then kp_pass "Chromium/Chrome pop-ups blocked by managed policy"; else kp_fail "Chromium/Chrome pop-up blocking policy missing"; fi
    if grep -Rqs '"SafeBrowsingEnabled"[[:space:]]*:[[:space:]]*true' /etc/chromium/policies/managed /etc/chromium-browser/policies/managed /etc/opt/chrome/policies/managed 2>/dev/null; then kp_pass "Chromium/Chrome Safe Browsing enforced"; else kp_fail "Chromium/Chrome Safe Browsing policy missing"; fi
  fi

  echo "--- Desktop / high-confidence persistence ---"
  grep -q 'idle-delay=uint32 300' /etc/dconf/db/local.d/00-cp-desktop-security 2>/dev/null && kp_pass "Desktop idle lock configured for 5 minutes" || kp_note "System-wide 5-minute idle lock not confirmed"
  grep -q 'autorun-never=true' /etc/dconf/db/local.d/00-cp-desktop-security 2>/dev/null && kp_pass "Removable-media autorun disabled" || kp_note "Removable-media autorun setting not confirmed"
  local badsuid_found="" f
  for f in /usr/bin/find /usr/bin/vim /usr/bin/vim.basic /usr/bin/nano /usr/bin/bash /usr/bin/dash /usr/bin/python3 /usr/bin/perl /usr/bin/awk /usr/bin/gawk /usr/bin/less; do [ -f "$f" ] && [ -u "$f" ] && badsuid_found="$badsuid_found $f"; done
  [ -z "$badsuid_found" ] && kp_pass "No known-dangerous SUID escalation binaries detected" || kp_fail "Dangerous SUID binaries remain:$badsuid_found"
  if grep -RqE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit\.so' /etc/pam.d 2>/dev/null; then kp_fail "PAM pam_permit authentication bypass is present"; else kp_pass "No obvious pam_permit authentication bypass"; fi
  if [ "$HARDEN_BROWSER" = "yes" ] && { installed_pkg firefox || command -v firefox >/dev/null 2>&1; }; then
    [ -f /etc/firefox/policies/policies.json ] && kp_pass "Firefox security policy present" || kp_fail "Firefox security policy missing"
  fi

  echo -e "\n${G}Recurring-point verification: $pass PASS | $fail FAILED | $note NOTE${N}"
  echo "FAILED means the requested final state could not be reached after the remediation modules ran; see the findings/log for the blocking reason."
}

# ---------------------------------------------------------------------
# 21. FINAL SYSTEM VERIFICATION PRINTOUT
# ---------------------------------------------------------------------
sec_verify() {
  echo -e "\n${Y}=== Module 21: Final System Verification Report ===${N}"
  if [ "$SELF_TEST" = "yes" ]; then
    log "skipped: no network/changes in self-test"
    return 0
  fi

  # 1. Failed units
  echo -e "\n${G}[*] Systemd Failed Units:${N}"
  local failed_units
  failed_units=$(systemctl --failed --no-legend 2>/dev/null || true)
  if [ -z "$failed_units" ]; then
    echo -e "  [ ${G}PASS${N} ] No failed systemd units"
  else
    echo -e "  [ ${R}FAIL${N} ] Detected failed systemd units:"
    echo "$failed_units"
  fi

  # 2. Listening ports
  echo -e "\n${G}[*] Active Listening Ports (TCP/UDP):${N}"
  if command -v ss >/dev/null 2>&1; then
    ss -tulnp 2>/dev/null | grep LISTEN || true
    echo -e "  [ ${G}PASS${N} ] Captured active listening sockets"
  else
    echo -e "  [ ${Y}SKIP${N} ] ss command not found"
  fi

  # 3. Sudo group members
  echo -e "\n${G}[*] Administrative Group Members:${N}"
  local sudo_members
  sudo_members=$(getent group sudo 2>/dev/null | cut -d: -f4)
  local admin_members
  admin_members=$(getent group admin 2>/dev/null | cut -d: -f4)
  echo "  sudo  : ${sudo_members:-none}"
  [ -n "$admin_members" ] && echo "  admin : $admin_members"
  echo -e "  [ ${G}PASS${N} ] Verified administrative group memberships"

  # 4. UID 0 accounts
  echo -e "\n${G}[*] UID 0 Superuser Accounts:${N}"
  local uid_zeros
  uid_zeros=$(awk -F: '($3 == 0) { print $1 }' /etc/passwd)
  echo "  Accounts with UID 0: $(echo "$uid_zeros" | tr '\n' ' ')"
  if [ "$uid_zeros" = "root" ]; then
    echo -e "  [ ${G}PASS${N} ] Only root possesses UID 0"
  else
    echo -e "  [ ${R}FAIL${N} ] Unauthorized UID 0 superuser accounts present: $uid_zeros"
  fi

  # 5. UFW status
  echo -e "\n${G}[*] Firewall (UFW) Status & Rules:${N}"
  if command -v ufw >/dev/null 2>&1; then
    ufw status verbose 2>/dev/null || true
    echo -e "  [ ${G}PASS${N} ] Captured UFW active ruleset"
  else
    echo -e "  [ ${Y}SKIP${N} ] UFW not installed"
  fi

  # 6. Effective sshd -T values
  echo -e "\n${G}[*] Effective SSH Server Configurations (sshd -T):${N}"
  if command -v sshd >/dev/null 2>&1; then
    sshd -T 2>/dev/null | grep -E '^(permitrootlogin|protocol|passwordauthentication|x11forwarding|maxauthtries|clientaliveinterval|allowusers)' || true
    echo -e "  [ ${G}PASS${N} ] Inspected active SSH daemon configuration"
  else
    echo -e "  [ ${Y}SKIP${N} ] SSH server not installed"
  fi

  # 7. Upgradable packages
  echo -e "\n${G}[*] Remaining Upgradable Packages:${N}"
  if command -v apt >/dev/null 2>&1; then
    local up_pkgs
    up_pkgs=$(apt list --upgradable 2>/dev/null | grep -v 'Listing...' || true)
    local up_cnt
    up_cnt=$(echo "$up_pkgs" | grep -c . || true)
    if [ "$up_cnt" -eq 0 ]; then
      echo -e "  [ ${G}PASS${N} ] System is fully updated (0 packages upgradable)"
    else
      echo -e "  [ ${Y}NOTE${N} ] $up_cnt package(s) available for upgrade"
    fi
  else
    echo -e "  [ ${Y}SKIP${N} ] apt package manager unavailable"
  fi
}

# =====================================================================
# SECTION X: EXTENSION PACK (CPX) - AGGRESSIVE, SCORE-FOCUSED REMEDIATION
# ---------------------------------------------------------------------
# Built into this file (nothing else to download). Entry points in the run list:
#   sec_ext_early      - clears immutable/append-only flags before the account modules
#   sec_ext_pre        - APT trust / proxy / hold / pin repair before upgrades
#   sec_ext_aggressive - accounts, SUID/capabilities, PAM, persistence,
#                        processes, hosts, service configs, sysctl, audit,
#                        display manager, firewall, packages, permissions,
#                        GRUB command line and binary integrity
#   sec_ext_health     - read-back verification of the extension items
# Every change  -> /var/log/cp-ext/changes.tsv
# Manual items  -> /var/log/cp-ext/manual-checklist.txt
# Backups       -> <rollback dir>/ext-files/<path>, quarantine -> ext-quarantine/<path>
# =====================================================================
CPX_TS="$(date +%Y%m%d-%H%M%S 2>/dev/null || echo now)"
CPX_DIR="/var/log/cp-ext"
CPX_LEDGER="$CPX_DIR/changes.tsv"
CPX_CHECKLIST="$CPX_DIR/manual-checklist.txt"
CPX_HEALTH_REPORT="$CPX_DIR/health.txt"
CPX_PWFILE="/root/cp-ext-generated-passwords.txt"
CPX_BACKUP_DIR="${RB_DIR:-/var/backups/cp-ext-$CPX_TS}"
CPX_CHANGES=0
CPX_TODOS=0
CPX_FAILS=0
CPX_RAN="no"
CPX_OUT=""
CPX_CRON_SYS="no"
CPX_PW_RESET_DONE=" "
CPX_CYAN=$'\033[1;36m'
AGGRESSIVE_AUTO="${AGGRESSIVE_AUTO:-yes}"
SAMBA_GUEST_OK="${SAMBA_GUEST_OK:-no}"
CPX_REF_BINS=()
CPX_REF_SIZES=()
declare -A CPX_OWN_CACHE=()
declare -A CPX_PKG_IDX=()
CPX_PKG_IDX_READY="no"
CPX_PKG_DB_OK=""

# Detection patterns (always matched against lower-cased text).
CPX_RE_NC='(^|[^[:alnum:]_.-])(nc|ncat|netcat|nc[.]traditional|nc[.]openbsd|socat)([[:space:];&|)]|$)'
CPX_RE_DEVTCP='/dev/(tcp|udp)/|mkfifo|[[:space:]]-e[[:space:]]+/bin/(ba)?sh|(^|[^[:alnum:]_])(ba|da|z)?sh[[:space:]]+-i([[:space:]]|$)'
CPX_RE_PIPESH='(curl|wget|fetch)[^|;&]*[|][[:space:]]*(sudo[[:space:]]+)?(ba|da|z)?sh([[:space:]]|$)|base64[[:space:]]+(-d|--decode)'
CPX_RE_INTERP='(python[0-9.]*|perl|ruby|php[0-9.]*)[[:space:]]+-[a-z]*[cer][[:space:]].*(socket|pty|subprocess|fsockopen|tcpsocket|os[.]system|exec[(])'
CPX_RE_MINER='xmrig|minerd|cpuminer|stratum[+]tcp|meterpreter|msfvenom|reverse[_-]?shell|bind[_-]?shell'
CPX_RE_TMPEXEC='(^|[;&|(`][[:space:]]*|(^|[^[:alnum:]_])(nohup|sudo|exec|env|sh|bash|dash|zsh|source|python[0-9.]*|perl|ruby|php)[[:space:]]+|(^|[[:space:];&|])[.][[:space:]]+)(/tmp|/var/tmp|/dev/shm)/'
CPX_RE_ADDROOT='(useradd|adduser|usermod)[^;|&]*(-o|--non-unique)([[:space:]]|$)|>>[[:space:]]*/etc/(passwd|shadow|sudoers)|chmod[[:space:]]+([ugoa]*[+][rwx]*s|[0-7]?[4-7][0-7]{3})[[:space:]]'
CPX_RE_WELLKNOWN='(^|[.])(google|gstatic|googleapis|youtube|facebook|microsoft|windowsupdate|microsoftonline|office365|bing|apple|icloud|amazon|amazonaws|paypal|github|githubusercontent|gitlab|ubuntu|canonical|debian|linuxmint|launchpad|mozilla|firefox|chromium|wikipedia|twitter|instagram|reddit|netflix|yahoo|duckduckgo|cloudflare|akamai|cyberpatriot|uscyberpatriot|clamav|snapcraft|flathub|bankofamerica|wellsfargo|citibank)[.]'
CPX_RE_LDPRELOAD='(^|[[:space:];])(export[[:space:]]+)?ld_(preload|audit)[[:space:]]*='
CPX_RE_LDLIB='(^|[[:space:];])(export[[:space:]]+)?ld_library_path[[:space:]]*='
CPX_RE_TMPHOME='(/tmp|/var/tmp|/dev/shm|/home/)'
CPX_RE_PATHASSIGN='^(export[[:space:]]+)?PATH=(.*)$'
CPX_RE_ALIAS='^alias[[:space:]]+([A-Za-z0-9_.-]+)=(.*)$'
CPX_RE_FUNC1='^([A-Za-z0-9_.-]+)[[:space:]]*[(][[:space:]]*[)]'
CPX_RE_FUNC2='^function[[:space:]]+([A-Za-z0-9_.-]+)'
CPX_RE_ENVASSIGN='^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*='
CPX_RE_BASHENV='^(bash_env|env)[[:space:]]*='
CPX_RE_CRON5='^([^[:space:]]+[[:space:]]+){5}'
CPX_RE_CRONAT='^@[A-Za-z]+[[:space:]]+'
CPX_RE_EXECLINE='^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=[[:space:]]*(.*)$'
CPX_RE_UNITENV='^[[:space:]]*(Environment|EnvironmentFile|DefaultEnvironment)[[:space:]]*='
CPX_RE_UDEVRUN='RUN[[:space:]]*[+:]?=[[:space:]]*"([^"]*)"'
CPX_RE_SUDO_UID='^#[0-9]+[[:space:],]'
CPX_RE_DQ='^"([^"]*)"(.*)$'
CPX_RE_SQ="^'([^']*)'(.*)\$"
CPX_RE_DOMAIN_TLD='[.][a-z]{2,}$'
CPX_RE_PAMLINE='^[[:space:]]*-?(auth|account|password|session)[[:space:]]+([[][^]]*[]]|[^[:space:]]+)[[:space:]]+([^[:space:]]+)(.*)$'

CPX_CRIT_CMDS="sudo su passwd ssh scp sftp apt apt-get dpkg ps netstat ss kill killall pkill top htop who w last lastlog id whoami crontab systemctl service chattr lsattr ufw iptables nft cat ls grep find lsof sh bash login useradd usermod userdel chmod chown"

# GTFOBins-style programs that must never carry SUID/SGID or dangerous capabilities.
CPX_NEVER_SUID="aria2c arp as ash awk base32 base64 basenc bash bc busybox bzip2 capsh cat chmod chown chroot cmp column comm cp cpio csh curl cut dash date dd debugfs dialog diff docker dosbox ed emacs env expand expect file find fish flock fmt fold ftp gawk gcc gdb gimp git grep gzip hd head hexdump iconv install ionice ip irb jjs join jq jrunscript ksh ld.so ldconfig less lftp links ln logsave lua make mawk more mv nano nasm nawk nc ncat netcat nice nl nm nmap node nohup od openssl paste perl php pico pr python python2 python3 readelf rev rlwrap rsync ruby run-parts rview rvim sash scp script sed setarch sftp shuf socat sort split sqlite3 ss ssh ssh-keygen start-stop-daemon stdbuf strace strings systemctl tac tail tar taskset tclsh tcpdump tee telnet tftp time timeout tmux ul unexpand uniq unshare unzip uudecode uuencode vi view vim vim.basic vim.tiny vim.nox vim.gtk vim.gtk3 vimdiff watch wc wget wish xargs xxd xz yash zip zsh"

# Programs that are normally SUID/SGID on Debian-family desktops and servers.
CPX_LEGIT_SUID="sudo sudoedit su passwd chsh chfn gpasswd newgrp mount umount pkexec ping ping4 ping6 fusermount fusermount3 ntfs-3g unix_chkpwd ssh-agent crontab expiry chage at Xorg.wrap Xorg dbus-daemon-launch-helper polkit-agent-helper-1 ssh-keysign chrome-sandbox snap-confine pppd mount.nfs mount.nfs4 umount.nfs umount.nfs4 mount.cifs mount.smb3 mount.ecryptfs_private exim4 sendmail postdrop postqueue lockdev utempter wall write write.ul bsd-write dotlockfile mlocate plocate locate vmware-user-suid-wrapper mount.vboxsf ksu staprun traceroute6.iputils arping clockdiff pam_extrausers_chkpwd pam_timestamp_check firejail bwrap newuidmap newgidmap lppasswd mail-lock mail-unlock mail-touchlock procmail lockfile pt_chown dmcrypt-get-device camel-lock-helper-1.2 Xvfb uuidd spice-client-glib-usb-acl-helper gnome-pty-helper userhelper usernetctl suexec suexec-custom suexec-pristine qemu-bridge-helper fping fping6 nvidia-modprobe gst-ptp-helper screen"

CPX_PROTECTED_PKG_RE="$CP_PROTECTED_PKG_RE"

CPX_EXTRA_PROHIBITED="pyrdp bettercap driftnet yersinia hping3 netdiscover arp-scan nbtscan unicornscan amap ike-scan onesixtyone sslscan wfuzz ffuf dirbuster skipfish whatweb wapiti commix sqlninja weevely exploitdb armitage routersploit wifiphisher fern-wifi-cracker airgeddon asleap cowpatty pixiewps mdk3 mdk4 bully chntpw samdump2 creddump7 ncrack thc-ipv6 pdfcrack rarcrack sipcrack crack crack-common termshark ngrep dnsenum dnsrecon fierce theharvester recon-ng \
gnome-games kpat kmines ksudoku pingus supertuxkart extremetuxracer frozen-bubble lbreakout2 openarena xonotic warzone2100 hedgewars armagetronad chromium-bsu gnome-chess quadrapassel five-or-more four-in-a-row gnome-klotski gnome-nibbles gnome-robots gnome-tetravex gnome-taquin hitori iagno lightsoff swell-foop tali gnome-2048 atomix pysolfc xboard crawl nethack-console angband moria freedoom prboom-plus scummvm dosbox mednafen mame fceux openttd simutrans lincity-ng megaglest teeworlds alien-arena redeclipse sauerbraten \
ktorrent rtorrent nicotine gtk-gnutella mldonkey-server tribler rustdesk x2goserver torbrowser-launcher i2p weechat xchat konversation quassel-client \
netcat-traditional netcat-openbsd ncat socat netcat \
telnetd inetutils-telnetd telnetd-ssl rsh-server rsh-redone-server rsh-client talkd talk cfingerd fingerd ftpd tftpd tftpd-hpa atftpd xinetd openbsd-inetd inetutils-inetd nis yp-tools telnet \
logkeys lkl uberkey zmap masscan gobuster dirb wpscan brutespray patator proxychains proxychains4 torsocks tor privoxy macchanger p0f dsniff sslstrip mitmproxy zaproxy \
beef-xss smbmap sucrack crunch cewl hashid hash-identifier rainbowcrack bkhive dnscat2 iodine ptunnel httptunnel cryptcat sbd netsniff-ng nmapsi4 ophcrack ophcrack-cli \
amule amule-daemon vuze transmission-gtk transmission-qt transmission-cli transmission-daemon qbittorrent qbittorrent-nox deluge deluged deluge-gtk deluge-console frostwire nomachine \
minecraft-launcher steam-installer steam-launcher neverball neverputt supertux xmoto kobodeluxe pokerth nexuiz tremulous assaultcube trigger-rally torcs speed-dreams stuntrally flare-game"

CPX_TOOL_NAMES="nmap zenmap masscan zmap john hydra medusa ncrack hashcat aircrack-ng airodump-ng aireplay-ng airmon-ng ettercap bettercap sqlmap nikto msfconsole msfvenom msfdb responder crackmapexec netexec ophcrack fcrackzip wpscan gobuster dirb dirbuster wfuzz ffuf xmrig minerd cpuminer chisel ngrok pwncat pwncat-cs linpeas.sh linpeas les.sh linux-exploit-suggester.sh pspy pspy64 pspy32 mimipenguin socat ncat netcat nc kerbrute evil-winrm enum4linux python3-impacket impacket-scripts macchanger proxychains proxychains4 burpsuite maltego"
CPX_TOOL_DIRS_RE='^(metasploit|john|hashcat|sqlmap|nikto|hydra|aircrack|responder|xmrig|crackmapexec|wpscan|gobuster|empire|powersploit|beef|setoolkit|social-engineer-toolkit|ophcrack|bettercap|exploitdb|routersploit)'

# ---------------------------------------------------------------------
# Extension helpers
# ---------------------------------------------------------------------
ext_init() {
  mkdir -p "$CPX_DIR" "$CPX_BACKUP_DIR" 2>/dev/null || true
  chmod 700 "$CPX_DIR" "$CPX_BACKUP_DIR" 2>/dev/null || true
  [ -s "$CPX_LEDGER" ] || printf 'time\tarea\ttarget\taction\tdetail\n' > "$CPX_LEDGER" 2>/dev/null || true
  if [ ! -s "$CPX_CHECKLIST" ]; then
    {
      echo "CyberPatriot Extension Pack - manual checklist ($(hostname 2>/dev/null), started $CPX_TS)"
      echo "Each line needs a human decision (README context) or could not be fixed automatically."
      echo
    } > "$CPX_CHECKLIST" 2>/dev/null || true
  fi
  [ "${#CPX_REF_BINS[@]}" -gt 0 ] || ext_init_refbins
  ext_build_pkg_index
  ext_pkg_db_ok
  return 0
}

ext_change() {
  local area="$1" target="$2" action="$3" detail="${4:-}"
  CPX_CHANGES=$((CPX_CHANGES + 1))
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date '+%F %T' 2>/dev/null)" "$area" "$target" "$action" "$detail" >> "$CPX_LEDGER" 2>/dev/null || true
  log "[EXT:$area] $action: $target${detail:+ ($detail)}"
  if declare -F record_change >/dev/null 2>&1; then record_change "[EXT:$area] $action: $target"; fi
}

ext_todo() {
  local area="$1" msg="$2"
  grep -qxF -- "[$area] $msg" "$CPX_CHECKLIST" 2>/dev/null && return 0
  CPX_TODOS=$((CPX_TODOS + 1))
  echo "[$area] $msg" >> "$CPX_CHECKLIST" 2>/dev/null || true
  finding "[EXT:$area] $msg"
}

ext_fail() {
  CPX_FAILS=$((CPX_FAILS + 1))
  warn "[EXT:$1] $2"
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date '+%F %T' 2>/dev/null)" "$1" "-" "FAILED" "$2" >> "$CPX_LEDGER" 2>/dev/null || true
}

ext_may_destroy() { [ "${AGGRESSIVE_AUTO:-yes}" = "yes" ]; }

ext_backup() {
  local f="$1" dest
  [ -e "$f" ] || return 0
  dest="$CPX_BACKUP_DIR/ext-files$f"
  [ -e "$dest" ] && return 0
  mkdir -p "$(dirname "$dest")" 2>/dev/null || return 1
  cp -a -- "$f" "$dest" 2>/dev/null
}

ext_restore() {
  local f="$1" src="$CPX_BACKUP_DIR/ext-files$1"
  [ -e "$src" ] || return 1
  command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
  cp -a -- "$src" "$f" 2>/dev/null
}

ext_protected_path() {
  local f="$1" lc p
  lc="${f,,}"
  case "$lc" in
    *cyberpatriot*|*/ccs/*|*/ccs|*ccsclient*|*readme*|*forensic*|*cp-notes*|/var/log/cp-ext*|/var/backups/cp-*) return 0 ;;
  esac
  for p in ${PROTECTED_PATHS:-}; do
    [ -n "$p" ] || continue
    [[ "$f" == "$p" || "$f" == "$p"/* ]] && return 0
  done
  return 1
}

ext_quarantine() {
  local f="$1" why="${2:-suspicious}" dest
  [ -e "$f" ] || [ -L "$f" ] || return 1
  if ext_protected_path "$f"; then
    ext_todo "quarantine" "Protected path left in place: $f ($why)"
    return 1
  fi
  dest="$CPX_BACKUP_DIR/ext-quarantine$f"
  mkdir -p "$(dirname "$dest")" 2>/dev/null || return 1
  [ -e "$dest" ] && dest="$dest.$$.$RANDOM"
  command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
  if mv -f -- "$f" "$dest" 2>/dev/null; then
    chmod 000 "$dest" 2>/dev/null || true
    ext_change "quarantine" "$f" "moved to quarantine" "$why -> $dest"
    return 0
  fi
  ext_fail "quarantine" "Could not move $f ($why)"
  return 1
}

ext_pkg_owner() {
  local f="$1" out="" alt=""
  [ -n "$f" ] || return 1
  if [ -n "${CPX_OWN_CACHE[$f]+x}" ]; then
    [ -n "${CPX_OWN_CACHE[$f]}" ] || return 1
    printf '%s\n' "${CPX_OWN_CACHE[$f]}"
    return 0
  fi
  out=$(dpkg-query -S -- "$f" 2>/dev/null | grep -v '^diversion by' | head -n 1)
  if [ -z "$out" ]; then
    case "$f" in
      /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib32/*|/usr/lib64/*|/usr/libx32/*) alt="${f#/usr}" ;;
      /bin/*|/sbin/*|/lib/*|/lib32/*|/lib64/*|/libx32/*) alt="/usr$f" ;;
    esac
    [ -n "$alt" ] && out=$(dpkg-query -S -- "$alt" 2>/dev/null | grep -v '^diversion by' | head -n 1)
  fi
  out="${out%%: *}"
  CPX_OWN_CACHE[$f]="$out"
  [ -n "$out" ] || return 1
  printf '%s\n' "$out"
}

# Every system has a package that owns /usr/bin/dpkg. If the package database cannot even answer
# that, its "not packaged" answers mean nothing, and genuine system files (login modules for
# example) would be moved away. In that case every file counts as packaged.
ext_pkg_db_ok() {
  if [ -z "$CPX_PKG_DB_OK" ]; then
    CPX_PKG_DB_OK="yes"
    if [ -z "${CPX_PKG_IDX[/usr/bin/dpkg]+x}" ] && ! dpkg-query -S /usr/bin/dpkg >/dev/null 2>&1; then
      CPX_PKG_DB_OK="no"
      ext_todo "packages" "The package database does not answer (dpkg-query -S /usr/bin/dpkg) - unpackaged files are only reported, not moved. Repair it with: sudo dpkg --configure -a; sudo apt-get -f install; then run this script again"
    fi
  fi
  [ "$CPX_PKG_DB_OK" = "yes" ]
}

ext_pkg_owned() {
  [ -n "$1" ] || return 1
  [ -n "${CPX_PKG_IDX[$1]+x}" ] && return 0
  ext_pkg_db_ok || return 0
  ext_pkg_owner "$1" >/dev/null 2>&1
}

# Index of package-owned paths in the directories the extension inspects most (avoids one slow
# dpkg-query call per file). Paths outside the index still fall back to dpkg-query.
ext_build_pkg_index() {
  local p
  [ "$CPX_PKG_IDX_READY" = "yes" ] && return 0
  [ -d /var/lib/dpkg/info ] || return 1
  while IFS= read -r p; do
    [ -n "$p" ] || continue
    CPX_PKG_IDX[$p]=1
    case "$p" in
      /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib64/*|/usr/lib32/*) CPX_PKG_IDX[${p#/usr}]=1 ;;
      /bin/*|/sbin/*|/lib/*|/lib64/*|/lib32/*) CPX_PKG_IDX[/usr$p]=1 ;;
    esac
  done < <(cat /var/lib/dpkg/info/*.list 2>/dev/null | grep -E '^/(etc|bin|sbin|usr/bin|usr/sbin|usr/local|usr/games|lib/systemd|usr/lib/systemd|lib/udev|usr/lib/udev|opt|usr/libexec|lib/[^/]+/security|usr/lib/[^/]+/security|lib/security|usr/lib/security|usr/lib/openssh|usr/lib/dbus-1[.]0|usr/lib/policykit-1|usr/lib/xorg|usr/lib/snapd|usr/lib/eject|usr/lib/polkit-1)(/|$)')
  CPX_PKG_IDX_READY="yes"
}

ext_is_operator() { [ -n "${SUDO_USER:-}" ] && [ "$1" = "$SUDO_USER" ]; }
ext_is_admin() { [ "$1" = "root" ] && return 0; ext_is_operator "$1" && return 0; inlist "$1" "${ADMIN_USERS:-}"; }
ext_is_authorized() { ext_is_admin "$1" && return 0; inlist "$1" "${AUTHORIZED_USERS:-}"; }

ext_is_login_shell() {
  case "$1" in
    */nologin|*/false|/bin/sync|/usr/bin/sync|/sbin/shutdown|/sbin/halt|/usr/sbin/shutdown|/usr/sbin/halt|*/git-shell) return 1 ;;
  esac
  return 0
}

ext_is_system_account() {
  local pw uid home
  # Package accounts first: some have a home under /home (syslog on Ubuntu/Mint).
  ext_known_service_account "$1" && return 0
  pw=$(getent passwd "$1") || return 1
  uid=$(printf '%s' "$pw" | cut -d: -f3)
  home=$(printf '%s' "$pw" | cut -d: -f6)
  [[ "$uid" =~ ^[0-9]+$ ]] || return 1
  if [ "$uid" -ge 1 ] && [ "$uid" -lt 1000 ]; then :; elif [ "$uid" -eq 65534 ]; then :; else return 1; fi
  case "$home" in /home/*|/root|/root/*) return 1 ;; esac
  return 0
}

ext_service_account_needed() {
  case "$1" in
    postgres) [ "${REQ_POSTGRESQL:-no}" = "yes" ] ;;
    jenkins) [ "${REQ_JENKINS:-no}" = "yes" ] ;;
    *) return 1 ;;
  esac
}


ext_group_spec_allows() {
  local u="$1" g="$2" spec grp members m
  local -a specs=()
  [ -n "${GROUP_SPECS:-}" ] || return 1
  IFS=';' read -ra specs <<< "$GROUP_SPECS"
  for spec in "${specs[@]}"; do
    grp=$(trim_ws "${spec%%:*}")
    [ "$grp" = "$g" ] || continue
    members="${spec#*:}"
    [ "$members" != "$spec" ] || continue
    for m in ${members//,/ }; do
      [ "$m" = "$u" ] && return 0
    done
  done
  return 1
}

ext_safe_userdel() {
  local u="$1" why="${2:-unauthorized account}" pw uid home shared rmhome="yes"
  [ -n "$u" ] || return 1
  if [ "$u" = "root" ]; then warn "Refusing to delete root"; return 1; fi
  pw=$(getent passwd "$u") || return 1
  uid=$(printf '%s' "$pw" | cut -d: -f3)
  home=$(printf '%s' "$pw" | cut -d: -f6)
  if ext_is_operator "$u"; then
    ext_todo "accounts" "Not deleting '$u' automatically: it is the account running this script"
    return 1
  fi
  shared=$(awk -F: -v id="$uid" '$3 == id' /etc/passwd 2>/dev/null | wc -l)
  if [ "$uid" = "0" ] || [ "${shared:-1}" -gt 1 ] || { [ -n "${SUDO_UID:-}" ] && [ "$uid" = "$SUDO_UID" ]; }; then
    # Alias of another account (e.g. a second UID 0 name): remove only the name.
    # Killing by UID or removing the shared home would hit root / the other account.
    rmhome="no"
    log "[EXT] '$u' shares UID $uid with another account: removing the name only (no process kill, home kept)"
  else
    pkill -KILL -u "$uid" 2>/dev/null || true
    sleep 1
  fi
  if [[ ! "$home" =~ ^/home/[^/]+$ || -L "$home" || "$(readlink -f -- "$home")" != "$home" ]]; then
    rmhome="no"
  fi
  if [ "$rmhome" = "yes" ] && [ "$(awk -F: -v h="$home" '$6 == h' /etc/passwd 2>/dev/null | wc -l)" -gt 1 ]; then rmhome="no"; fi
  if [ "$rmhome" = "yes" ] && [ -d "$home" ] && find "$home" -xdev \( -iname '*readme*' -o -iname 'forensic*' -o -ipath '*cyberpatriot*' \) -print -quit 2>/dev/null | grep -q .; then
    rmhome="no"
    ext_todo "accounts" "Kept home $home of deleted account $u because it contains README/Forensics-like files"
  fi
  if [ "$rmhome" = "yes" ]; then
    userdel -r "$u" >/dev/null 2>&1 || userdel -r -f "$u" >/dev/null 2>&1 || userdel -f "$u" >/dev/null 2>&1 || true
  else
    userdel "$u" >/dev/null 2>&1 || userdel -f "$u" >/dev/null 2>&1 || true
  fi
  if getent passwd "$u" >/dev/null 2>&1; then
    ext_fail "accounts" "Could not delete $u ($why)"
    return 1
  fi
  ext_change "accounts" "$u" "deleted" "$why; uid=$uid home-removed=$rmhome"
  return 0
}

# ext_conf_set FILE KEY VALUE [SEPARATOR]: replace the first active KEY line, drop later
# duplicates, append when missing. Comments are left alone.
ext_conf_set() {
  local f="$1" k="$2" v="$3" sep="${4:- = }" tmp rc
  [ -f "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk -v k="$k" -v v="$v" -v sep="$sep" '
    function is_key(line,   t) {
      t = line
      sub(/^[ \t]+/, "", t)
      if (substr(t, 1, length(k)) != k) return 0
      t = substr(t, length(k) + 1)
      return (t == "" || t ~ /^[ \t]*[=:]/ || t ~ /^[ \t]/)
    }
    {
      if (is_key($0)) {
        if (!done) { print k sep v; done = 1 }
        next
      }
      print
    }
    END { if (!done) print k sep v }
  ' "$f" > "$tmp"
  rc=$?
  if [ "$rc" -eq 0 ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rc=$?
  fi
  rm -f "$tmp"
  return $rc
}

# ext_filter_lines FILE AREA PREDICATE: drop every line for which PREDICATE "line" "file" succeeds.
ext_filter_lines() {
  local f="$1" area="$2" pred="$3" line tmp removed=0
  [ -f "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    if "$pred" "$line" "$f"; then
      removed=$((removed + 1))
      ext_change "$area" "$f" "removed line" "${line:0:200}"
      continue
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$f"
  if [ "$removed" -gt 0 ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
  fi
  rm -f "$tmp"
  [ "$removed" -gt 0 ]
}

# ext_comment_lines FILE AREA PREDICATE: like ext_filter_lines but keeps a commented copy.
ext_comment_lines() {
  local f="$1" area="$2" pred="$3" line tmp changed=0
  [ -f "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    if "$pred" "$line" "$f"; then
      changed=$((changed + 1))
      ext_change "$area" "$f" "commented out" "${line:0:200}"
      printf '# CPX-disabled: %s\n' "$line" >> "$tmp"
      continue
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$f"
  if [ "$changed" -gt 0 ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
  fi
  rm -f "$tmp"
  [ "$changed" -gt 0 ]
}

ext_validate_shell_file() {
  local f="$1" checker="bash" first bak="$CPX_BACKUP_DIR/ext-files$1"
  [ -f "$f" ] || return 0
  case "$f" in
    /etc/environment|/etc/security/pam_env.conf) return 0 ;;
    /etc/profile|/etc/profile.d/*|/etc/rc.local|*/.profile) checker="sh" ;;
    *zsh*) checker="zsh" ;;
  esac
  first=$(head -n 1 -- "$f" 2>/dev/null)
  case "$first" in
    '#!'*bash*) checker="bash" ;;
    '#!'*zsh*) checker="zsh" ;;
    '#!'*sh*) checker="sh" ;;
  esac
  command -v "$checker" >/dev/null 2>&1 || return 0
  "$checker" -n "$f" >/dev/null 2>&1 && return 0
  if [ -f "$bak" ] && "$checker" -n "$bak" >/dev/null 2>&1; then
    ext_restore "$f"
    ext_fail "syntax" "Edited $f failed '$checker -n'; original restored"
    return 1
  fi
  return 0
}

ext_unit_exists() {
  local u="$1"
  [[ "$u" == *.* ]] || u="$u.service"
  systemctl list-unit-files "$u" --no-legend 2>/dev/null | grep -q .
}

ext_restart_or_restore() {
  local unit="$1" f was_active="no"
  shift
  ext_unit_exists "$unit" || return 0
  systemctl is-active --quiet "$unit" 2>/dev/null && was_active="yes"
  if [ "$was_active" = "no" ] && ! systemctl is-enabled --quiet "$unit" 2>/dev/null; then return 0; fi
  if systemctl restart "$unit" >/dev/null 2>&1; then
    sleep 2
    systemctl is-active --quiet "$unit" 2>/dev/null && return 0
  fi
  for f in "$@"; do ext_restore "$f"; done
  systemctl restart "$unit" >/dev/null 2>&1 || true
  ext_fail "$unit" "Service did not come back after hardening; restored $*"
  return 1
}

ext_new_password() {
  local p=""
  p=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom 2>/dev/null | head -c 14)
  [ "${#p}" -eq 14 ] || return 1
  printf '%s!9Aa' "$p"
}

ext_set_password() {
  local u="$1" why="${2:-insecure password}" pw="" gen="no" hash=""
  if [ "$CLI_KEEP_PASSWORDS" = "yes" ] || ext_is_operator "$u" || inlist "$u" "$README_LOCK_USERS"; then
    warn "Keeping existing password for $u"
    return 0
  fi
  case "$CPX_PW_RESET_DONE" in *" $u "*) return 0 ;; esac
  if [ -n "${NEW_PASSWORD:-}" ] && [ "${NEW_PASSWORD}" != "NONE" ]; then
    pw="$NEW_PASSWORD"
  else
    pw=$(ext_new_password) || { ext_fail "accounts" "No random password available for $u"; return 1; }
    # Save first so a full disk cannot leave a user with an unknown password.
    if ! ( umask 077
      [ ! -L "$CPX_PWFILE" ] && { [ ! -e "$CPX_PWFILE" ] || { [ -f "$CPX_PWFILE" ] && [ -O "$CPX_PWFILE" ]; }; } &&
        touch "$CPX_PWFILE" && chmod 600 "$CPX_PWFILE" &&
        printf '%s\t%s\t%s\n' "$(date '+%F %T')" "$u" "$pw" >> "$CPX_PWFILE"
    ); then
      ext_fail "accounts" "Could not save password for $u. Account unchanged."
      return 1
    fi
    gen="yes"
  fi
  command -v openssl >/dev/null 2>&1 && hash=$(printf '%s' "$pw" | openssl passwd -6 -stdin 2>/dev/null)
  if [ -n "$hash" ] && printf '%s:%s\n' "$u" "$hash" | chpasswd -e >/dev/null 2>&1; then
    :
  elif printf '%s:%s\n' "$u" "$pw" | chpasswd >/dev/null 2>&1; then
    :
  else
    [ "$gen" = "yes" ] && printf '%s\t%s\tNOT APPLIED\n' "$(date '+%F %T')" "$u" >> "$CPX_PWFILE"
    ext_fail "accounts" "Could not set a new password for $u"
    return 1
  fi
  ext_change "accounts" "$u" "password reset" "$why"
  case "$CPX_PW_RESET_DONE" in *" $u "*) ;; *) CPX_PW_RESET_DONE="$CPX_PW_RESET_DONE$u " ;; esac
  [ "$gen" = "yes" ] && echo "[EXT] Password for $u saved in $CPX_PWFILE"
  return 0
}

ext_port_readme_allowed() {
  local port="$1" proto="${2:-tcp}" spec num pr lo hi
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  for spec in ${UFW_ALLOW:-}; do
    num="${spec%%/*}"
    pr=""
    [[ "$spec" == */* ]] && pr="${spec##*/}"
    [ -n "$pr" ] && [ "${pr,,}" != "$proto" ] && continue
    case "$num" in
      *[:-]*)
        lo="${num%%[:-]*}"
        hi="${num##*[:-]}"
        if [[ "$lo" =~ ^[0-9]+$ ]] && [[ "$hi" =~ ^[0-9]+$ ]] && [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ]; then return 0; fi
        ;;
      *) [ "$num" = "$port" ] && return 0 ;;
    esac
  done
  [ "$port" = "${SSH_PORT:-22}" ] && [ "${SSH_REQUIRED:-no}" = "yes" ] && return 0
  return 1
}

ext_port_required() {
  local p="$1" proto="${2:-tcp}"
  ext_port_readme_allowed "$p" "$proto" && return 0
  case "$p" in
    20|21|990) [ "${REQ_FTP:-no}" = "yes" ] ;;
    22) [ "${SSH_REQUIRED:-no}" = "yes" ] ;;
    25|465|587|110|995|143|993) [ "${REQ_MAIL:-no}" = "yes" ] ;;
    53) [ "${REQ_DNS:-no}" = "yes" ] ;;
    67|68) [ "${REQ_DHCP:-no}" = "yes" ] ;;
    69) [ "${REQ_FTP:-no}" = "yes" ] ;;
    80|443|8080|8443)
      [ "${REQ_APACHE:-no}" = "yes" ] || [ "${REQ_NGINX:-no}" = "yes" ] || [ "${REQ_WEB:-no}" = "yes" ] || \
      [ "${REQ_LIGHTTPD:-no}" = "yes" ] || [ "${REQ_CADDY:-no}" = "yes" ] || [ "${REQ_TOMCAT:-no}" = "yes" ] || [ "${REQ_JENKINS:-no}" = "yes" ] ;;
    111|2049) [ "${REQ_NFS:-no}" = "yes" ] ;;
    137|138|139|445) [ "${REQ_SAMBA:-no}" = "yes" ] ;;
    161|162) [ "${REQ_SNMP:-no}" = "yes" ] ;;
    389|636) [ "${REQ_LDAP:-no}" = "yes" ] ;;
    631) [ "${REQ_PRINTING:-no}" = "yes" ] ;;
    3306) [ "${REQ_MYSQL:-no}" = "yes" ] ;;
    3389|5900|5901) [ "${REQ_REMOTE_ACCESS:-no}" = "yes" ] ;;
    5432) [ "${REQ_POSTGRESQL:-no}" = "yes" ] ;;
    6379) [ "${REQ_REDIS:-no}" = "yes" ] ;;
    11211) [ "${REQ_MEMCACHED:-no}" = "yes" ] ;;
    27017) [ "${REQ_MONGODB:-no}" = "yes" ] ;;
    *) return 1 ;;
  esac
}

ext_ip_class() {
  case "${1,,}" in
    127.*|::1|0:0:0:0:0:0:0:1) echo loopback ;;
    0.0.0.0|::|0.*) echo unspecified ;;
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|fd*|fc*) echo private ;;
    169.254.*|fe80:*) echo linklocal ;;
    ff0*|fe00::*) echo special ;;
    *) echo public ;;
  esac
}

ext_is_public_name() {
  local n="${1,,}" hn fq
  hn=$(hostname 2>/dev/null); hn="${hn,,}"
  fq=$(hostname -f 2>/dev/null); fq="${fq,,}"
  [ -n "$n" ] || return 1
  [ -n "$hn" ] && [ "$n" = "$hn" ] && return 1
  [ -n "$fq" ] && [ "$n" = "$fq" ] && return 1
  case "$n" in
    localhost|localhost.*|*.localhost|ip6-*|*.local|*.lan|*.home|*.internal|*.localdomain|*.intranet|*.corp|*.private|*.test|*.example|*.invalid|*.arpa) return 1 ;;
  esac
  [[ "$n" == *.* ]] || return 1
  [[ "$n" =~ $CPX_RE_DOMAIN_TLD ]] || return 1
  return 0
}

ext_is_backdoor_text() {
  local s="${1,,}"
  [[ "$s" =~ $CPX_RE_NC ]] && return 0
  [[ "$s" =~ $CPX_RE_DEVTCP ]] && return 0
  [[ "$s" =~ $CPX_RE_PIPESH ]] && return 0
  [[ "$s" =~ $CPX_RE_INTERP ]] && return 0
  [[ "$s" =~ $CPX_RE_MINER ]] && return 0
  [[ "$s" =~ $CPX_RE_TMPEXEC ]] && return 0
  [[ "$s" =~ $CPX_RE_ADDROOT ]] && return 0
  return 1
}

ext_file_has_backdoor() {
  local f="$1" sz content
  [ -f "$f" ] || return 1
  sz=$(stat -c %s -- "$f" 2>/dev/null || echo 0)
  [ "${sz:-0}" -gt 0 ] 2>/dev/null || return 1
  [ "$sz" -le 262144 ] || return 1
  grep -Iq . -- "$f" 2>/dev/null || return 1
  content=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*: # CPX-disabled' -- "$f" 2>/dev/null | tr 'A-Z' 'a-z')
  [ -n "$content" ] || return 1
  ext_is_backdoor_text "$content" && return 0
  if [[ "$content" == *socket* || "$content" == *fsockopen* ]]; then
    case "$content" in
      *pty.spawn*|*os.dup2*|*'"/bin/sh"'*|*"'/bin/sh'"*|*'"/bin/bash"'*|*"'/bin/bash'"*|*proc_open*|*'exec("/bin'*|*"exec('/bin"*) return 0 ;;
    esac
  fi
  return 1
}

# ext_cmd_is_malicious "command line": temp-dir executables, backdoor text, or an
# unpackaged script whose content is a backdoor.
ext_cmd_is_malicious() {
  local cmd="$1" w exe="" r="" sud=0 q="\"'"
  local -a words=()
  [ -n "$cmd" ] || return 1
  ext_is_backdoor_text "$cmd" && return 0
  read -ra words <<< "$cmd"
  for w in "${words[@]}"; do
    # "sh -c /opt/x", "sudo -u bob /opt/x": options and the name after -u are not the program
    if [ "$sud" = 2 ]; then sud=1; continue; fi
    if [ "$sud" = 3 ]; then [ "$w" = -c ] && sud=0; continue; fi
    case "$w" in
      sudo|*/sudo) sud=1; continue ;;
      su|*/su|runuser|*/runuser) sud=3; continue ;;
      -u|-g) [ "$sud" = 1 ] && sud=2; continue ;;
      -[A-Za-z0-9]*|--*) continue ;;
    esac
    w="${w#[-@+!:]}"
    w="${w#[-@+!:]}"
    w="${w#[$q]}"
    w="${w%[$q;]}"
    case "$w" in
      ""|*=*|sudo|nohup|env|exec|setsid|nice|ionice|timeout|stdbuf|chrt|taskset|-*|[0-9]*) continue ;;
      sh|bash|dash|zsh|*/sh|*/bash|*/dash|*/zsh|python*|*/python*|perl|*/perl|ruby|*/ruby|php|*/php*|node|*/node) continue ;;
    esac
    exe="$w"
    break
  done
  [ -n "$exe" ] || return 1
  if [[ "$exe" != /* ]]; then
    r=$(command -v -- "$exe" 2>/dev/null)
    [[ "$r" == /* ]] && exe="$r"
  fi
  case "$exe" in
    /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|/run/shm/*) return 0 ;;
  esac
  if [[ "$exe" == /* ]] && [ -f "$exe" ] && ext_file_has_backdoor "$exe" && ! ext_pkg_owned "$exe"; then
    return 0
  fi
  return 1
}

ext_cmd_exe() {
  # Print the first real executable path of a command line (used for quarantine).
  local w r="" sud=0 q="\"'"
  local -a words=()
  read -ra words <<< "$1"
  for w in "${words[@]}"; do
    # "sh -c /opt/x", "sudo -u bob /opt/x": options and the name after -u are not the program
    if [ "$sud" = 2 ]; then sud=1; continue; fi
    if [ "$sud" = 3 ]; then [ "$w" = -c ] && sud=0; continue; fi
    case "$w" in
      sudo|*/sudo) sud=1; continue ;;
      su|*/su|runuser|*/runuser) sud=3; continue ;;
      -u|-g) [ "$sud" = 1 ] && sud=2; continue ;;
      -[A-Za-z0-9]*|--*) continue ;;
    esac
    w="${w#[-@+!:]}"
    w="${w#[-@+!:]}"
    w="${w#[$q]}"
    w="${w%[$q;]}"
    case "$w" in
      ""|*=*|sudo|nohup|env|exec|setsid|nice|ionice|timeout|stdbuf|-*|[0-9]*) continue ;;
      sh|bash|dash|zsh|*/sh|*/bash|*/dash|*/zsh|python*|*/python*|perl|*/perl|ruby|*/ruby|php|*/php*|node|*/node) continue ;;
    esac
    if [[ "$w" != /* ]]; then r=$(command -v -- "$w" 2>/dev/null); [[ "$r" == /* ]] && w="$r"; fi
    printf '%s\n' "$w"
    return 0
  done
  return 1
}

ext_line_is_malicious() {
  local line="$1" lc
  lc="${line#"${line%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*|": # CPX-disabled"*) return 1 ;; esac
  ext_cmd_is_malicious "$lc"
}

ext_init_refbins() {
  local s r seen=" "
  CPX_REF_BINS=()
  CPX_REF_SIZES=()
  for s in /usr/bin/bash /bin/bash /usr/bin/dash /bin/dash /usr/bin/zsh /bin/zsh /usr/bin/busybox /bin/busybox /usr/bin/ksh /usr/bin/fish /usr/bin/python3 /usr/bin/perl; do
    r=$(readlink -f -- "$s" 2>/dev/null) || continue
    [ -f "$r" ] || continue
    case "$seen" in *" $r "*) continue ;; esac
    seen="$seen$r "
    CPX_REF_BINS+=("$r")
    CPX_REF_SIZES+=("$(stat -c %s -- "$r" 2>/dev/null || echo 0)")
  done
}

ext_is_shell_copy() {
  local f="$1" sz i real
  real=$(readlink -f -- "$f" 2>/dev/null || echo "$f")
  sz=$(stat -c %s -- "$f" 2>/dev/null) || return 1
  for i in "${!CPX_REF_BINS[@]}"; do
    [ "${CPX_REF_SIZES[$i]}" = "$sz" ] || continue
    [ "$real" = "${CPX_REF_BINS[$i]}" ] && return 0
    cmp -s -- "$f" "${CPX_REF_BINS[$i]}" && return 0
  done
  return 1
}

ext_name_in() {
  # ext_name_in NAME "list": exact word match, also tries NAME without version suffix.
  local b="$1" list=" $2 " stripped
  case "$list" in *" $b "*) return 0 ;; esac
  stripped="${b%%[0-9.]*}"
  [ -n "$stripped" ] && [ "$stripped" != "$b" ] && case "$list" in *" $stripped "*) return 0 ;; esac
  return 1
}

# ---------------------------------------------------------------------
# EXT 1: accounts, password hashes, privileged groups, sudoers grants
# ---------------------------------------------------------------------
ext_accounts() {
  echo -e "\n${CPX_CYAN}--- EXT: accounts, password hashes, privileged groups ---${N}"
  local u hash uid gid home shell g m members gname nologin h opr="${SUDO_USER:-}"
  local priv_groups="root wheel kmem shadow disk docker lxd staff adm lpadmin libvirt kvm sudo admin"
  local re_num='^[0-9]+$'

  # Inline hashes in /etc/passwd or /etc/group bypass shadow protections.
  if awk -F: '$2 != "x" {f = 1} END {exit !f}' /etc/passwd 2>/dev/null; then
    ext_backup /etc/passwd; ext_backup /etc/shadow
    if pwconv >/dev/null 2>&1; then ext_change "accounts" "/etc/passwd" "pwconv" "moved inline password fields into /etc/shadow"; else ext_fail "accounts" "pwconv failed"; fi
  fi
  if [ -f /etc/gshadow ] && awk -F: '$2 != "x" {f = 1} END {exit !f}' /etc/group 2>/dev/null; then
    ext_backup /etc/group; ext_backup /etc/gshadow
    if grpconv >/dev/null 2>&1; then ext_change "accounts" "/etc/group" "grpconv" "moved inline group passwords into /etc/gshadow"; else ext_fail "accounts" "grpconv failed"; fi
  fi

  # Authorized human accounts without a usable password, and empty hashes elsewhere.
  while IFS=: read -r u hash _ <&3; do
    [ -n "$u" ] || continue
    uid=$(getent passwd "$u" | cut -d: -f3)
    [[ "$uid" =~ $re_num ]] || continue
    case "$hash" in
      ""|"!"|"!!"|"*"|"!*")
        if [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] && ext_is_authorized "$u" && ! inlist "$u" "${README_LOCK_USERS:-}"; then
          ext_todo "accounts" "Check whether '$u' should be enabled. It has no usable password."
        elif [ -z "$hash" ] && [ "$u" != "root" ]; then
          passwd -l "$u" >/dev/null 2>&1 && ext_change "accounts" "$u" "locked" "empty password hash"
        fi
        ;;
      '$1$'*)
        ext_todo "accounts" "Account '$u' still uses a weak MD5 hash - change its password"
        ;;
      *)
        if [ "${#hash}" -eq 13 ] && [[ "$hash" != '$'* ]] && [[ "$hash" != '!'* ]]; then
          ext_todo "accounts" "Account '$u' uses a legacy DES hash - change its password"
        fi
        ;;
    esac
  done 3< /etc/shadow

  # Privileged / root-equivalent group membership.
  for g in $priv_groups; do
    members=$(getent group "$g" | cut -d: -f4)
    [ -n "$members" ] || continue
    for m in ${members//,/ }; do
      [ -n "$m" ] || continue
      if [ "$g" = "root" ]; then
        [ "$m" = "root" ] && continue
      else
        ext_is_admin "$m" && continue
      fi
      ext_group_spec_allows "$m" "$g" && continue
      uid=$(getent passwd "$m" | cut -d: -f3)
      case "$g" in
        root|sudo|admin|wheel|shadow|disk|kmem) ;;
        *) ext_is_system_account "$m" && continue ;;
      esac
      if gpasswd -d "$m" "$g" >/dev/null 2>&1; then
        ext_change "groups" "$m" "removed from privileged group $g"
      else
        ext_fail "groups" "Could not remove $m from $g"
      fi
    done
  done
  if [ -n "$opr" ] && [ "$opr" != "root" ] && getent group sudo >/dev/null 2>&1; then
    if ! id -nG "$opr" 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|admin'; then
      usermod -aG sudo "$opr" >/dev/null 2>&1 && ext_change "groups" "$opr" "re-added to sudo" "the account running this script must keep administrator rights"
    fi
  fi

  ext_dup_gids

  # Primary group set to a root-equivalent group.
  while IFS=: read -r u _ uid gid _ home shell <&3; do
    [[ "$uid" =~ $re_num ]] || continue
    [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || continue
    gname=$(getent group "$gid" | cut -d: -f1)
    case "$gname" in
      root|shadow|disk|kmem) ;;
      sudo|admin|wheel|docker|lxd|adm|staff) ext_is_admin "$u" && continue ;;
      *) continue ;;
    esac
    getent group "$u" >/dev/null 2>&1 || groupadd "$u" >/dev/null 2>&1
    if getent group "$u" >/dev/null 2>&1 && usermod -g "$u" "$u" >/dev/null 2>&1; then
      ext_change "groups" "$u" "primary group changed" "$gname -> $u"
    else
      ext_todo "groups" "User $u has primary group $gname - change it manually"
    fi
  done 3< /etc/passwd

  # System accounts must not have login shells or usable passwords.
  nologin=$(command -v nologin 2>/dev/null || echo /usr/sbin/nologin)
  [ -x "$nologin" ] || nologin=/usr/sbin/nologin
  while IFS=: read -r u _ uid gid _ home shell <&3; do
    [ -n "$u" ] && [ "$u" != "root" ] || continue
    [[ "$uid" =~ $re_num ]] || continue
    if [ "$uid" -ge 1 ] && [ "$uid" -lt 1000 ]; then :; elif [ "$uid" -eq 65534 ]; then :; else continue; fi
    case "$home" in /home/*) continue ;; esac
    ext_is_login_shell "$shell" || continue
    ext_is_authorized "$u" && continue
    ext_service_account_needed "$u" && continue
    if usermod -s "$nologin" "$u" >/dev/null 2>&1; then
      ext_change "accounts" "$u" "login shell disabled" "system account had shell '${shell:-<empty>}'"
    fi
    h=$(getent shadow "$u" | cut -d: -f2)
    case "$h" in
      '$'*) passwd -l "$u" >/dev/null 2>&1 && ext_change "accounts" "$u" "locked" "system account had a usable password" ;;
    esac
  done 3< /etc/passwd

  # Shells listed in /etc/shells from temp or home directories.
  [ -f /etc/shells ] && { ext_filter_lines /etc/shells "accounts" ext_shells_line_bad || true; }

  # Group passwords allow 'newgrp' into a group without membership.
  if [ -f /etc/gshadow ]; then
    while IFS=: read -r g h _ <&3; do
      [ -n "$g" ] || continue
      case "$h" in ""|"!"|"*"|"!*"|"!!"|"x") continue ;; esac
      gpasswd -r "$g" >/dev/null 2>&1 && ext_change "groups" "$g" "group password removed"
    done 3< /etc/gshadow
  fi

  # Members of nopasswdlogin get a password-free graphical login.
  members=$(getent group nopasswdlogin | cut -d: -f4)
  for m in ${members//,/ }; do
    gpasswd -d "$m" nopasswdlogin >/dev/null 2>&1 && ext_change "groups" "$m" "removed from nopasswdlogin" "password-free desktop login"
  done

  ext_sudoers
}

ext_shells_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*) return 1 ;; esac
  case "$lc" in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*) return 0 ;; esac
  return 1
}

# Returns 0 when a sudoers entity may keep root-capable rights, 1 when not, 2 when unknown (alias).
ext_sudo_entity_ok() {
  local e="$1" g mem m gid pm u re_alias='^[A-Z][A-Z0-9_]*$'
  case "$e" in
    root|"#0") return 0 ;;
    ALL) return 1 ;;
    %sudo|%admin|%wheel|%root) return 0 ;;
    %#*)
      g=$(getent group "${e:2}" | cut -d: -f1)
      [ -n "$g" ] || return 1
      ext_sudo_entity_ok "%$g"
      return $?
      ;;
    %*)
      g="${e:1}"
      getent group "$g" >/dev/null 2>&1 || return 1
      mem=$(getent group "$g" | cut -d: -f4)
      for m in ${mem//,/ }; do ext_is_admin "$m" || return 1; done
      gid=$(getent group "$g" | cut -d: -f3)
      for pm in $(awk -F: -v g="$gid" '$4 == g {print $1}' /etc/passwd); do ext_is_admin "$pm" || return 1; done
      return 0
      ;;
    +*) return 1 ;;
    "#"*)
      u=$(getent passwd "${e:1}" | cut -d: -f1)
      [ -n "$u" ] || return 1
      ext_sudo_entity_ok "$u"
      return $?
      ;;
  esac
  [[ "$e" =~ $re_alias ]] && return 2
  ext_is_admin "$e" && return 0
  return 1
}

# ext_sudo_alias_ok NAME: 0 when every member of the User_Alias is an admin, 1 when one is not, 2 when unknown.
ext_sudo_alias_ok() {
  local want="$1" depth="${2:-0}" body m rc out=0 re_alias='^[A-Z][A-Z0-9_]*$'
  [ "$depth" -lt 4 ] || return 2
  body=$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | awk -v a="$want" '
    { while (sub(/\\$/, "")) { if ((getline nx) <= 0) break; $0 = $0 " " nx } }
    /^[ \t]*User_Alias[ \t]/ {
      l = $0; sub(/^[ \t]*User_Alias[ \t]+/, "", l); n = split(l, d, ":")
      for (i = 1; i <= n; i++) { p = index(d[i], "="); k = substr(d[i], 1, p - 1); gsub(/[ \t]/, "", k); if (p > 1 && k == a) print substr(d[i], p + 1) }
    }')
  [ -n "${body//[[:space:]]/}" ] || return 2
  for m in ${body//,/ }; do
    case "$m" in '!'*) continue ;; esac
    if [ "$m" != ALL ] && [[ "$m" =~ $re_alias ]]; then ext_sudo_alias_ok "$m" $((depth + 1)); else ext_sudo_entity_ok "$m"; fi
    rc=$?
    [ "$rc" -eq 1 ] && return 1
    [ "$rc" -eq 2 ] && out=2
  done
  return "$out"
}

# ext_sudo_path_bad "lower-cased Defaults line": 0 when its secure_path has a relative,
# temporary or user-writable directory (a PATH-hijack backdoor for every sudo command).
ext_sudo_path_bad() {
  local v="${1#*secure_path}" d
  local -a parts=()
  v="${v#"${v%%[![:space:]]*}"}"
  case "$v" in "="*) v="${v#=}" ;; *) return 1 ;; esac
  v="${v#"${v%%[![:space:]]*}"}"
  if [[ "$v" == \"* ]]; then v="${v#\"}"; v="${v%%\"*}"; else v="${v%%[[:space:],]*}"; fi
  IFS=':' read -ra parts <<< "$v"
  [ "${#parts[@]}" -gt 0 ] || return 1
  for d in "${parts[@]}"; do
    case "$d" in
      ""|.|..|./*|../*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/home|/home/*|/root/*|/run/user/*|/var/www|/var/www/*|/srv/*) return 0 ;;
      /*) ;;
      *) return 0 ;;
    esac
  done
  return 1
}

ext_sudoers() {
  command -v visudo >/dev/null 2>&1 || return 0
  local f line lc tmp changed pre ents ent rest runas ru rc bad unknown more rp=')' lp='('
  local re_baddef='(^|[[:space:],])(visiblepw|setenv|pwfeedback|[!]use_pty|[!]syslog|[!]logfile)([[:space:],=]|$)'
  local -a changed_files=() elist=()
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    if [ "$f" != /etc/sudoers ]; then
      case "${f##*/}" in *.*|*~) continue ;; esac
    fi
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    changed=0
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      lc="${line#"${line%%[![:space:]]*}"}"
      if [[ "$line" == *'\' ]] && { [[ "$lc" != "#"* ]] || [[ "$lc" =~ $CPX_RE_SUDO_UID ]]; }; then
        while [[ "$line" == *'\' ]] && { IFS= read -r more <&3 || [ -n "$more" ]; }; do
          line="${line%?} ${more#"${more%%[![:space:]]*}"}"
        done
        lc="${line#"${line%%[![:space:]]*}"}"
      fi
      if [[ ! "$lc" =~ $CPX_RE_SUDO_UID ]]; then
        case "$lc" in
          ""|"#"*|Cmnd_Alias*|User_Alias*|Host_Alias*|Runas_Alias*|@include*)
            printf '%s\n' "$line" >> "$tmp"; continue ;;
          Defaults*)
            case "${lc,,}" in
              *'!authenticate'*|*exempt_group*|*'!env_reset'*|*ld_preload*|*ld_library_path*|*pythonpath*|*perl5lib*|*rubylib*|*bash_env*|*timestamp_timeout=-*)
                printf '# CPX-disabled: %s\n' "$line" >> "$tmp"; changed=$((changed + 1))
                ext_change "sudoers" "$f" "disabled insecure Defaults" "$lc"; continue ;;
            esac
            if [[ "${lc,,}" =~ $re_baddef ]] || { [[ "${lc,,}" == *secure_path* ]] && ext_sudo_path_bad "${lc,,}"; }; then
              printf '# CPX-disabled: %s\n' "$line" >> "$tmp"; changed=$((changed + 1))
              ext_change "sudoers" "$f" "disabled insecure Defaults" "$lc (password echo / caller environment / unsafe PATH / no logging)"; continue
            fi
            printf '%s\n' "$line" >> "$tmp"; continue ;;
        esac
      fi
      if [[ "$lc" == *'\' ]]; then
        ext_todo "sudoers" "$f has a multi-line rule - review it manually: $lc"
        printf '%s\n' "$line" >> "$tmp"; continue
      fi
      if [[ "$lc" != *=* ]]; then printf '%s\n' "$line" >> "$tmp"; continue; fi
      pre="${lc%%=*}"
      pre=$(printf '%s' "$pre" | sed -E 's/[[:space:]]*,[[:space:]]*/,/g')
      ents="${pre%%[[:space:]]*}"
      rest="${lc#*=}"
      rest="${rest#"${rest%%[![:space:]]*}"}"
      runas=""
      if [[ "$rest" == "$lp"* ]]; then runas="${rest%%"$rp"*}"; runas="${runas#"$lp"}"; fi
      ru="${runas%%:*}"
      if [ -n "$runas" ] && [ -n "$ru" ] && [[ "$ru" != *ALL* ]] && [[ "$ru" != *root* ]]; then
        printf '%s\n' "$line" >> "$tmp"; continue
      fi
      bad=0; unknown=0
      IFS=',' read -ra elist <<< "$ents"
      for ent in "${elist[@]}"; do
        [ -n "$ent" ] || continue
        ext_sudo_entity_ok "$ent"
        rc=$?
        if [ "$rc" -eq 2 ]; then ext_sudo_alias_ok "$ent"; rc=$?; fi
        if [ "$rc" -eq 1 ]; then bad=1; elif [ "$rc" -eq 2 ]; then unknown=1; fi
      done
      if [ "$bad" -eq 1 ] && ext_sudo_fixed_service_rule "$ents" "$rest"; then
        ext_todo "sudoers" "$f lets a service account restart one service (kept) - remove it if the README does not need it: $lc"
        printf '%s\n' "$line" >> "$tmp"; continue
      fi
      if [ "$bad" -eq 1 ]; then
        printf '# CPX-disabled: %s\n' "$line" >> "$tmp"; changed=$((changed + 1))
        ext_change "sudoers" "$f" "disabled root-capable rule for non-admin" "$lc"
        continue
      fi
      [ "$unknown" -eq 1 ] && ext_todo "sudoers" "$f grants sudo through an alias - confirm every member is an admin: $lc"
      if [[ "$line" == *NOPASSWD:* ]]; then
        line="${line//NOPASSWD:/PASSWD:}"; changed=$((changed + 1))
        ext_change "sudoers" "$f" "NOPASSWD removed" "$lc"
      fi
      printf '%s\n' "$line" >> "$tmp"
    done 3< "$f"
    if [ "$changed" -gt 0 ]; then
      ext_backup "$f"
      command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
      if ! cat "$tmp" > "$f"; then
        ext_restore "$f"
        ext_fail "sudoers" "Could not write $f - remove the unsafe rules by hand"
      elif ! visudo -cf "$f" >/dev/null 2>&1; then
        ext_restore "$f"
        ext_fail "sudoers" "visudo rejected the edited $f; original restored"
      else
        changed_files+=("$f")
      fi
    fi
    rm -f "$tmp"
  done
  if [ "${#changed_files[@]}" -gt 0 ] && ! visudo -c >/dev/null 2>&1; then
    for f in "${changed_files[@]}"; do ext_restore "$f"; done
    ext_fail "sudoers" "visudo -c failed after edits; all sudoers edits restored"
  fi
}

# ---------------------------------------------------------------------
# EXT 2: SUID/SGID binaries and file capabilities
# ---------------------------------------------------------------------
ext_suid_caps() {
  echo -e "\n${CPX_CYAN}--- EXT: SUID/SGID binaries and file capabilities ---${N}"
  local f b dir mp std line caps keep
  local -a mps=()
  mapfile -t mps < <(findmnt -rn -o TARGET,FSTYPE 2>/dev/null | awk '$2 ~ /^(ext2|ext3|ext4|xfs|btrfs|f2fs|jfs|reiserfs|zfs|vfat|exfat|ntfs|ntfs3|fuseblk|tmpfs)$/ {print $1}' | grep -vE '^/(proc|sys|run|snap|dev)(/|$)')
  [ "${#mps[@]}" -gt 0 ] || mps=(/)
  [ -d /dev/shm ] && mps+=(/dev/shm)
  while IFS= read -r -d '' f <&3; do
    [ -f "$f" ] || continue
    b="${f##*/}"
    dir="${f%/*}"
    std="no"
    case "$dir" in
      /usr/bin|/usr/sbin|/bin|/sbin|/usr/lib|/usr/lib/*|/usr/libexec|/usr/libexec/*|/lib|/lib/*) std="yes" ;;
    esac
    if ext_is_shell_copy "$f"; then
      chmod u-s,g-s -- "$f" 2>/dev/null && ext_change "suid" "$f" "SUID/SGID removed" "shell/interpreter binary"
      if [ "$std" = "no" ] && ! ext_pkg_owned "$f"; then
        if ext_may_destroy; then ext_quarantine "$f" "SUID shell copy"; else ext_todo "suid" "Unpackaged shell copy $f"; fi
      fi
      continue
    fi
    case "$b" in
      ld-linux*|ld.so*|ld-*.so*) chmod u-s,g-s -- "$f" 2>/dev/null && ext_change "suid" "$f" "SUID/SGID removed" "dynamic loader"; continue ;;
    esac
    if ext_name_in "$b" "$CPX_NEVER_SUID"; then
      chmod u-s,g-s -- "$f" 2>/dev/null && ext_change "suid" "$f" "SUID/SGID removed" "GTFOBins program"
      continue
    fi
    keep="no"
    case "$b" in VBox*) keep="legit" ;; esac
    ext_name_in "$b" "$CPX_LEGIT_SUID" && keep="legit"
    if [ "$keep" = "legit" ]; then
      [ "$std" = "yes" ] && continue
      ext_pkg_owned "$f" && continue
      chmod u-s,g-s -- "$f" 2>/dev/null && ext_change "suid" "$f" "SUID/SGID removed" "unpackaged copy of $b outside system directories"
      continue
    fi
    if ext_pkg_owned "$f"; then
      # Screen lockers, sandboxes and login helpers stop working without it, so those stay.
      case "$b" in *helper*|*chkpwd*|*checkpass*|*sandbox*|sudo*|su-rs|su.ws|lxc-user-nic|vmware*|pinger|*pam*) keep="todo" ;; esac
      if [ "$keep" = "todo" ] || ! ext_may_destroy || ext_tool_required "$b"; then
        ext_todo "suid" "Packaged SUID/SGID file not on the allow-list - confirm it is expected: $f ($(ext_pkg_owner "$f"))"
      elif chmod u-s,g-s -- "$f" 2>/dev/null; then
        # The override keeps package updates from switching the bit on again.
        command -v dpkg-statoverride >/dev/null 2>&1 && dpkg-statoverride --add "$(stat -c %U -- "$f" 2>/dev/null)" "$(stat -c %G -- "$f" 2>/dev/null)" "0$(stat -c %a -- "$f" 2>/dev/null)" "$f" >/dev/null 2>&1
        ext_change "suid" "$f" "SUID/SGID removed" "not needed by normal users ($(ext_pkg_owner "$f"))"
      fi
      continue
    fi
    chmod u-s,g-s -- "$f" 2>/dev/null && ext_change "suid" "$f" "SUID/SGID removed" "unpackaged binary"
    case "$f" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*)
        ext_may_destroy && ext_quarantine "$f" "unpackaged SUID file in a user/temp area" ;;
    esac
  done 3< <(for mp in "${mps[@]}"; do find "$mp" -xdev -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null; done | sort -zu)

  # File capabilities (cap_setuid on python/perl etc. is an instant root shell).
  command -v getcap >/dev/null 2>&1 || return 0
  while IFS= read -r line <&3; do
    [ -n "$line" ] || continue
    f="${line%% *}"
    caps="${line#* }"
    [ -f "$f" ] || continue
    b="${f##*/}"
    if ext_name_in "$b" "$CPX_NEVER_SUID" || ext_is_shell_copy "$f"; then
      setcap -r "$f" 2>/dev/null && ext_change "caps" "$f" "capabilities removed" "$caps"
      continue
    fi
    case "${caps,,}" in
      *cap_setuid*|*cap_setgid*|*cap_sys_admin*|*cap_sys_ptrace*|*cap_dac_override*|*cap_dac_read_search*|*cap_chown*|*cap_fowner*|*cap_sys_module*|*cap_sys_rawio*|=ep|=eip|*' =ep'|*' =eip')
        case "$b" in newuidmap|newgidmap|snap-confine|gst-ptp-helper|ping|arping|mtr-packet|gnome-keyring-daemon|fping|clockdiff|traceroute6.iputils|dumpcap|systemd-detect-virt|kwin_wayland) continue ;; esac
        if ext_pkg_owned "$f" && { ! ext_may_destroy || ext_tool_required "$b"; }; then
          ext_todo "caps" "Packaged file with powerful capabilities - confirm: $f $caps"
        else
          setcap -r "$f" 2>/dev/null && ext_change "caps" "$f" "capabilities removed" "had $caps"
        fi
        ;;
    esac
  done 3< <(getcap -r /usr /bin /sbin /lib /lib64 /opt /home /root /tmp /var/tmp /srv /etc 2>/dev/null | sed -E 's/[[:space:]]+=[[:space:]]+/ /')
}

# ---------------------------------------------------------------------
# EXT 3: PAM backdoors (nullok, pam_permit/pam_succeed_if bypasses, pam_exec, rogue modules)
# Lines are neutralized in place (never deleted) so [success=N] jump counts stay valid.
# ---------------------------------------------------------------------
ext_pam_module_path() {
  local mod="$1" d
  if [[ "$mod" == /* ]]; then printf '%s\n' "$mod"; return 0; fi
  for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib/*/security /usr/lib/*/security /lib/security /usr/lib/security /lib64/security; do
    if [ -f "$d/$mod" ]; then printf '%s\n' "$d/$mod"; return 0; fi
  done
  return 1
}

ext_pam_has_auth_include() {
  local f="$1" inc
  grep -Eq '^[[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$)' "$f" && return 0
  grep -Eq '^[[:space:]]*-?auth[[:space:]]+(include|substack)[[:space:]]' "$f" && return 0
  for inc in $(awk '$1 == "@include" {print $2}' "$f" 2>/dev/null); do
    case "$inc" in common-account|common-session|common-session-noninteractive|common-password) continue ;; esac
    [ -f "/etc/pam.d/$inc" ] && grep -Eq '^[[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$)' "/etc/pam.d/$inc" && return 0
  done
  return 1
}

ext_pam() {
  echo -e "\n${CPX_CYAN}--- EXT: PAM authentication stack ---${N}"
  local f line tmp changed type ctl mod args mpath newline svc prog w jump
  local re_nullok='(^|[[:space:]])nullok(_secure)?([[:space:]]|$)' re_badpath='(/tmp/|/var/tmp/|/dev/shm/|/home/|/root/)'
  local re_jump='=([0-9]+)[^0-9]*(.*)$'
  local -a rogue=()
  local -A crossed=()
  for f in /etc/pam.d/*; do
    [ -f "$f" ] || continue
    case "$f" in *.cpbak|*.bak|*.orig|*.dpkg-*|*.ucf-*|*~|*.cpx.*|*.save) continue ;; esac
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    changed=0
    crossed=([auth]=0 [account]=0 [password]=0 [session]=0)
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      newline="$line"
      if [[ "$line" =~ $CPX_RE_PAMLINE ]]; then
        type="${BASH_REMATCH[1]}"
        ctl="${BASH_REMATCH[2]}"
        mod="${BASH_REMATCH[3]}"
        args="${BASH_REMATCH[4]}"
        case "$mod" in
          pam_unix.so|*/pam_unix.so)
            if [[ "$args" =~ $re_nullok ]]; then
              newline=$(printf '%s' "$line" | sed -E 's/[[:space:]]+nullok(_secure)?([[:space:]]|$)/\2/g')
            fi
            ;;
          pam_permit.so|*/pam_permit.so)
            if [ "$ctl" = "sufficient" ]; then
              case "$type" in auth|account|password) newline="$type optional pam_permit.so" ;; esac
            fi
            ;;
          pam_succeed_if.so|*/pam_succeed_if.so)
            if [ "$type" = "auth" ] && [ "$ctl" = "sufficient" ] && [[ "$args" != *nopasswdlogin* ]]; then
              newline="$type optional pam_permit.so"
            fi
            ;;
          pam_exec.so|*/pam_exec.so)
            prog=""
            for w in $args; do
              case "$w" in /*) prog="$w"; break ;; esac
            done
            if [[ "$args" == *expose_authtok* ]] || [[ "$args" =~ $re_badpath ]] || { [ "$type" = "auth" ] && [[ "$ctl" == sufficient || "$ctl" == *success=[0-9d]* ]]; } || ext_cmd_is_malicious "$prog"; then
              newline="$type optional pam_permit.so"
              [ -n "$prog" ] && ext_quarantine_cmd_exe "$prog" "program started by $f"
            elif ext_may_destroy && ext_is_custom_prog "$prog"; then
              newline="$type optional pam_permit.so"
            else
              ext_todo "pam" "$f runs a program through pam_exec - confirm it is expected: ${line}"
            fi
            ;;
          *)
            mpath=$(ext_pam_module_path "$mod")
            if [ -n "$mpath" ] && ! ext_pkg_owned "$mpath"; then
              newline="$type optional pam_permit.so"
              rogue+=("$mpath")
            fi
            ;;
        esac
      fi
      if [ "$newline" != "$line" ]; then
        # A line that no earlier [success=N] jump counts can simply be disabled.
        if [[ "$newline" == *" optional pam_permit.so" ]] && [ "${crossed[$type]}" -eq 0 ]; then newline="# CPX-disabled: $line"; fi
        changed=$((changed + 1))
        ext_change "pam" "$f" "neutralized line" "'${line}' -> '${newline}'"
      fi
      if [[ "$line" =~ $CPX_RE_PAMLINE ]]; then
        type="${BASH_REMATCH[1]}"; w="${BASH_REMATCH[2]}"
        [ "${crossed[$type]}" -gt 0 ] && crossed[$type]=$((crossed[$type] - 1))
        while [[ "$w" =~ $re_jump ]]; do
          jump="${BASH_REMATCH[1]}"; w="${BASH_REMATCH[2]}"
          [ "$((10#$jump))" -gt "${crossed[$type]}" ] && crossed[$type]=$((10#$jump))
        done
      fi
      printf '%s\n' "$newline" >> "$tmp"
    done 3< "$f"
    if [ "$changed" -gt 0 ]; then
      ext_backup "$f"
      cat "$tmp" > "$f"
    fi
    rm -f "$tmp"
  done

  # Services that authenticate users must reach common-auth (a stack made only of
  # pam_permit-style modules accepts any password).
  for svc in sudo sudo-i su su-l login sshd gdm-password lightdm sddm polkit-1 chsh chfn cinnamon-screensaver gnome-screensaver mate-screensaver xscreensaver kde vsftpd; do
    f="/etc/pam.d/$svc"
    [ -f "$f" ] || continue
    ext_pam_has_auth_include "$f" && continue
    if ! grep -E '^[[:space:]]*-?auth[[:space:]]' "$f" | grep -vqE 'pam_permit[.]so|pam_rootok[.]so|pam_env[.]so|pam_nologin[.]so|pam_succeed_if[.]so|pam_listfile[.]so|pam_shells[.]so|pam_faildelay[.]so|pam_securetty[.]so|pam_gnome_keyring[.]so|pam_kwallet5?[.]so|pam_selinux[.]so|pam_wheel[.]so|pam_group[.]so|pam_limits[.]so'; then
      ext_backup "$f"
      printf '@include common-auth\n' >> "$f"
      ext_change "pam" "$f" "restored @include common-auth" "service had no real password check"
    fi
  done

  ext_pam_fix_deny

  # Rogue modules that are no longer referenced anywhere are quarantined.
  for mpath in "${rogue[@]}"; do
    [ -f "$mpath" ] || continue
    if ! grep -RqsF -- "${mpath##*/}" /etc/pam.d 2>/dev/null; then
      if ext_may_destroy; then ext_quarantine "$mpath" "unpackaged PAM module"; else ext_todo "pam" "Unpackaged PAM module $mpath"; fi
    fi
  done
  if [ -f /etc/pam.d/common-auth ] && ! grep -Eq '^[[:space:]]*auth[[:space:]].*pam_(unix|sss|ldap|winbind|krb5)[.]so' /etc/pam.d/common-auth; then
    ext_todo "pam" "/etc/pam.d/common-auth has no password module (pam_unix.so) - review it"
  fi
  [ -f /etc/security/pam_env.conf ] && { ext_filter_lines /etc/security/pam_env.conf "pam" ext_env_line_bad || true; }
  return 0
}

ext_env_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*) return 1 ;; esac
  case "${lc,,}" in ld_preload*|ld_audit*|*bash_env*) return 0 ;; esac
  return 1
}

# Restore 'auth requisite pam_deny.so' in the standard Debian common-auth layout when it was
# deleted or swapped for pam_permit (failed passwords would fall through to pam_permit).
ext_pam_fix_deny() {
  local f=/etc/pam.d/common-auth i n=-1 ui=-1 pi=-1 ni=-1 between=0 tmp action=""
  local re_unix re_permit re_reqpermit re_auth re_deny
  local -a L=()
  [ -f "$f" ] || return 0
  re_deny='^[[:space:]]*-?auth[[:space:]].*pam_deny[.]so'
  grep -Eq "$re_deny" "$f" && return 0
  mapfile -t L < "$f"
  re_unix='^[[:space:]]*auth[[:space:]]+[[]success=([0-9]+)[[:space:]]+default=ignore[]][[:space:]]+pam_unix[.]so'
  re_permit='^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_permit[.]so'
  re_reqpermit='^[[:space:]]*auth[[:space:]]+(requisite|optional|sufficient)[[:space:]]+pam_permit[.]so'
  re_auth='^[[:space:]]*-?auth[[:space:]]'
  for i in "${!L[@]}"; do
    if [ "$ui" -lt 0 ]; then
      if [[ "${L[$i]}" =~ $re_unix ]]; then ui=$i; n="${BASH_REMATCH[1]}"; fi
      continue
    fi
    [[ "${L[$i]}" =~ $re_auth ]] || continue
    [ "$ni" -lt 0 ] && ni=$i
    if [[ "${L[$i]}" =~ $re_permit ]]; then pi=$i; break; fi
    between=$((between + 1))
  done
  [ "$ui" -ge 0 ] || return 0
  if [ "$ni" -ge 0 ] && [ "$n" = "1" ] && [[ "${L[$ni]}" =~ $re_reqpermit ]]; then
    L[$ni]="auth requisite pam_deny.so"
    action="replaced the pam_permit.so line behind pam_unix with pam_deny.so"
  elif [ "$pi" -ge 0 ] && [ "$between" -eq $((n - 1)) ]; then
    action="inserted 'auth requisite pam_deny.so'"
  else
    ext_todo "pam" "/etc/pam.d/common-auth has no pam_deny.so line - review the auth stack"
    return 0
  fi
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  for i in "${!L[@]}"; do
    if [[ "$action" == inserted* ]] && [ "$i" -eq "$pi" ]; then printf 'auth requisite pam_deny.so\n' >> "$tmp"; fi
    printf '%s\n' "${L[$i]}" >> "$tmp"
  done
  ext_backup "$f"
  cat "$tmp" > "$f"
  rm -f "$tmp"
  ext_change "pam" "$f" "$action" "failed passwords were falling through to pam_permit"
}

# ---------------------------------------------------------------------
# Shared helpers for the persistence / service sections
# ---------------------------------------------------------------------
CPX_LB='{'
CPX_RB='}'

ext_word_in() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }

# Print /root, the home of every human account and every /home/* directory (deduplicated).
ext_homes() {
  local u uid home h seen=" "
  {
    echo /root
    while IFS=: read -r u _ uid _ _ home _; do
      [[ "$uid" =~ ^[0-9]+$ ]] || continue
      [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || continue
      echo "$home"
    done < /etc/passwd
    for h in /home/*; do echo "$h"; done
  } | while IFS= read -r h; do
    case "$h" in ""|/|/bin|/sbin|/usr|/usr/*|/var|/etc|/dev|/proc|/sys|/run|/nonexistent) continue ;; esac
    [ -d "$h" ] || continue
    case "$seen" in *" $h "*) continue ;; esac
    seen="$seen$h "
    printf '%s\n' "$h"
  done
}

# ext_tighten MAXMODE PATH [OWNER:GROUP]: remove permission bits outside MAXMODE (never loosens).
ext_tighten() {
  local max="$1" f="$2" owner="${3:-}" cur new
  [ -e "$f" ] && [ ! -L "$f" ] || return 1
  if [ -n "$owner" ] && [ "$(stat -c %U:%G -- "$f" 2>/dev/null)" != "$owner" ]; then
    chown "$owner" -- "$f" 2>/dev/null && ext_change "perms" "$f" "owner set" "$owner"
  fi
  cur=$(stat -c %a -- "$f" 2>/dev/null) || return 1
  [[ "$cur" =~ ^[0-7]+$ ]] || return 1
  new=$(printf '%o' $(( 8#$cur & 8#$max )))
  if [ "$new" != "$cur" ]; then
    chmod "$new" -- "$f" 2>/dev/null && ext_change "perms" "$f" "permissions tightened" "$cur -> $new"
  fi
  return 0
}

# Quarantine the program a malicious job/unit/entry runs, when it is not from a package and is
# either in a temp directory or itself a backdoor script.
ext_quarantine_cmd_exe() {
  local exe
  exe=$(ext_cmd_exe "$1") || return 0
  [[ "$exe" == /* ]] && [ -f "$exe" ] || return 0
  ext_pkg_owned "$exe" && return 0
  case "$exe" in
    /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|/run/shm/*) ;;
    *) ext_file_has_backdoor "$exe" || return 0 ;;
  esac
  ext_may_destroy && ext_quarantine "$exe" "${2:-program used by a malicious job}"
  return 0
}

# Commands a planted cron job typically runs: weaken permissions, add users, stop protection, download.
CPX_RE_TAMPER='(^|[^[:alnum:]_])(chmod[[:space:]]+(-r[[:space:]]+)?[ugoa]*[+][rx]*[ws]|chmod[[:space:]]+(-r[[:space:]]+)?[0-7]?[0-7][0-7][2367]([[:space:]]|$)|useradd|adduser|usermod|chpasswd|ufw[[:space:]]+(disable|reset|allow)|iptables[[:space:]]+(-f|-x|-p|--flush)|nft[[:space:]]+flush|service[[:space:]]+[a-z0-9_.-]+[[:space:]]+stop|systemctl[[:space:]]+(stop|disable|mask)|setcap[[:space:]])|>[[:space:]]*/etc/'
CPX_RE_FETCH='(^|[^[:alnum:]_])(curl|wget)[[:space:]]'
CPX_RE_LOCALURL='(localhost|127[.]0[.]0[.]1)'

# ext_is_custom_prog PATH: true for a program that no package owns and that the README does not name.
ext_is_custom_prog() {
  local p="$1" r
  [[ "$p" == /* ]] || return 1
  case "${p,,}" in
    *vbox*|*virtualbox*|*vmware*|*open-vm*|*qemu-ga*|*spice-vdagent*|*parallels*|*ccs*|*cyberpatriot*|/snap/*|/var/lib/snapd/*|/var/lib/dpkg/*|/opt/google/*|/usr/lib/jvm/*|*/cp-*|*/cpx-*) return 1 ;;
    /var/www/*|/srv/www/*)
      if [ "${REQ_WEB:-no}" = "yes" ] || [ "${REQ_APACHE:-no}" = "yes" ] || [ "${REQ_NGINX:-no}" = "yes" ] || [ "${REQ_LIGHTTPD:-no}" = "yes" ]; then return 1; fi ;;
  esac
  ext_protected_path "$p" && return 1
  ext_tool_required "$p" && return 1
  ext_pkg_owned "$p" && return 1
  r=$(readlink -f -- "$p" 2>/dev/null)
  [ -n "$r" ] && [ "$r" != "$p" ] && ext_pkg_owned "$r" && return 1
  return 0
}

# True when any part of a command line (a; b && c | d) starts such a program or a script of its own folder.
ext_cmd_is_custom() {
  local rest="$1" part exe
  ext_may_destroy || return 1
  ext_tool_required "$rest" && return 1
  rest="${rest//&&/;}"; rest="${rest//|/;};"
  while [[ "$rest" == *';'* ]]; do
    part="${rest%%;*}"
    rest="${rest#*;}"
    part="${part//[()]/ }"
    exe=$(ext_cmd_exe "$part") || continue
    case "$exe" in ./*|../*|'~/'*|'$HOME/'*) return 0 ;; esac
    ext_is_custom_prog "$exe" && return 0
  done
  return 1
}

# A certificate for services that would otherwise send passwords in clear text. Sets CPX_CERT and CPX_KEY.
ext_self_cert() {
  CPX_CERT=/etc/ssl/certs/ssl-cert-snakeoil.pem; CPX_KEY=/etc/ssl/private/ssl-cert-snakeoil.key
  [ -f "$CPX_CERT" ] && [ -f "$CPX_KEY" ] && return 0
  CPX_CERT=/etc/ssl/certs/cpx-selfsigned.pem; CPX_KEY=/etc/ssl/private/cpx-selfsigned.key
  [ -f "$CPX_CERT" ] && [ -f "$CPX_KEY" ] && return 0
  ext_may_destroy && command -v openssl >/dev/null 2>&1 || return 1
  mkdir -p /etc/ssl/certs /etc/ssl/private 2>/dev/null
  if timeout 60 openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$(hostname 2>/dev/null || echo server)" -keyout "$CPX_KEY" -out "$CPX_CERT" >/dev/null 2>&1 && [ -s "$CPX_CERT" ] && [ -s "$CPX_KEY" ]; then
    chown root:root "$CPX_KEY" "$CPX_CERT" 2>/dev/null; chmod 600 "$CPX_KEY"; chmod 644 "$CPX_CERT"
    ext_change "tls" "$CPX_CERT" "created self-signed certificate" "for services that sent passwords in clear text"
    return 0
  fi
  rm -f "$CPX_KEY" "$CPX_CERT"
  return 1
}

ext_ldconf_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*|include*) return 1 ;; esac
  case "$lc" in /tmp*|/var/tmp*|/dev/shm*|/home/*|/root|/root/*|/run/user*|.*) return 0 ;; esac
  return 1
}

ext_ldenv_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" low
  case "$lc" in ""|"#"*|";"*) return 1 ;; esac
  low="${lc,,}"
  case "$low" in *ld_preload*|*ld_audit*|*bash_env*) return 0 ;; esac
  if [[ "$low" == *ld_library_path* ]] && [[ "$low" =~ $CPX_RE_TMPHOME ]]; then return 0; fi
  return 1
}

# Replace malicious lines of a shell script with ':' no-ops (keeps if/fi/case structure valid).
ext_neutralize_script() {
  local f="$1" area="$2" line lc ind tmp changed=0 cont=0
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  grep -Iq . -- "$f" 2>/dev/null || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    lc="${line#"${line%%[![:space:]]*}"}"
    ind="${line%"$lc"}"
    if [ "$cont" -eq 1 ] || ext_line_is_malicious "$line"; then
      if [[ "$lc" == *'\' ]]; then cont=1; else cont=0; fi
      printf '%s: # CPX-disabled: %s\n' "$ind" "$lc" >> "$tmp"
      changed=$((changed + 1))
      ext_change "$area" "$f" "neutralized line" "${lc:0:160}"
      continue
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$f"
  if [ "$changed" -gt 0 ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
    rm -f "$tmp"
    ext_validate_shell_file "$f"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

# ext_scan_script_dir AREA DIR...: quarantine unpackaged backdoor scripts, neutralize backdoor
# lines in packaged ones, list other unpackaged hook scripts for review.
ext_scan_script_dir() {
  local area="$1" d f n real seen=" "
  shift
  for d in "$@"; do
    [ -d "$d" ] || continue
    real=$(readlink -f -- "$d" 2>/dev/null || echo "$d")
    case "$seen" in *" $real "*) continue ;; esac
    seen="$seen$real "
    for f in "$d"/*; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      n="${f##*/}"
      case "$n" in *.dpkg-*|*.ucf-*|*~|*.cpx*|*.save|README|.placeholder) continue ;; esac
      if ext_file_has_backdoor "$f"; then
        if ! ext_pkg_owned "$f" && ext_may_destroy && ext_quarantine "$f" "backdoor script in $d"; then
          if [ "$d" = /etc/init.d ]; then
            update-rc.d -f "$n" remove >/dev/null 2>&1
            systemctl disable "$n" >/dev/null 2>&1
          fi
          continue
        fi
        ext_neutralize_script "$f" "$area" || ext_todo "$area" "Backdoor-like content in $f - review it"
      elif [ "$d" != /etc/profile.d ] && [ "$d" != /etc/acpi ] && ! ext_pkg_owned "$f"; then
        case "${n,,}" in *vbox*|*vmware*|*open-vm*|*parallels*|prl*|xe-*|*xen*|*qemu*|*spice*|*hyperv*|hv-*|*waagent*|ccs*|cyberpatriot*|*cp-*|99-cp*) continue ;; esac
        if ext_may_destroy && ! ext_tool_required "$n"; then
          if [ "$d" = /etc/init.d ]; then
            systemctl disable --now "$n" >/dev/null 2>&1
            update-rc.d -f "$n" remove >/dev/null 2>&1
          fi
          ext_quarantine "$f" "script in $d that no package installed" && continue
        fi
        ext_todo "$area" "Script $f is not from any package - confirm it belongs to the scenario"
      fi
    done
  done
  return 0
}

# ---------------------------------------------------------------------
# EXT 4: persistence - preload, shell start-up files, cron/at, systemd, autostart, udev, hooks
# ---------------------------------------------------------------------
ext_persist_preload() {
  local f=/etc/ld.so.preload line lc lib tmp changed=0 kept ldchanged=0
  local -a libs=() quar=()
  if [ -f "$f" ]; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      lc="${line#"${line%%[![:space:]]*}"}"
      case "$lc" in ""|"#"*) printf '%s\n' "$line" >> "$tmp"; continue ;; esac
      kept=""
      read -ra libs <<< "${lc//:/ }"
      for lib in "${libs[@]}"; do
        if [[ "$lib" =~ $CPX_RE_TMPHOME ]] || ! ext_pkg_owned "$lib"; then
          changed=$((changed + 1))
          ext_change "persistence" "$f" "removed preload entry" "$lib"
          [ -f "$lib" ] && quar+=("$lib")
        elif ext_may_destroy && ! ext_tool_required "$lib"; then
          changed=$((changed + 1))
          ext_change "persistence" "$f" "removed preload entry" "$lib (Ubuntu, Mint and Debian preload nothing)"
        else
          kept="$kept${kept:+ }$lib"
          ext_todo "persistence" "Packaged library preloaded into every process - confirm it is expected: $lib"
        fi
      done
      [ -n "$kept" ] && printf '%s\n' "$kept" >> "$tmp"
    done 3< "$f"
    if [ "$changed" -gt 0 ]; then
      ext_backup "$f"
      command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
      cat "$tmp" > "$f"
    fi
    rm -f "$tmp"
    if ext_may_destroy; then
      for lib in "${quar[@]}"; do ext_quarantine "$lib" "library forced into every process by /etc/ld.so.preload"; done
    fi
  fi
  # A core module may already have deleted /etc/ld.so.preload: still deal with the libraries it named.
  for f in "${RB_DIR:-/nonexistent}/ld.so.preload" /etc/ld.so.preload.cpbak /etc/ld.so.preload.bak /etc/ld.so.preload.cp-bak; do
    [ -f "$f" ] || continue
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      lc="${line#"${line%%[![:space:]]*}"}"
      case "$lc" in ""|"#"*) continue ;; esac
      read -ra libs <<< "${lc//:/ }"
      for lib in "${libs[@]}"; do
        [ -f "$lib" ] || continue
        grep -qsF -- "$lib" /etc/ld.so.preload && continue
        if [[ "$lib" =~ $CPX_RE_TMPHOME ]] || ! ext_pkg_owned "$lib"; then
          if ext_may_destroy; then ext_quarantine "$lib" "library that was listed in /etc/ld.so.preload"
          else ext_todo "persistence" "Library $lib was listed in /etc/ld.so.preload - remove it"; fi
        fi
      done
    done 3< "$f"
  done
  for f in /etc/ld.so.conf /etc/ld.so.conf.d/*.conf; do
    [ -f "$f" ] || continue
    ext_filter_lines "$f" "persistence" ext_ldconf_line_bad && ldchanged=1
  done
  [ "$ldchanged" -eq 1 ] && ldconfig >/dev/null 2>&1
  return 0
}

ext_rc_disable() {
  # ext_rc_disable TEXT MODE INDENT -> CPX_OUT holds a harmless replacement line.
  if [ "$2" = "env" ]; then CPX_OUT="# CPX-disabled: $1"; else CPX_OUT="${3}: # CPX-disabled: $1"; fi
}

# ext_rc_fix_line LINE MODE(shell|env): sets CPX_OUT; returns 0 when the line must change.
ext_rc_fix_line() {
  local line="$1" mode="$2" lc ind low had_export val q rest rt newval e bad=0 name first second
  local re_umask='^umask[[:space:]]+([0-7]{1,4})([[:space:]]*([;#].*)?)$'
  local re_bashenv='(^|[[:space:];])(export[[:space:]]+)?bash_env[[:space:]]*='
  local -a parts=() kept=()
  CPX_OUT="$line"
  lc="${line#"${line%%[![:space:]]*}"}"
  ind="${line%"$lc"}"
  case "$lc" in ""|"#"*|": # CPX-disabled"*) return 1 ;; esac
  low="${lc,,}"
  if [ "$mode" = "env" ]; then
    case "$low" in
      ld_preload*|ld_audit*|bash_env*|"export ld_preload"*|"export ld_audit"*) ext_rc_disable "$lc" "$mode" "$ind"; return 0 ;;
    esac
    if [[ "$low" =~ $CPX_RE_BASHENV ]]; then ext_rc_disable "$lc" "$mode" "$ind"; return 0; fi
  fi
  if [[ "$low" =~ $CPX_RE_LDPRELOAD ]] || [[ "$low" =~ $re_bashenv ]]; then
    ext_rc_disable "$lc" "$mode" "$ind"; return 0
  fi
  if [[ "$low" =~ $CPX_RE_LDLIB ]] && [[ "$low" =~ $CPX_RE_TMPHOME ]]; then
    ext_rc_disable "$lc" "$mode" "$ind"; return 0
  fi
  if [[ "$lc" =~ $CPX_RE_PATHASSIGN ]]; then
    had_export="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    q=""; rest=""
    if [[ "$val" =~ $CPX_RE_DQ ]]; then q='"'; val="${BASH_REMATCH[1]}"; rest="${BASH_REMATCH[2]}"
    elif [[ "$val" =~ $CPX_RE_SQ ]]; then q="'"; val="${BASH_REMATCH[1]}"; rest="${BASH_REMATCH[2]}"
    elif [[ "$val" == *';'* ]]; then rest=";${val#*;}"; val="${val%%;*}"
    fi
    rt="${rest#"${rest%%[![:space:]]*}"}"
    rt="${rt#;}"
    rt="${rt#"${rt%%[![:space:]]*}"}"
    case "$rt" in ""|"#"*|"export PATH"|"export PATH;"*|"export PATH #"*) ;; *) rt="COMPLEX" ;; esac
    case "$val" in *'$('*|*'`'*|*'|'*|*'&'*|*[[:space:]]*) rt="COMPLEX" ;; esac
    IFS=':' read -ra parts <<< "$val"
    for e in "${parts[@]}"; do
      case "$e" in
        ""|.|./*|../*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/run/shm|/run/shm/*|/run/user/*) bad=1 ;;
        /*|'$'*|'~'*) kept+=("$e") ;;
        *) bad=1 ;;
      esac
    done
    case "$val" in :*|*:|*::*) bad=1 ;; esac
    if [ "$bad" -eq 1 ]; then
      if [ "$rt" = "COMPLEX" ]; then
        if ext_may_destroy && [[ "$lc" != *'\' ]] && [ $(( $(printf '%s' "$lc" | tr -cd '"' | wc -c) % 2 )) -eq 0 ]; then ext_rc_disable "$lc" "$mode" "$ind"; return 0; fi
        ext_todo "persistence" "PATH assignment with an unsafe entry needs manual review: ${lc:0:160}"
        return 1
      fi
      if [ "${#kept[@]}" -eq 0 ]; then ext_rc_disable "$lc" "$mode" "$ind"; return 0; fi
      newval=$(IFS=':'; printf '%s' "${kept[*]}")
      CPX_OUT="${ind}${had_export}PATH=${q}${newval}${q}${rest}"
      return 0
    fi
  fi
  if [ "$mode" = "shell" ] && [[ "$lc" =~ $re_umask ]] && (( (8#${BASH_REMATCH[1]} & 2) == 0 )); then
    CPX_OUT="${ind}umask 027${BASH_REMATCH[2]}"
    return 0
  fi
  if [ "$mode" = "shell" ] && [[ "$lc" =~ $CPX_RE_ALIAS ]]; then
    name="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    if ext_word_in "$name" "$CPX_CRIT_CMDS"; then
      if [[ "$val" =~ $CPX_RE_DQ ]] || [[ "$val" =~ $CPX_RE_SQ ]]; then val="${BASH_REMATCH[1]}"; fi
      first=""; second=""
      read -r first second _ <<< "$val"
      first="${first#\\}"
      case "$first" in
        /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*) first="${first##*/}" ;;
      esac
      if [ "$first" != "$name" ]; then ext_rc_disable "$lc" "$mode" "$ind"; return 0; fi
      # alias ps='ps aux | grep -v x', alias sudo='sudo /home/x/y' and the like
      case "$val" in *';'*|*'&'*|*'|'*|*'`'*|*'$('*|*'>'*) ext_rc_disable "$lc" "$mode" "$ind"; return 0 ;; esac
      if [ "$name" = "sudo" ] && [[ "$second" == */* ]]; then ext_rc_disable "$lc" "$mode" "$ind"; return 0; fi
    fi
  fi
  if ext_is_backdoor_text "$lc"; then ext_rc_disable "$lc" "$mode" "$ind"; return 0; fi
  return 1
}

# ext_rc_sanitize FILE MODE: fix one start-up file; returns 0 when the file was changed.
ext_rc_sanitize() {
  local f="$1" mode="${2:-shell}" line lc ind tmp changed=0 infn=0 depth=0 opened=0 cont=0 o c n=0 name m
  local -a msgs=()
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  [ "$(stat -c %s -- "$f" 2>/dev/null || echo 0)" -le 1048576 ] || return 1
  grep -Iq . -- "$f" 2>/dev/null || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    n=$((n + 1))
    lc="${line#"${line%%[![:space:]]*}"}"
    ind="${line%"$lc"}"
    if [ "$infn" -eq 1 ] || [ "$cont" -eq 1 ]; then
      if [ "$infn" -eq 1 ]; then
        o="${lc//[!$CPX_LB]/}"
        c="${lc//[!$CPX_RB]/}"
        depth=$((depth + ${#o} - ${#c}))
        [ "${#o}" -gt 0 ] && opened=1
        if [ "$opened" -eq 1 ] && [ "$depth" -le 0 ]; then infn=0; fi
      fi
      if [ "$cont" -eq 1 ] && [[ "$lc" != *'\' ]]; then cont=0; fi
      printf '%s: # CPX-disabled: %s\n' "$ind" "$lc" >> "$tmp"
      changed=$((changed + 1))
      continue
    fi
    if [ "$mode" = "shell" ]; then
      name=""
      if [[ "$lc" =~ $CPX_RE_FUNC2 ]] || [[ "$lc" =~ $CPX_RE_FUNC1 ]]; then name="${BASH_REMATCH[1]}"; fi
      if [ -n "$name" ] && ext_word_in "$name" "$CPX_CRIT_CMDS"; then
        o="${lc//[!$CPX_LB]/}"
        c="${lc//[!$CPX_RB]/}"
        depth=$(( ${#o} - ${#c} ))
        opened=0
        [ "${#o}" -gt 0 ] && opened=1
        infn=1
        if [ "$opened" -eq 1 ] && [ "$depth" -le 0 ]; then infn=0; fi
        printf '%s: # CPX-disabled: %s\n' "$ind" "$lc" >> "$tmp"
        changed=$((changed + 1))
        msgs+=("disabled shell function overriding '$name' (line $n)")
        continue
      fi
    fi
    if ext_rc_fix_line "$line" "$mode"; then
      changed=$((changed + 1))
      msgs+=("line $n: ${lc:0:160}")
      printf '%s\n' "$CPX_OUT" >> "$tmp"
      if [ "$mode" = "shell" ] && [[ "$lc" == *'\' ]] && [[ "$CPX_OUT" == *"CPX-disabled"* ]]; then cont=1; fi
      continue
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$f"
  if [ "$infn" -eq 1 ]; then
    rm -f "$tmp"
    ext_todo "persistence" "$f overrides a system command with a shell function that could not be removed automatically"
    return 1
  fi
  if [ "$changed" -gt 0 ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
    for m in "${msgs[@]}"; do ext_change "persistence" "$f" "neutralized start-up code" "$m"; done
  fi
  rm -f "$tmp"
  [ "$changed" -gt 0 ]
}

ext_persist_rcfiles() {
  local f h dot seen=" "
  local -a files=() homes=()
  mapfile -t homes < <(ext_homes)
  homes+=(/etc/skel)
  files=(/etc/profile /etc/bash.bashrc /etc/bash.bash_logout /etc/zsh/zshenv /etc/zsh/zprofile /etc/zsh/zshrc /etc/zsh/zlogin /etc/zsh/zlogout /etc/zshenv /etc/zshrc /etc/zprofile /etc/zlogin)
  for f in /etc/profile.d/*.sh /etc/profile.d/*.zsh; do [ -f "$f" ] && files+=("$f"); done
  for h in "${homes[@]}"; do
    for dot in .bashrc .bash_profile .bash_login .profile .bash_logout .bash_aliases .zshrc .zshenv .zprofile .zlogin .zlogout .xprofile .xsessionrc; do
      files+=("$h/$dot")
    done
  done
  for f in "${files[@]}"; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$seen" in *" $f "*) continue ;; esac
    seen="$seen$f "
    if ext_rc_sanitize "$f" shell; then ext_validate_shell_file "$f"; fi
  done
  [ -f /etc/environment ] && ext_rc_sanitize /etc/environment env
  for h in "${homes[@]}"; do
    if [ -f "$h/.pam_environment" ] && [ ! -L "$h/.pam_environment" ]; then ext_rc_sanitize "$h/.pam_environment" env; fi
    if [ -f "$h/.ssh/environment" ] && [ ! -L "$h/.ssh/environment" ]; then ext_rc_sanitize "$h/.ssh/environment" env; fi
  done
  return 0
}

ext_persist_systemd_env() {
  local f h
  for f in /etc/systemd/system.conf /etc/systemd/user.conf /etc/systemd/system.conf.d/*.conf /etc/systemd/user.conf.d/*.conf /etc/environment.d/*.conf; do
    [ -f "$f" ] || continue
    ext_comment_lines "$f" "persistence" ext_ldenv_line_bad
  done
  while IFS= read -r h <&4; do
    for f in "$h"/.config/environment.d/*.conf; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      ext_comment_lines "$f" "persistence" ext_ldenv_line_bad
    done
  done 4< <(ext_homes)
  return 0
}

ext_udev_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  local re_run='RUN([{][a-z]+[}])?[[:space:]]*[+:]?=[[:space:]]*"([^"]*)"'
  local re_prog='(PROGRAM|IMPORT[{]program[}])[[:space:]]*=[[:space:]]*"([^"]*)"'
  case "$lc" in ""|"#"*) return 1 ;; esac
  if [[ "$lc" =~ $re_run ]] && ext_cmd_is_malicious "${BASH_REMATCH[2]}"; then return 0; fi
  if [[ "$lc" =~ $re_prog ]] && ext_cmd_is_malicious "${BASH_REMATCH[2]}"; then return 0; fi
  ext_is_backdoor_text "$lc" && return 0
  return 1
}

ext_persist_udev() {
  local f changed=0
  for f in /etc/udev/rules.d/*.rules /run/udev/rules.d/*.rules /usr/local/lib/udev/rules.d/*.rules /lib/udev/rules.d/*.rules /usr/lib/udev/rules.d/*.rules; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in /lib/*|/usr/lib/*) ext_pkg_owned "$f" && continue ;; esac
    ext_comment_lines "$f" "persistence" ext_udev_line_bad && changed=1
  done
  [ "$changed" -eq 1 ] && udevadm control --reload-rules >/dev/null 2>&1
  return 0
}

ext_cron_line_bad() {
  local line="$1" f="$2" lc cmd sys=0
  lc="${line#"${line%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*) return 1 ;; esac
  case "$f" in /etc/crontab|/etc/cron.d/*) sys=1 ;; esac
  if [[ "$lc" =~ $CPX_RE_ENVASSIGN ]]; then
    ext_ldenv_line_bad "$lc" && return 0
    case "${lc,,}" in *=*/tmp*|*=*/var/tmp*|*=*/dev/shm*) return 0 ;; esac
    return 1
  fi
  if [[ "$lc" =~ $CPX_RE_CRONAT ]]; then
    cmd="${lc#"${BASH_REMATCH[0]}"}"
  elif [[ "$lc" =~ $CPX_RE_CRON5 ]]; then
    cmd="${lc#"${BASH_REMATCH[0]}"}"
  else
    return 1
  fi
  if [ "$sys" -eq 1 ]; then
    cmd="${cmd#"${cmd%%[![:space:]]*}"}"
    case "$cmd" in *[[:space:]]*) cmd="${cmd#*[[:space:]]}" ;; *) cmd="" ;; esac
  fi
  [ -n "$cmd" ] || return 1
  if ext_cmd_is_malicious "$cmd"; then
    ext_quarantine_cmd_exe "$cmd" "program run by a malicious cron job"
    return 0
  fi
  # Jobs in /etc/crontab, in user crontabs and in cron.d files that no package installed.
  ext_may_destroy || return 1
  case "$f" in
    /etc/cron.d/cp-*|/etc/cron.d/cpx-*) return 1 ;;
    /etc/cron.d/*) ext_pkg_owned "$f" && return 1 ;;
  esac
  case "${cmd,,}" in *cyberpatriot*|*ccsclient*|*/ccs/*) return 1 ;; esac
  ext_tool_required "$cmd" && return 1
  [[ "${cmd,,}" =~ $CPX_RE_TAMPER ]] && return 0
  [[ "${cmd,,}" =~ $CPX_RE_FETCH ]] && [[ ! "${cmd,,}" =~ $CPX_RE_LOCALURL ]] && return 0
  ext_cmd_is_custom "$cmd"
}

ext_anacron_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" cmd
  local -a w=()
  case "$lc" in ""|"#"*) return 1 ;; esac
  [[ "$lc" =~ $CPX_RE_ENVASSIGN ]] && { ext_ldenv_line_bad "$lc"; return $?; }
  read -ra w <<< "$lc"
  [ "${#w[@]}" -ge 4 ] || return 1
  cmd="${w[*]:3}"
  ext_cmd_is_malicious "$cmd"
}

ext_persist_cron() {
  local f u d changed=0 grp
  for f in /etc/crontab /etc/cron.d/* /etc/anacrontab; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.dpkg-*|*~|*.cpx*|*.save) continue ;; esac
    if [ "$f" = /etc/anacrontab ]; then
      ext_comment_lines "$f" "cron" ext_anacron_line_bad && changed=1
    else
      ext_comment_lines "$f" "cron" ext_cron_line_bad && changed=1
    fi
  done
  for d in /var/spool/cron/crontabs /var/spool/cron; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      u="${f##*/}"
      case "$u" in tmp.*|*.tmp|.*) continue ;; esac
      if ! getent passwd "$u" >/dev/null 2>&1; then
        if ext_may_destroy; then ext_quarantine "$f" "crontab of a user that does not exist" && changed=1
        else ext_todo "cron" "Crontab for a user that does not exist: $f"; fi
        continue
      fi
      ext_comment_lines "$f" "cron" ext_cron_line_bad && changed=1
    done
  done
  ext_tighten 600 /etc/crontab root:root
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly /etc/cron.d; do
    [ -d "$d" ] && ext_tighten 700 "$d" root:root
  done
  if [ ! -e /etc/cron.allow ]; then
    { echo root; for u in ${ADMIN_USERS:-}; do getent passwd "$u" >/dev/null 2>&1 && echo "$u"; done; } | sort -u > /etc/cron.allow
    grp=root; getent group crontab >/dev/null 2>&1 && grp=crontab
    chown "root:$grp" /etc/cron.allow 2>/dev/null; chmod 640 /etc/cron.allow 2>/dev/null
    ext_change "cron" "/etc/cron.allow" "created" "only root and README admins may use crontab"
  fi
  if command -v at >/dev/null 2>&1 && [ ! -e /etc/at.allow ]; then
    { echo root; for u in ${ADMIN_USERS:-}; do getent passwd "$u" >/dev/null 2>&1 && echo "$u"; done; } | sort -u > /etc/at.allow
    grp=root; getent group daemon >/dev/null 2>&1 && grp=daemon
    chown "root:$grp" /etc/at.allow 2>/dev/null; chmod 640 /etc/at.allow 2>/dev/null
    ext_change "cron" "/etc/at.allow" "created" "only root and README admins may use at"
  fi
  if [ "$changed" -eq 1 ]; then
    systemctl restart cron >/dev/null 2>&1 || systemctl restart crond >/dev/null 2>&1 || true
  fi
  return 0
}

ext_persist_at() {
  local f body line bad
  for f in /var/spool/cron/atjobs/* /var/spool/at/*; do
    [ -f "$f" ] || continue
    case "${f##*/}" in .SEQ|.lockfile|spool) continue ;; esac
    body=$(awk '/marcinDELIMITER/ {n++; next} n == 1' "$f" 2>/dev/null)
    [ -n "$body" ] || body=$(tail -n 20 -- "$f" 2>/dev/null)
    bad=0
    ext_is_backdoor_text "$body" && bad=1
    if [ "$bad" -eq 0 ]; then
      while IFS= read -r line <&3; do
        if ext_line_is_malicious "$line"; then bad=1; break; fi
      done 3<<< "$body"
    fi
    if [ "$bad" -eq 1 ]; then
      if ext_may_destroy; then ext_quarantine "$f" "malicious at job"; else ext_todo "at" "Malicious at job $f"; fi
    elif ext_may_destroy && ! ext_tool_required "$body"; then
      ext_quarantine "$f" "pending one-time job: $(printf '%s\n' "$body" | grep -v '^[[:space:]]*$' | head -n 1 | cut -c1-120)"
    else
      ext_todo "at" "Pending at job $f: $(printf '%s\n' "$body" | grep -v '^[[:space:]]*$' | head -n 1 | cut -c1-120)"
    fi
  done
  return 0
}

ext_unit_line_bad() {
  local line="$1"
  if [[ "$line" =~ $CPX_RE_EXECLINE ]]; then
    ext_cmd_is_malicious "${BASH_REMATCH[1]}"
    return $?
  fi
  if [[ "$line" =~ $CPX_RE_UNITENV ]]; then
    ext_ldenv_line_bad "$line" && return 0
    if [[ "$line" == *EnvironmentFile* ]] && [[ "$line" =~ $CPX_RE_TMPHOME ]]; then return 0; fi
  fi
  return 1
}

ext_unit_socket_shell() {
  local f="$1" exe
  grep -Eiq '^[[:space:]]*StandardInput[[:space:]]*=[[:space:]]*socket' "$f" 2>/dev/null || return 1
  exe=$(sed -nE 's/^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*[-@:+!]*//p' "$f" 2>/dev/null | head -n 1)
  exe="${exe%%[[:space:]]*}"
  case "${exe##*/}" in sh|bash|dash|zsh|ksh|busybox|python*|perl|ruby|php*|nc|ncat|netcat|socat) return 0 ;; esac
  return 1
}

# ext_unit_is_custom FILE: a service file that no package installed and that starts an unpackaged program.
# A service that listens on a port the README allows is kept. Sets CPX_UNIT_CMD.
ext_unit_is_custom() {
  local f="$1" n line pid port
  CPX_UNIT_CMD=""
  ext_may_destroy || return 1
  n="${f##*/}"
  case "$n" in *.service) ;; *) return 1 ;; esac
  case "${n,,}" in snap.*|snap-*|snapd*|*vbox*|*vmware*|*vmtool*|*open-vm*|qemu-*|spice-*|*parallels*|prl*|xe-*|cp-*|cpx-*|ccs*|*cyberpatriot*|cloud-*|dbus-*|display-manager*|mint*|ubuntu*|casper*|netplan*|gpu-manager*|systemd-*) return 1 ;; esac
  ext_pkg_owned "$f" && return 1
  ext_tool_required "${n%.service}" && return 1
  while IFS= read -r line <&5 || [ -n "$line" ]; do
    [[ "$line" =~ $CPX_RE_EXECLINE ]] || continue
    if ext_cmd_is_custom "${BASH_REMATCH[1]}"; then CPX_UNIT_CMD="${line#*=}"; break; fi
  done 5< "$f"
  [ -n "$CPX_UNIT_CMD" ] || return 1
  pid=$(systemctl show -p MainPID --value "$n" 2>/dev/null)
  if [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ]; then
    for port in $(ss -Htlnp 2>/dev/null | grep -F "pid=$pid," | awk '{n = split($4, a, ":"); print a[n]}'); do
      if ext_port_required "$port" tcp; then
        ext_todo "systemd" "Service $n is not from any package but listens on port $port, which the README allows - kept. Remove it if the README does not mention it"
        return 1
      fi
    done
  fi
  return 0
}

ext_persist_units() {
  local f real name d h line cmd bad scope u changed=0 seen=" "
  local -a ufiles=() dropins=()
  for d in /etc/systemd/system /usr/local/lib/systemd/system /lib/systemd/system /usr/lib/systemd/system /etc/systemd/user /usr/lib/systemd/user /run/systemd/system; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f; do ufiles+=("$f"); done < <(find "$d" -maxdepth 1 -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' -o -name '*.path' \) -print0 2>/dev/null)
    while IFS= read -r -d '' f; do dropins+=("$f"); done < <(find "$d" -mindepth 2 -maxdepth 2 -type f -path '*.d/*' -name '*.conf' -print0 2>/dev/null)
  done
  while IFS= read -r h <&4; do
    [ -d "$h/.config/systemd/user" ] || continue
    while IFS= read -r -d '' f; do ufiles+=("$f"); done < <(find "$h/.config/systemd/user" -maxdepth 1 -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' \) -print0 2>/dev/null)
    while IFS= read -r -d '' f; do dropins+=("$f"); done < <(find "$h/.config/systemd/user" -mindepth 2 -maxdepth 2 -type f -path '*.d/*' -name '*.conf' -print0 2>/dev/null)
  done 4< <(ext_homes)

  for f in "${ufiles[@]}"; do
    real=$(readlink -f -- "$f" 2>/dev/null || echo "$f")
    case "$seen" in *" $real "*) continue ;; esac
    seen="$seen$real "
    name="${f##*/}"
    case "${name,,}" in *cyberpatriot*|ccs*) continue ;; esac
    bad=""
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      if [[ "$line" =~ $CPX_RE_EXECLINE ]]; then
        cmd="${BASH_REMATCH[1]}"
        if ext_cmd_is_malicious "$cmd"; then bad="$cmd"; break; fi
      fi
    done 3< "$f"
    if [ -z "$bad" ] && ext_unit_socket_shell "$f"; then bad="socket-activated shell"; fi
    if [ -z "$bad" ] && grep -Eiq '^[[:space:]]*Environment[[:space:]]*=.*(ld_preload|ld_audit)' "$f" 2>/dev/null; then bad="LD_PRELOAD in unit environment"; fi
    if [ -z "$bad" ] && ext_unit_is_custom "$f"; then
      case "$f" in
        */.config/systemd/user/*)
          ext_quarantine "$f" "user service that starts a program from no package: $CPX_UNIT_CMD" && find "${f%/*}" -lname "*/$name" -delete 2>/dev/null ;;
        *)
          for u in "$name" "${name%.service}.timer" "${name%.service}.path" "${name%.service}.socket"; do
            systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u" 2>/dev/null || continue
            systemctl disable --now "$u" >/dev/null 2>&1 && ext_change "systemd" "$u" "switched off" "not from any package: $CPX_UNIT_CMD (if the README needs it: sudo systemctl enable --now $u)"
          done ;;
      esac
      continue
    fi
    [ -n "$bad" ] || continue
    if ext_pkg_owned "$f" || ! ext_may_destroy; then
      ext_comment_lines "$f" "systemd" ext_unit_line_bad && changed=1
      ext_pkg_owned "$f" && ext_todo "systemd" "Packaged unit $f contained a malicious command - reinstall $(ext_pkg_owner "$f")"
      continue
    fi
    case "$f" in
      */.config/systemd/user/*) scope="user" ;;
      /etc/systemd/user/*|/usr/lib/systemd/user/*) scope="global" ;;
      *) scope="system" ;;
    esac
    if [ "$scope" = "system" ]; then
      systemctl disable --now "$name" >/dev/null 2>&1 || systemctl stop "$name" >/dev/null 2>&1
      case "$name" in *.socket) systemctl stop "${name%.socket}.service" >/dev/null 2>&1 ;; esac
    elif [ "$scope" = "global" ]; then
      systemctl --global disable "$name" >/dev/null 2>&1
    fi
    ext_quarantine_cmd_exe "$bad" "program started by malicious unit $name"
    if ext_quarantine "$f" "malicious systemd unit ($bad)"; then
      find /etc/systemd/system /etc/systemd/user -lname "*/$name" -delete 2>/dev/null
      [ "$scope" = "user" ] && find "${f%/*}" -lname "*/$name" -delete 2>/dev/null
      changed=1
    fi
  done

  for f in "${dropins[@]}"; do
    [ -f "$f" ] || continue
    bad=""
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      if ext_unit_line_bad "$line"; then bad="$line"; break; fi
    done 3< "$f"
    [ -n "$bad" ] || continue
    if ! ext_pkg_owned "$f" && ext_may_destroy; then
      [[ "$bad" =~ $CPX_RE_EXECLINE ]] && ext_quarantine_cmd_exe "${BASH_REMATCH[1]}" "program started by a malicious unit drop-in"
      ext_quarantine "$f" "malicious systemd drop-in" && changed=1
    else
      ext_comment_lines "$f" "systemd" ext_unit_line_bad && changed=1
    fi
  done
  [ "$changed" -eq 1 ] && systemctl daemon-reload >/dev/null 2>&1
  return 0
}

ext_desktop_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in
    Exec=*|TryExec=*) ext_cmd_is_malicious "${lc#*=}"; return $? ;;
  esac
  return 1
}

ext_persist_autostart() {
  local f h line bad
  local -a files=()
  for f in /etc/xdg/autostart/*.desktop; do [ -f "$f" ] && files+=("$f"); done
  while IFS= read -r h <&4; do
    for f in "$h"/.config/autostart/*.desktop "$h"/.config/autostart-scripts/* "$h"/.config/plasma-workspace/env/* "$h"/.kde/Autostart/*; do
      [ -f "$f" ] && [ ! -L "$f" ] && files+=("$f")
    done
  done 4< <(ext_homes; echo /etc/skel)
  for f in "${files[@]}"; do
    if [[ "$f" == *.desktop ]]; then
      bad=""
      while IFS= read -r line <&3 || [ -n "$line" ]; do
        if ext_desktop_line_bad "$line"; then bad="${line#*=}"; break; fi
      done 3< "$f"
      if [ -z "$bad" ] && ext_may_destroy && ! ext_pkg_owned "$f"; then
        line=$(grep -m 1 '^[[:space:]]*Exec=' "$f" 2>/dev/null)
        [ -n "$line" ] && ext_cmd_is_custom "${line#*=}" && ext_quarantine "$f" "start-up entry for a program from no package: ${line#*=}"
      fi
      [ -n "$bad" ] || continue
      if ! ext_pkg_owned "$f" && ext_may_destroy; then
        ext_quarantine_cmd_exe "$bad" "program started by a malicious autostart entry"
        ext_quarantine "$f" "malicious autostart entry"
      else
        ext_comment_lines "$f" "persistence" ext_desktop_line_bad
      fi
    elif ext_file_has_backdoor "$f"; then
      if ext_may_destroy; then ext_quarantine "$f" "malicious login script"; else ext_todo "persistence" "Malicious login script $f"; fi
    fi
  done
  return 0
}

ext_apt_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" rest s
  local re_q='"([^"]*)"'
  case "$lc" in ""|"//"*|"#"*) return 1 ;; esac
  rest="$lc"
  while [[ "$rest" =~ $re_q ]]; do
    s="${BASH_REMATCH[1]}"
    rest="${rest#*"${BASH_REMATCH[0]}"}"
    [ -n "$s" ] || continue
    if ext_cmd_is_malicious "$s"; then return 0; fi
  done
  return 1
}

ext_persist_apt_hooks() {
  local f
  local -a changed=()
  for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.dpkg-*|*.ucf-*|*~|*.save|*.bak|*.cpx*|*.disabled) continue ;; esac
    ext_comment_lines "$f" "persistence" ext_apt_line_bad && changed+=("$f")
  done
  if [ "${#changed[@]}" -gt 0 ] && command -v apt-config >/dev/null 2>&1 && ! apt-config dump >/dev/null 2>&1; then
    for f in "${changed[@]}"; do ext_restore "$f"; ext_todo "persistence" "Remove the malicious APT hook in $f manually"; done
    ext_fail "persistence" "APT configuration was invalid after removing hooks; restored ${changed[*]}"
  fi
  return 0
}

ext_persist_sshrc() {
  local f h
  local -a files=(/etc/ssh/sshrc)
  while IFS= read -r h <&4; do files+=("$h/.ssh/rc"); done 4< <(ext_homes)
  for f in "${files[@]}"; do
    [ -f "$f" ] || continue
    if ext_file_has_backdoor "$f"; then
      if ext_may_destroy; then ext_quarantine "$f" "malicious SSH login script"; else ext_neutralize_script "$f" "persistence"; fi
    elif ext_may_destroy; then
      ext_quarantine "$f" "script that runs on every SSH login"
    else
      ext_todo "persistence" "SSH login script $f runs on every SSH login - confirm it is expected"
    fi
  done
  return 0
}

ext_kmod_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  local re_rk='(diamorphine|reptile|suterusu|adore|knark|rootkit|hide_?proc|kovid|puszek|nurupo|singularity)'
  case "$lc" in ""|"#"*|";"*) return 1 ;; esac
  [[ "${lc,,}" =~ $re_rk ]]
}

ext_persist_kmods() {
  local kv f n=0 tmpa tmpb quarantined=0
  local re_rk='(diamorphine|reptile|suterusu|adore|knark|azazel|jynx|bdvl|beurk|vlany|kovid|puszek|rootkit|hide_?proc|nurupo|singularity)'
  kv=$(uname -r 2>/dev/null)
  while IFS= read -r f <&3; do
    [[ "${f,,}" =~ $re_rk ]] && ext_todo "kernel" "Loaded kernel module '$f' looks like a rootkit - delete its file and reboot"
  done 3< <(awk '{print $1}' /proc/modules 2>/dev/null)
  if [ -n "$kv" ] && [ -d "/lib/modules/$kv" ]; then
    tmpa=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 0
    tmpb=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmpa"; return 0; }
    cat /var/lib/dpkg/info/*.list 2>/dev/null | grep -F "/lib/modules/$kv/" | sed -E 's#^/usr/lib/#/lib/#' | sort -u > "$tmpa"
    find "/lib/modules/$kv/" -type f -name '*.ko*' 2>/dev/null | sed -E 's#^/usr/lib/#/lib/#' | sort -u > "$tmpb"
    while IFS= read -r f <&3; do
      case "${f##*/}" in vbox*|vmw*|vmhgfs*|vmci*|vsock*|hv_*|nvidia*|zfs*|spl*|v4l2loopback*|wireguard*) continue ;; esac
      n=$((n + 1))
      if [[ "${f,,}" =~ $re_rk ]] && ext_may_destroy; then
        ext_quarantine "$f" "rootkit-like kernel module" && quarantined=1
      elif [ "$n" -le 15 ]; then
        ext_todo "kernel" "Kernel module not installed by any package: $f"
      fi
    done 3< <(comm -13 "$tmpa" "$tmpb")
    rm -f "$tmpa" "$tmpb"
    [ "$quarantined" -eq 1 ] && depmod -a >/dev/null 2>&1
  fi
  for f in /etc/modules /etc/modules-load.d/*.conf; do
    [ -f "$f" ] || continue
    ext_comment_lines "$f" "kernel" ext_kmod_line_bad
  done
  return 0
}

# Commands named like system tools in directories searched before /usr/bin.
ext_shadowed_cmds() {
  local d f b h
  local -a dirs=(/usr/local/bin /usr/local/sbin /usr/local/games)
  while IFS= read -r h <&4; do dirs+=("$h/bin" "$h/.local/bin"); done 4< <(ext_homes)
  for d in "${dirs[@]}"; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
      [ -f "$f" ] || [ -L "$f" ] || continue
      b="${f##*/}"
      if ext_word_in "$b" "$CPX_CRIT_CMDS"; then
        ext_pkg_owned "$f" && continue
        if ext_may_destroy; then ext_quarantine "$f" "shadows the system command '$b' (searched before /usr/bin)"
        else ext_todo "persistence" "$f shadows the system command $b"; fi
      elif [ -f "$f" ] && [ ! -L "$f" ] && ext_file_has_backdoor "$f" && ! ext_pkg_owned "$f"; then
        if ext_may_destroy; then ext_quarantine "$f" "backdoor script in $d"; else ext_todo "persistence" "Backdoor-like script $f"; fi
      fi
    done
  done
  return 0
}

ext_rclocal_line() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*|"exit 0"*|": #"*) return 1 ;; esac
  return 0
}

ext_persist_scripts() {
  local active
  ext_scan_script_dir "persistence" /etc/update-motd.d /etc/init.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly \
    /etc/X11/Xsession.d /etc/NetworkManager/dispatcher.d /etc/NetworkManager/dispatcher.d/pre-up.d /etc/NetworkManager/dispatcher.d/pre-down.d \
    /etc/network/if-up.d /etc/network/if-pre-up.d /etc/network/if-down.d /etc/network/if-post-down.d /etc/ppp/ip-up.d /etc/ppp/ip-down.d \
    /etc/dhcp/dhclient-enter-hooks.d /etc/dhcp/dhclient-exit-hooks.d /etc/systemd/system-generators /etc/systemd/user-generators \
    /usr/local/lib/systemd/system-generators /lib/systemd/system-shutdown /usr/lib/systemd/system-shutdown /lib/systemd/system-sleep \
    /usr/lib/systemd/system-sleep /etc/pm/sleep.d /etc/acpi /etc/profile.d
  if [ -f /etc/rc.local ]; then
    ext_neutralize_script /etc/rc.local "persistence" || true
    active=$(grep -vE '^[[:space:]]*(#|$|exit[[:space:]]+0|:[[:space:]]+#)' /etc/rc.local 2>/dev/null | head -n 3 | tr '\n' ';' | cut -c1-200)
    if [ -n "$active" ] && ext_may_destroy && ! ext_tool_required "$(cat /etc/rc.local 2>/dev/null)"; then
      ext_comment_lines /etc/rc.local "persistence" ext_rclocal_line && active=""
    fi
    [ -n "$active" ] && ext_todo "persistence" "/etc/rc.local runs commands at boot - review them: $active"
  fi
  ext_shadowed_cmds
  return 0
}

ext_persistence() {
  echo -e "\n${CPX_CYAN}--- EXT: persistence (preload, start-up files, cron, at, systemd, autostart, udev, hooks) ---${N}"
  ext_persist_preload
  ext_persist_rcfiles
  ext_persist_systemd_env
  ext_persist_udev
  ext_persist_cron
  ext_persist_at
  ext_persist_units
  ext_persist_autostart
  ext_persist_apt_hooks
  ext_persist_sshrc
  ext_persist_scripts
  ext_persist_kmods
  return 0
}

# ---------------------------------------------------------------------
# EXT 5: malicious running processes (reverse/bind shells, temp-dir binaries, miners)
# ---------------------------------------------------------------------
ext_proc_stat() {
  # ext_proc_stat PID -> prints "ppid session" (comm may contain spaces/parentheses)
  local st pp sid
  st=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  st="${st##*) }"
  read -r _ pp _ sid _ <<< "$st"
  printf '%s %s\n' "$pp" "$sid"
}

ext_kill_proc() {
  local pid="$1" why="$2" exe cmd a n=0 pcomm low script
  [ -d "/proc/$pid" ] || return 1
  a="$pid"
  while [ -n "$a" ] && [ "$a" -gt 1 ] 2>/dev/null && [ "$n" -lt 30 ]; do
    pcomm=$(cat "/proc/$a/comm" 2>/dev/null)
    case "$pcomm" in
      dpkg|dpkg-*|apt|apt-get|aptitude|unattended-upgr*|packagekitd|aptd|synaptic*|mintupdate*|update-manager|snapd|apt.systemd.dai*|apt-check|do-release-upgr*)
        ext_todo "processes" "Not killing pid $pid ($why): it belongs to a running package-manager job"
        return 1 ;;
    esac
    read -r a _ <<< "$(ext_proc_stat "$a")"
    n=$((n + 1))
  done
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
  low="${cmd,,} ${exe,,}"
  case "$low" in *cyberpatriot*|*/ccs/*|*ccsclient*) return 1 ;; esac
  # never the desktop, the login screen, the network, the VM tools, a kernel thread or this script's own terminal
  [ "$pid" -gt 1 ] 2>/dev/null && [ -n "$low" ] && [ "$low" != " " ] || return 1
  a=$$; n=0
  while [ -n "$a" ] && [ "$a" -gt 1 ] 2>/dev/null && [ "$n" -lt 30 ]; do
    [ "$a" = "$pid" ] && return 1
    read -r a _ <<< "$(ext_proc_stat "$a")"
    n=$((n + 1))
  done
  pcomm=$(cat "/proc/$pid/comm" 2>/dev/null)
  case "$pcomm" in
    Xorg|Xwayland|gnome-*|cinnamon*|mate-*|marco|muffin|mutter*|xfce4-*|xfwm4|kwin*|plasma*|ksmserver|startplasma*|lxsession|lxqt-*|openbox|lightdm*|slick-greeter|gdm*|sddm*|systemd*|"(sd-pam)"|dbus-daemon|dbus-broker*|NetworkManager|nm-*|wpa_supplicant|dhclient|dhcpcd|polkitd|accounts-daemon|udisksd|upowerd|pipewire*|wireplumber|pulseaudio|agetty|login|cron|rsyslogd|auditd|containerd*|VBox*|vmtoolsd|vmware-*|prl*|qemu-ga|spice-vdagent*|hv_*|waagent|xe-daemon)
      if [ -n "$exe" ] && ext_pkg_owned "${exe% (deleted)}"; then ext_todo "processes" "Not killing pid $pid ($pcomm, $why): the VM needs this program"; return 1; fi ;;
  esac
  kill -9 "$pid" 2>/dev/null || return 1
  ext_change "processes" "pid $pid" "killed" "$why: ${cmd:0:160}"
  exe="${exe% (deleted)}"
  if [ -f "$exe" ] && ! ext_pkg_owned "$exe"; then
    case "$exe" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|/run/shm/*) ext_may_destroy && ext_quarantine "$exe" "executable of a killed malicious process" ;;
      *)
        if ext_file_has_backdoor "$exe" || ext_word_in "${exe##*/}" "$CPX_TOOL_NAMES" || [[ "${exe,,}" =~ $CPX_RE_MINER ]]; then
          ext_may_destroy && ext_quarantine "$exe" "executable of a killed malicious process"
        elif ext_may_destroy && ext_is_custom_prog "$exe"; then
          ext_quarantine "$exe" "executable of a killed process, not from any package"
        else
          ext_todo "processes" "Review the program of killed process $pid: $exe"
        fi ;;
    esac
  fi
  script=$(ext_cmd_exe "$cmd")
  if [ -n "$script" ] && [ "$script" != "$exe" ] && [[ "$script" == /* ]] && [ -f "$script" ] && ! ext_pkg_owned "$script"; then
    case "$script" in
      /tmp/*|/var/tmp/*|/dev/shm/*) ext_may_destroy && ext_quarantine "$script" "script of a killed malicious process" ;;
      *) ext_file_has_backdoor "$script" && ext_may_destroy && ext_quarantine "$script" "script of a killed malicious process" ;;
    esac
  fi
  return 0
}

ext_processes() {
  echo -e "\n${CPX_CYAN}--- EXT: malicious running processes ---${N}"
  local d p pp sid mysid exe cmd low fd0 pcomm reason ino line port proto pid script skip=" "
  local re_srv='(http[.]server|simplehttpserver|pyftpdlib|[[:space:]]-m[[:space:]]+smtpd)'
  local re_oneliner='[[:space:]]-[a-z]*[ce][[:space:]]'
  p=$$
  while [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null; do
    skip="$skip$p "
    read -r p _ <<< "$(ext_proc_stat "$p")"
  done
  read -r _ mysid <<< "$(ext_proc_stat $$)"
  for d in /proc/[0-9]*; do
    p="${d#/proc/}"
    [ "$p" -gt 2 ] 2>/dev/null || continue
    case "$skip" in *" $p "*) continue ;; esac
    read -r pp sid <<< "$(ext_proc_stat "$p")"
    [ -n "$pp" ] || continue
    [ "$pp" = "2" ] && continue
    [ -n "$mysid" ] && [ "$sid" = "$mysid" ] && continue
    cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
    [ -n "$cmd" ] || continue
    exe=$(readlink "$d/exe" 2>/dev/null)
    low="${cmd,,}"
    case "$low ${exe,,}" in *cyberpatriot*|*/ccs/*|*ccsclient*) continue ;; esac
    reason=""
    case "$exe" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|/run/shm/*) reason="running from a temporary directory ($exe)" ;;
    esac
    if [ -z "$reason" ]; then
      case "${exe##*/}" in nc|ncat|netcat|nc.traditional|nc.openbsd|socat) reason="netcat/socat process" ;; esac
    fi
    if [ -z "$reason" ]; then
      if [[ "$low" =~ $CPX_RE_DEVTCP ]] || [[ "$low" =~ $CPX_RE_INTERP ]] || [[ "$low" =~ $CPX_RE_MINER ]] || [[ "$low" =~ $CPX_RE_TMPEXEC ]] || [[ "$low" =~ $CPX_RE_NC ]]; then
        reason="backdoor-like command line"
      fi
    fi
    if [ -z "$reason" ]; then
      case "${exe##*/}" in
        bash|sh|dash|zsh|ksh|busybox|python*|perl*|ruby*|php*)
          fd0=$(readlink "$d/fd/0" 2>/dev/null)
          if [[ "$fd0" == socket:* ]]; then
            ino="${fd0//[!0-9]/}"
            if [ -n "$ino" ] && awk -v i="$ino" '$10 == i {f = 1} END {exit !f}' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null; then
              pcomm=$(cat "/proc/$pp/comm" 2>/dev/null)
              case "$pcomm" in sshd|sshd-session|sudo|su|login) ;; *) reason="shell attached to a network socket (reverse/bind shell)" ;; esac
            fi
          fi
          ;;
      esac
    fi
    [ -n "$reason" ] && ext_kill_proc "$p" "$reason"
  done

  command -v ss >/dev/null 2>&1 || return 0
  while IFS= read -r line <&3; do
    [ -n "$line" ] || continue
    proto=tcp
    [[ "$line" == UNCONN* ]] && proto=udp
    port=$(printf '%s\n' "$line" | awk '{print $4}')
    port="${port##*:}"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    ext_port_required "$port" "$proto" && continue
    for pid in $(printf '%s\n' "$line" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
      case "$skip" in *" $pid "*) continue ;; esac
      [ -d "/proc/$pid" ] || continue
      exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
      cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
      low="${cmd,,}"
      case "${exe##*/}" in
        bash|sh|dash|zsh|ksh|busybox|nc|ncat|netcat|nc.traditional|nc.openbsd|socat)
          ext_kill_proc "$pid" "shell/netcat listening on port $port/$proto" ;;
        python*|perl*|ruby*|php*)
          if [[ "$low" =~ $re_srv ]] || [[ "$low " =~ $re_oneliner ]] || [[ "$low" =~ $CPX_RE_TMPHOME ]]; then
            ext_kill_proc "$pid" "interpreter listening on non-README port $port/$proto"
          elif ext_may_destroy && ! ext_tool_required "$cmd" && script=$(ext_cmd_exe "$cmd") && { [[ "$script" != /* ]] || ext_is_custom_prog "$script"; }; then
            ext_kill_proc "$pid" "script from no package listening on non-README port $port/$proto"
          else
            ext_todo "processes" "Interpreter listening on non-README port $port/$proto: pid $pid ${cmd:0:120}"
          fi ;;
        *)
          exe="${exe% (deleted)}"
          if ext_may_destroy && ! ext_tool_required "$cmd" && ext_is_custom_prog "$exe" && ! grep -Eq 'docker|containerd|lxc|libpod|snap[.]' "/proc/$pid/cgroup" 2>/dev/null; then
            ext_kill_proc "$pid" "program from no package listening on non-README port $port/$proto"
          fi ;;
      esac
    done
  done 3< <(ss -Htlnp 2>/dev/null; ss -Hulnp 2>/dev/null)
  return 0
}

# ---------------------------------------------------------------------
# EXT 6: hosts file / TCP wrappers
# ---------------------------------------------------------------------
ext_tcpw_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" low
  case "$lc" in ""|"#"*) return 1 ;; esac
  low="${lc,,}"
  case "$low" in
    *spawn*|*twist*)
      ext_is_backdoor_text "$lc" && return 0
      [[ "$low" =~ $CPX_RE_TMPHOME ]] && return 0 ;;
  esac
  return 1
}

ext_hosts() {
  echo -e "\n${CPX_CYAN}--- EXT: hosts file and TCP wrappers ---${N}"
  local f=/etc/hosts line lc ip cls tmp changed=0 n cmt dom svc
  local -a names=() kept=()
  dom=$(hostname -d 2>/dev/null); dom="${dom,,}"
  if [ -f "$f" ]; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      lc="${line#"${line%%[![:space:]]*}"}"
      case "$lc" in ""|"#"*) printf '%s\n' "$line" >> "$tmp"; continue ;; esac
      cmt=""
      if [[ "$lc" == *"#"* ]]; then cmt="#${lc#*#}"; lc="${lc%%#*}"; fi
      read -ra names <<< "$lc"
      if [ "${#names[@]}" -lt 2 ]; then printf '%s\n' "$line" >> "$tmp"; continue; fi
      ip="${names[0]}"
      names=("${names[@]:1}")
      cls=$(ext_ip_class "$ip")
      kept=()
      for n in "${names[@]}"; do
        if ext_is_public_name "$n"; then
          if [[ "${n,,}" =~ $CPX_RE_WELLKNOWN ]] || [ "$cls" = "public" ] || [ "$cls" = "unspecified" ]; then
            changed=$((changed + 1))
            ext_change "hosts" "$f" "removed mapping" "$ip $n"
            continue
          fi
          if ext_may_destroy && ! ext_tool_required "$n" && { [ -z "$dom" ] || [[ "${n,,}" != *".$dom" ]]; }; then
            changed=$((changed + 1))
            ext_change "hosts" "$f" "removed mapping" "$ip $n (public-looking name pinned to a local address)"
            continue
          fi
          ext_todo "hosts" "Review /etc/hosts entry '$ip $n' (public-looking name pinned to a local address)"
        fi
        kept+=("$n")
      done
      if [ "${#kept[@]}" -eq "${#names[@]}" ]; then printf '%s\n' "$line" >> "$tmp"; continue; fi
      [ "${#kept[@]}" -gt 0 ] && printf '%s\t%s%s\n' "$ip" "${kept[*]}" "${cmt:+ $cmt}" >> "$tmp"
    done 3< "$f"
    if [ "$changed" -gt 0 ]; then
      ext_backup "$f"
      command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
      cat "$tmp" > "$f"
    fi
    rm -f "$tmp"
    ext_tighten 644 "$f" root:root
  fi
  for f in /etc/hosts.allow /etc/hosts.deny; do
    [ -f "$f" ] && ext_comment_lines "$f" "hosts" ext_tcpw_line_bad
  done
  if [ -f /etc/hosts.allow ]; then
    if grep -Eq '^[[:space:]]*[^#[:space:]]' /etc/hosts.deny 2>/dev/null; then
      # Without that line the hosts.deny rules count again, so the services of the README get their own lines.
      if grep -Eiq '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL[[:space:]]*(:[[:space:]]*ALLOW[[:space:]]*)?$' /etc/hosts.allow; then
        if ext_may_destroy; then
          ext_comment_lines /etc/hosts.allow "hosts" ext_tcpw_allow_all
          svc=""
          [ "${SSH_REQUIRED:-no}" = "yes" ] && svc="$svc sshd"
          [ "${REQ_FTP:-no}" = "yes" ] && svc="$svc vsftpd proftpd"
          [ "${REQ_SAMBA:-no}" = "yes" ] && svc="$svc smbd nmbd"
          [ "${REQ_NFS:-no}" = "yes" ] && svc="$svc rpcbind mountd statd lockd rquotad"
          [ "${REQ_MAIL:-no}" = "yes" ] && svc="$svc dovecot imap-login pop3-login"
          [ "${REQ_SNMP:-no}" = "yes" ] && svc="$svc snmpd"
          [ "${REQ_LDAP:-no}" = "yes" ] && svc="$svc slapd"
          ext_append_line /etc/hosts.allow "ALL: LOCAL 127.0.0.1 [::1]"
          for n in $svc; do ext_append_line /etc/hosts.allow "$n: ALL"; done
          ext_change "hosts" "/etc/hosts.allow" "only README services allowed" "ALL: ALL cancelled /etc/hosts.deny;${svc:- none}"
        else
          ext_todo "hosts" "/etc/hosts.allow lets every host in (ALL: ALL) and so cancels /etc/hosts.deny - allow only the services the README needs"
        fi
      fi
    else
      ext_comment_lines /etc/hosts.allow "hosts" ext_tcpw_allow_all
    fi
  fi
  return 0
}

ext_tcpw_allow_all() {
  local lc="${1,,}"
  lc="${lc//[[:space:]]/}"
  case "$lc" in all:all|all:all:allow) return 0 ;; esac
  return 1
}

# ---------------------------------------------------------------------
# Config-edit helpers
# ---------------------------------------------------------------------
# ext_kv FILE KEY VALUE SEP AREA: set KEY (ext_conf_set) and log it; returns 0 only when the file changed.
ext_kv() {
  local f="$1" k="$2" v="$3" sep="$4" area="$5" before after
  [ -f "$f" ] || return 1
  before=$(cksum < "$f" 2>/dev/null)
  ext_conf_set "$f" "$k" "$v" "$sep" || return 1
  after=$(cksum < "$f" 2>/dev/null)
  if [ "$before" != "$after" ]; then ext_change "$area" "$f" "set $k" "$v"; return 0; fi
  return 1
}

# ext_ini_set FILE SECTION KEY VALUE [AREA]: set KEY inside [SECTION] (case/space-insensitive key match).
ext_ini_set() {
  local f="$1" sec="$2" key="$3" val="$4" area="${5:-config}" tmp
  [ -f "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk -v sec="$sec" -v key="$key" -v val="$val" '
    function norm(s) { s = tolower(s); gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
    BEGIN { want = norm(sec); k = norm(key); insec = 0; done = 0 }
    /^[ \t]*\[/ {
      if (insec && !done) { print key "=" val; done = 1 }
      s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*$/, "", s)
      insec = (norm(s) == want)
      print; next
    }
    insec && !/^[ \t]*[#;]/ && index($0, "=") > 0 {
      eq = index($0, "=")
      if (norm(substr($0, 1, eq - 1)) == k) {
        if (!done) { print key "=" val; done = 1 }
        next
      }
    }
    { print }
    END {
      if (!done) {
        if (!insec) { print ""; print "[" sec "]" }
        print key "=" val
      }
    }
  ' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    ext_change "$area" "$f" "set [$sec] $key" "$val"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

# ---------------------------------------------------------------------
# EXT 7: SSH server - unsafe directives in sshd_config and its drop-ins
# ---------------------------------------------------------------------
ext_sshd_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" k v w
  local re_la6='^[[].*[]]:([0-9]+)$' re_la4='^[^:]+:([0-9]+)$' re_inc='(^|[[:space:]])(/tmp|/var/tmp|/dev/shm|/home|/root)/'
  local re_weak='(arcfour|3des|blowfish|cast128|-cbc|hmac-md5|hmac-sha1-96|umac-64|group1-sha1|group-exchange-sha1|ssh-dss|none)'
  local -a ws=()
  local re_kv='^([A-Za-z]+)[[:space:]]*=[[:space:]]*(.*)$'
  case "$lc" in ""|"#"*) return 1 ;; esac
  if [[ "$lc" =~ $re_kv ]]; then k="${BASH_REMATCH[1]}"; v="${BASH_REMATCH[2]}"; else read -r k v <<< "$lc"; fi
  k="${k,,}"
  v="${v%"${v##*[![:space:]]}"}"
  case "$k" in
    permitemptypasswords) [ "${v,,}" = "yes" ] && return 0 ;;
    permituserenvironment) [ "${v,,}" != "no" ] && return 0 ;;
    hostbasedauthentication) [ "${v,,}" = "yes" ] && return 0 ;;
    ignorerhosts) [ "${v,,}" = "no" ] && return 0 ;;
    permitrootlogin) [ "${v,,}" != "no" ] && [ "${SSH_ROOT_LOGIN_POLICY:-no}" = "no" ] && return 0 ;;
    strictmodes|x11uselocalhost|useprivilegeseparation) [ "${v,,}" = "no" ] && return 0 ;;
    loglevel) case "${v,,}" in quiet|fatal|error) return 0 ;; esac ;;
    protocol) [[ "$v" == *1* ]] && return 0 ;;
    port) ext_sshd_port_bad "$v" && return 0 ;;
    listenaddress)
      if [[ "$v" =~ $re_la6 ]] || [[ "$v" =~ $re_la4 ]]; then ext_sshd_port_bad "${BASH_REMATCH[1]}" && return 0; fi ;;
    forcecommand) ext_cmd_is_malicious "$v" && return 0 ;;
    authorizedkeyscommand|authorizedprincipalscommand)
      case "${v,,}" in ""|none) return 1 ;; esac
      ext_cmd_is_malicious "$v" && return 0
      ext_pkg_owned "${v%%[[:space:]]*}" || return 0 ;;
    trustedusercakeys) [ "${v,,}" != "none" ] && return 0 ;;
    authorizedkeysfile|authorizedprincipalsfile)
      read -ra ws <<< "$v"
      for w in "${ws[@]}"; do ext_sshd_keyfile_bad "$w" && return 0; done ;;
    subsystem)
      read -r _ w <<< "$v"
      [[ "$w" =~ $CPX_RE_TMPHOME ]] && return 0
      ext_cmd_is_malicious "$w" && return 0 ;;
    include) [[ "$v" =~ $re_inc ]] && return 0 ;;
    acceptenv)
      read -ra ws <<< "$v"
      for w in "${ws[@]}"; do case "$w" in '*'|LD_*|BASH_ENV|ENV|PATH|IFS|PERL5LIB|PERL5OPT|PYTHONPATH) return 0 ;; esac; done ;;
    ciphers|macs|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|pubkeyacceptedkeytypes)
      # Weak algorithms were added on purpose; without the line sshd uses its strong defaults.
      [[ "${v,,}" =~ $re_weak ]] && return 0 ;;
  esac
  return 1
}

ext_sshd_port_bad() {
  [ "$1" = "${SSH_PORT:-22}" ] && return 1
  ext_port_readme_allowed "$1" tcp && return 1
  return 0
}

# Key files must be per user: ~/.ssh/... or a path that contains %u or %h.
ext_sshd_keyfile_bad() {
  local p="$1" part
  p="${p//\"/}"
  case "$p" in none|"") return 1 ;; esac
  case "$p" in /tmp/*|/var/tmp/*|/dev/shm/*) return 0 ;; esac
  if [[ "$p" == /* ]]; then
    case "$p" in *%u*|*%U*|*%h*) ;; *) return 0 ;; esac
  fi
  while IFS= read -r part; do
    case "$part" in .ssh|.|..|"") ;; .*) return 0 ;; esac
  done <<< "${p//\//$'\n'}"
  return 1
}

ext_ssh() {
  command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: SSH server overrides ---${N}"
  local f eff tmp
  local -a edited=()
  for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "${f##*/}" in 00-cp-hardening.conf|00-cyberpatriot-*.conf) continue ;; esac
    ext_comment_lines "$f" "ssh" ext_sshd_line_bad && edited+=("$f")
  done
  # The hardening drop-in only works when sshd_config still includes the drop-in directory.
  if ls /etc/ssh/sshd_config.d/00-c*.conf >/dev/null 2>&1 && ! grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config[.]d/' /etc/ssh/sshd_config; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null)
    if [ -n "$tmp" ]; then
      ext_backup /etc/ssh/sshd_config
      { echo "Include /etc/ssh/sshd_config.d/*.conf"; cat /etc/ssh/sshd_config; } > "$tmp" && cat "$tmp" > /etc/ssh/sshd_config
      rm -f "$tmp"
      edited+=(/etc/ssh/sshd_config)
      ext_change "ssh" "/etc/ssh/sshd_config" "restored Include of sshd_config.d" "hardening drop-in was being ignored"
    fi
  fi
  if [ "${#edited[@]}" -gt 0 ]; then
    if sshd -t >/dev/null 2>&1; then
      systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || systemctl restart ssh >/dev/null 2>&1 || true
    else
      for f in "${edited[@]}"; do ext_restore "$f"; done
      ext_fail "ssh" "sshd -t rejected the edited configuration; restored ${edited[*]}"
    fi
  fi
  eff=$(sshd -T 2>/dev/null)
  if [ -n "$eff" ]; then
    printf '%s\n' "$eff" | grep -qx 'permitemptypasswords yes' && ext_todo "ssh" "Effective sshd setting still allows empty passwords"
    printf '%s\n' "$eff" | grep -qx 'permituserenvironment yes' && ext_todo "ssh" "Effective sshd setting still allows user environment files"
    if [ "${SSH_ROOT_LOGIN_POLICY:-no}" = "no" ] && printf '%s\n' "$eff" | grep -qx 'permitrootlogin yes'; then
      ext_todo "ssh" "Effective sshd PermitRootLogin is still yes (check Match blocks)"
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 8: network service configurations (only touched when installed)
# ---------------------------------------------------------------------
ext_nfs() {
  local f=/etc/exports
  [ -f "$f" ] || return 0
  if [ "${REQ_NFS:-no}" != "yes" ] && ext_may_destroy && grep -Eq '^[[:space:]]*[^#[:space:]]' "$f"; then
    ext_backup "$f"
    if sed -i -E 's/^([[:space:]]*[^#[:space:]])/# CPX-disabled: \1/' "$f"; then
      ext_change "nfs" "$f" "all shared folders switched off" "NFS is not in the README services"
      command -v exportfs >/dev/null 2>&1 && exportfs -ra >/dev/null 2>&1
      return 0
    fi
  fi
  if grep -Eq '^[^#]*(no_root_squash|[(,]insecure[,)])' "$f"; then
    ext_backup "$f"
    sed -i -E '/^[[:space:]]*#/!{s/no_root_squash/root_squash/g; s/([(,])insecure([,)])/\1secure\2/g}' "$f"
    ext_change "nfs" "$f" "export options hardened" "no_root_squash -> root_squash, insecure -> secure"
    command -v exportfs >/dev/null 2>&1 && exportfs -ra >/dev/null 2>&1
  fi
  grep -Eq '^[^#]*[[:space:]][*]([(]|[[:space:]]|$)' "$f" && ext_todo "nfs" "/etc/exports shares a directory with every host (*) - restrict it to README hosts"
  grep -Eq '^[[:space:]]*/[[:space:]]' "$f" && ext_todo "nfs" "/etc/exports exports the whole root filesystem (/)"
  return 0
}

ext_smb_exec_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" k v
  case "$lc" in ""|"#"*|";"*) return 1 ;; esac
  [[ "$lc" == *=* ]] || return 1
  k="${lc%%=*}"; k="${k,,}"
  v="${lc#*=}"
  case "$k" in
    *exec*|*"magic script"*|*command*|*script*) ext_cmd_is_malicious "$v" && return 0 ;;
  esac
  return 1
}

ext_samba() {
  local f=/etc/samba/smb.conf tmp u ch=0
  [ -f "$f" ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: Samba ---${N}"
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk -v guest="${SAMBA_GUEST_OK:-no}" '
    function norm(s) { s = tolower(s); gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
    /^[ \t]*[#;]/ || index($0, "=") == 0 { print; next }
    {
      eq = index($0, "="); k = norm(substr($0, 1, eq - 1)); v = norm(substr($0, eq + 1))
      match($0, /^[ \t]*/); ind = substr($0, 1, RLENGTH)
      if (guest != "yes" && (k == "guest ok" || k == "public" || k == "guest only" || k == "only guest") && v != "no") { print ind k " = no"; next }
      if (guest != "yes" && k == "map to guest" && v != "never") { print ind k " = never"; next }
      if (guest != "yes" && k == "usershare allow guests" && v != "no") { print ind k " = no"; next }
      if (k == "wide links" && v != "no") { print ind k " = no"; next }
      if (k == "null passwords" && v != "no") { print ind k " = no"; next }
      if ((k == "lanman auth" || k == "ntlm auth") && (v == "yes" || v == "true")) { print ind k " = no"; next }
      print
    }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    ext_change "samba" "$f" "share options hardened" "guest/public/wide links/null passwords"
    ch=1
  fi
  rm -f "$tmp"
  ext_comment_lines "$f" "samba" ext_smb_exec_line_bad && ch=1
  ext_ini_set "$f" global "restrict anonymous" 2 samba && ch=1
  ext_ini_set "$f" global "server signing" mandatory samba && ch=1
  ext_ini_set "$f" global "server min protocol" SMB2 samba && ch=1
  if [ "${SAMBA_GUEST_OK:-no}" != "yes" ]; then
    ext_ini_set "$f" global "map to guest" never samba && ch=1
  fi
  while IFS= read -r u <&3; do
    [ -n "$u" ] || continue
    ext_ini_set "$f" "$u" available no samba && ch=1
    ext_todo "samba" "Samba share [$u] exposed a system folder and was switched off (available = no) - remove it if the README does not need it"
  done 3< <(awk '
    /^[ \t]*[#;]/ { next }
    /^[ \t]*\[/ { s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*$/, "", s); next }
    tolower($0) ~ /^[ \t]*(path|directory)[ \t]*=/ {
      p = $0; sub(/^[^=]*=[ \t]*/, "", p); sub(/[ \t]+$/, "", p); gsub(/"/, "", p)
      if (length(p) > 1) sub(/\/+$/, "", p)
      if (tolower(s) != "global" && (p == "/" || p == "/etc" || p == "/root" || p == "/boot" || p == "/var" || p == "/usr")) print s
    }' "$f")
  if [ "$ch" -eq 1 ]; then
    if command -v testparm >/dev/null 2>&1 && ! testparm -s "$f" >/dev/null 2>&1; then
      ext_restore "$f"
      ext_fail "samba" "testparm rejected the edited smb.conf; restored"
    else
      ext_restart_or_restore smbd "$f"
    fi
  fi
  if command -v pdbedit >/dev/null 2>&1; then
    while IFS=: read -r u _ <&3; do
      [ -n "$u" ] || continue
      ext_is_authorized "$u" && continue
      if ext_may_destroy && pdbedit -x -u "$u" >/dev/null 2>&1; then
        ext_change "samba" "$u" "removed Samba account" "user is not authorized in the README"
      else
        ext_todo "samba" "Samba account for unauthorized user $u"
      fi
    done 3< <(timeout 20 pdbedit -L 2>/dev/null)
  fi
  return 0
}

ext_vsftpd() {
  local f=/etc/vsftpd.conf ch=0 local_en cert key
  [ -f "$f" ] || return 0
  [ "${TRAINING_ROUND2:-no}" = "yes" ] && return 0
  echo -e "\n${CPX_CYAN}--- EXT: vsftpd ---${N}"
  if [ "${FTP_ANON_WRITE:-no}" != "yes" ]; then
    ext_kv "$f" anon_upload_enable NO "=" ftp && ch=1
    ext_kv "$f" anon_mkdir_write_enable NO "=" ftp && ch=1
    ext_kv "$f" anon_other_write_enable NO "=" ftp && ch=1
  fi
  ext_kv "$f" anon_world_readable_only YES "=" ftp && ch=1
  ext_kv "$f" ls_recurse_enable NO "=" ftp && ch=1
  ext_kv "$f" pasv_promiscuous NO "=" ftp && ch=1
  ext_kv "$f" port_promiscuous NO "=" ftp && ch=1
  ext_kv "$f" xferlog_enable YES "=" ftp && ch=1
  ext_kv "$f" hide_ids YES "=" ftp && ch=1
  local_en=$(grep -Ei '^[[:space:]]*local_enable[[:space:]]*=' "$f" | tail -n 1 | cut -d= -f2 | tr -d '[:space:]')
  if [ "${local_en^^}" = "YES" ]; then
    ext_kv "$f" chroot_local_user YES "=" ftp && ch=1
    ext_kv "$f" allow_writeable_chroot YES "=" ftp && ch=1
  fi
  cert=$(grep -E '^[[:space:]]*rsa_cert_file[[:space:]]*=' "$f" | tail -n 1 | cut -d= -f2- | tr -d '[:space:]')
  key=$(grep -E '^[[:space:]]*rsa_private_key_file[[:space:]]*=' "$f" | tail -n 1 | cut -d= -f2- | tr -d '[:space:]')
  [ -n "$key" ] || key="$cert"
  if { [ -z "$cert" ] || [ ! -r "$cert" ] || [ ! -r "$key" ]; } && ext_may_destroy && ext_self_cert; then
    cert="$CPX_CERT"; key="$CPX_KEY"
    ext_kv "$f" rsa_cert_file "$cert" "=" ftp && ch=1
    ext_kv "$f" rsa_private_key_file "$key" "=" ftp && ch=1
  fi
  if [ -n "$cert" ] && [ -r "$cert" ] && [ -r "$key" ]; then
    ext_kv "$f" ssl_enable YES "=" ftp && ch=1
    ext_kv "$f" ssl_sslv2 NO "=" ftp && ch=1
    ext_kv "$f" ssl_sslv3 NO "=" ftp && ch=1
  else
    [ "${REQ_FTP:-no}" != "yes" ] || ext_todo "ftp" "vsftpd has no TLS certificate configured - FTP passwords travel in clear text"
  fi
  if [ -f /etc/ftpusers ] && ! grep -qx 'root' /etc/ftpusers; then
    ext_backup /etc/ftpusers
    echo root >> /etc/ftpusers
    ext_change "ftp" "/etc/ftpusers" "added root" "root may never log in over FTP"
  fi
  [ "$ch" -eq 1 ] && ext_restart_or_restore vsftpd "$f"
  return 0
}

ext_apache_fix_options() {
  local f="$1" tmp
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk '
    {
      line = $0
      if (line ~ /^[ \t]*Options[ \t]/) {
        match(line, /^[ \t]*/); ind = substr(line, 1, RLENGTH)
        rest = substr(line, RLENGTH + 1); sub(/^Options[ \t]+/, "", rest)
        n = split(rest, t, /[ \t]+/)
        signed = 0
        for (i = 1; i <= n; i++) if (t[i] ~ /^[+-]/) signed = 1
        out = ""; changed = 0
        for (i = 1; i <= n; i++) {
          w = t[i]
          if (w == "") continue
          lw = tolower(w)
          if (signed) {
            if (lw == "+indexes" || lw == "indexes") { w = "-Indexes"; changed = 1 }
          } else {
            if (lw == "indexes") { changed = 1; continue }
            if (lw == "all") { w = "FollowSymLinks"; changed = 1 }
          }
          out = out (out == "" ? "" : " ") w
        }
        if (changed) {
          if (out == "") out = "None"
          print ind "Options " out
          next
        }
      }
      print
    }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    ext_change "apache" "$f" "directory listing disabled" "removed Options Indexes/All"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

ext_apache_root_deny() {
  local f="$1" tmp
  [ -f "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk '
    { l = tolower($0) }
    l ~ /^[ \t]*<directory[ \t]+"?\/"?[ \t]*>/ { inroot = 1; print; next }
    inroot && l ~ /^[ \t]*<\/directory>/ { inroot = 0; print; next }
    inroot && l ~ /^[ \t]*require[ \t]+all[ \t]+granted/ { sub(/[Gg][Rr][Aa][Nn][Tt][Ee][Dd]/, "denied"); print; next }
    { print }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    ext_change "apache" "$f" "<Directory /> access denied" "Require all granted -> denied"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

ext_apache() {
  local ctl f m conf=/etc/apache2/conf-available/cpx-hardening.conf created=0 hdr=0
  local -a edited=() dismods=()
  ctl=$(command -v apache2ctl 2>/dev/null || command -v apachectl 2>/dev/null)
  [ -n "$ctl" ] && [ -d /etc/apache2 ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: Apache ---${N}"
  for f in /etc/apache2/apache2.conf /etc/apache2/sites-available/*.conf /etc/apache2/conf-available/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_apache_fix_options "$f" && edited+=("$f")
  done
  ext_apache_root_deny /etc/apache2/apache2.conf && edited+=(/etc/apache2/apache2.conf)
  if [ ! -f "$conf" ]; then
    cat > "$conf" <<'CPXAPACHE'
# CyberPatriot Extension Pack hardening (remove with: a2disconf cpx-hardening)
ServerTokens Prod
ServerSignature Off
TraceEnable Off
FileETag None
<DirectoryMatch "/[.](git|svn|hg|bzr)(/|$)">
  Require all denied
</DirectoryMatch>
<FilesMatch "([.](bak|old|orig|save|swp|swo|sql)|~)$|^[.](env|git|ht)">
  Require all denied
</FilesMatch>
<IfModule mod_headers.c>
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "SAMEORIGIN"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>
CPXAPACHE
    chmod 644 "$conf"
    created=1
    ext_change "apache" "$conf" "created hardening config" "ServerTokens Prod, ServerSignature Off, TraceEnable Off, security headers"
  fi
  [ -e /etc/apache2/mods-enabled/headers.load ] || { a2enmod -q headers >/dev/null 2>&1 && hdr=1; }
  a2enconf -q cpx-hardening >/dev/null 2>&1
  a2enconf -q security >/dev/null 2>&1
  for m in autoindex status info userdir dav dav_fs; do
    [ -e "/etc/apache2/mods-enabled/$m.load" ] || continue
    a2dismod -q -f "$m" >/dev/null 2>&1 && dismods+=("$m")
  done
  ext_apache_runuser
  if [ -f /etc/apache2/mods-available/ssl.conf ] && grep -Eq '^[[:space:]]*SSLProtocol' /etc/apache2/mods-available/ssl.conf; then
    ext_kv /etc/apache2/mods-available/ssl.conf SSLProtocol "all -SSLv3 -TLSv1 -TLSv1.1" " " apache && edited+=(/etc/apache2/mods-available/ssl.conf)
  fi
  if "$ctl" configtest >/dev/null 2>&1; then
    for m in "${dismods[@]}"; do ext_change "apache" "mod_$m" "module disabled" "directory listing / status / userdir / WebDAV"; done
    [ "$hdr" -eq 1 ] && ext_change "apache" "mod_headers" "module enabled" "needed for security headers"
    systemctl reload apache2 >/dev/null 2>&1 || systemctl restart apache2 >/dev/null 2>&1 || true
  else
    for f in "${edited[@]}"; do ext_restore "$f"; done
    for m in "${dismods[@]}"; do a2enmod -q "$m" >/dev/null 2>&1; done
    if [ "$created" -eq 1 ]; then a2disconf -q cpx-hardening >/dev/null 2>&1; rm -f "$conf"; fi
    "$ctl" configtest >/dev/null 2>&1 || a2disconf -q cpx-hardening >/dev/null 2>&1
    ext_fail "apache" "apache2ctl configtest failed after hardening; changes rolled back"
  fi
  [ -d /var/www ] && find /var/www -maxdepth 3 -user www-data -type f 2>/dev/null | head -n 1 | grep -q . && \
    ext_todo "apache" "Web files under /var/www are owned by www-data (the web server could rewrite its own site)"
  return 0
}

ext_nginx() {
  local f
  local -a edited=() files=()
  command -v nginx >/dev/null 2>&1 && [ -f /etc/nginx/nginx.conf ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: Nginx ---${N}"
  f=/etc/nginx/nginx.conf
  if ! grep -Eq '^[[:space:]]*server_tokens[[:space:]]+off[[:space:]]*;' "$f"; then
    ext_backup "$f"
    if grep -Eq '^[[:space:]]*#?[[:space:]]*server_tokens[[:space:]]' "$f"; then
      sed -i -E '0,/^([[:space:]]*)#?[[:space:]]*server_tokens[[:space:]]+[a-z]+[[:space:]]*;/s//\1server_tokens off;/' "$f"
    elif grep -Eq '^[[:space:]]*http[[:space:]]*[{]' "$f"; then
      sed -i -E '0,/^[[:space:]]*http[[:space:]]*[{]/s//&\n    server_tokens off;/' "$f"
    fi
    edited+=("$f")
    ext_change "nginx" "$f" "server_tokens off" "hide the nginx version"
  fi
  mapfile -t files < <(find /etc/nginx -type f \( -name '*.conf' -o -path '*/sites-available/*' -o -path '*/sites-enabled/*' \) 2>/dev/null)
  for f in "${files[@]}"; do
    [ -L "$f" ] && continue
    if grep -Eq '^[[:space:]]*autoindex[[:space:]]+on[[:space:]]*;' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*)autoindex[[:space:]]+on[[:space:]]*;/\1autoindex off;/' "$f"
      edited+=("$f")
      ext_change "nginx" "$f" "autoindex off" "directory listing disabled"
    fi
    if grep -Eq '^[[:space:]]*ssl_protocols[^;]*(SSLv3|TLSv1([[:space:]]|;)|TLSv1[.]1)' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*)ssl_protocols[^;]*;/\1ssl_protocols TLSv1.2 TLSv1.3;/' "$f"
      edited+=("$f")
      ext_change "nginx" "$f" "ssl_protocols TLSv1.2 TLSv1.3" "old TLS/SSL versions disabled"
    fi
  done
  if [ "${#edited[@]}" -gt 0 ]; then
    if nginx -t >/dev/null 2>&1; then
      systemctl reload nginx >/dev/null 2>&1 || true
    else
      for f in "${edited[@]}"; do ext_restore "$f"; done
      ext_fail "nginx" "nginx -t failed after hardening; changes rolled back"
    fi
  fi
  return 0
}

ext_php() {
  local ini ch cur fn add
  local dangerous="exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec"
  local -a restart=()
  for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini; do
    [ -f "$ini" ] || continue
    ch=0
    ext_kv "$ini" expose_php Off " = " php && ch=1
    ext_kv "$ini" allow_url_include Off " = " php && ch=1
    ext_kv "$ini" allow_url_fopen Off " = " php && ch=1
    ext_kv "$ini" display_errors Off " = " php && ch=1
    ext_kv "$ini" display_startup_errors Off " = " php && ch=1
    ext_kv "$ini" log_errors On " = " php && ch=1
    ext_kv "$ini" session.cookie_httponly 1 " = " php && ch=1
    ext_kv "$ini" session.use_strict_mode 1 " = " php && ch=1
    ext_kv "$ini" session.use_only_cookies 1 " = " php && ch=1
    ext_kv "$ini" mail.add_x_header Off " = " php && ch=1
    cur=$(grep -E '^[[:space:]]*disable_functions[[:space:]]*=' "$ini" | tail -n 1 | cut -d= -f2- | tr -d '[:space:]"')
    add="$cur"
    for fn in ${dangerous//,/ }; do
      case ",$add," in *",$fn,"*) ;; *) add="${add:+$add,}$fn" ;; esac
    done
    [ "$add" != "$cur" ] && ext_kv "$ini" disable_functions "$add" " = " php && ch=1
    if [ "$ch" -eq 1 ]; then
      case "$ini" in
        */apache2/*) restart+=(apache2) ;;
        */fpm/*) restart+=("php$(printf '%s' "$ini" | cut -d/ -f4)-fpm") ;;
      esac
    fi
  done
  for fn in $(printf '%s\n' "${restart[@]}" | sort -u); do
    systemctl is-active --quiet "$fn" 2>/dev/null && { systemctl restart "$fn" >/dev/null 2>&1 || ext_fail "php" "$fn did not restart after php.ini hardening"; }
  done
  return 0
}

ext_mysql() {
  local spec out u
  local -a cli=()
  command -v mysql >/dev/null 2>&1 || return 0
  systemctl is-active --quiet mysql 2>/dev/null || systemctl is-active --quiet mariadb 2>/dev/null || systemctl is-active --quiet mysqld 2>/dev/null || return 0
  echo -e "\n${CPX_CYAN}--- EXT: MySQL/MariaDB accounts ---${N}"
  if timeout 15 mysql --protocol=socket -uroot -N -B -e 'SELECT 1' >/dev/null 2>&1; then
    cli=(mysql --protocol=socket -uroot -N -B)
  elif [ -r /etc/mysql/debian.cnf ] && timeout 15 mysql --defaults-file=/etc/mysql/debian.cnf -N -B -e 'SELECT 1' >/dev/null 2>&1; then
    cli=(mysql --defaults-file=/etc/mysql/debian.cnf -N -B)
  else
    ext_todo "mysql" "Could not log in to MySQL/MariaDB as root automatically - remove anonymous users, remote root and the test database by hand"
    return 0
  fi
  while IFS= read -r spec <&3; do
    [ -n "$spec" ] || continue
    timeout 15 "${cli[@]}" -e "DROP USER ${spec};" >/dev/null 2>&1 && ext_change "mysql" "$spec" "dropped account" "anonymous account"
  done 3< <(timeout 15 "${cli[@]}" -e "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User=''" 2>/dev/null)
  while IFS= read -r spec <&3; do
    [ -n "$spec" ] || continue
    timeout 15 "${cli[@]}" -e "DROP USER ${spec};" >/dev/null 2>&1 && ext_change "mysql" "$spec" "dropped account" "root login from remote hosts"
  done 3< <(timeout 15 "${cli[@]}" -e "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1')" 2>/dev/null)
  if [ -n "$(timeout 15 "${cli[@]}" -e "SHOW DATABASES LIKE 'test'" 2>/dev/null)" ]; then
    timeout 15 "${cli[@]}" -e "DROP DATABASE IF EXISTS test;" >/dev/null 2>&1 && ext_change "mysql" "test" "dropped database" "default test database"
  fi
  timeout 15 "${cli[@]}" -e "DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%'; FLUSH PRIVILEGES;" >/dev/null 2>&1
  out=$(timeout 15 "${cli[@]}" -e "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE authentication_string='' AND plugin IN ('mysql_native_password','caching_sha2_password','sha256_password','')" 2>/dev/null)
  if [ -n "$out" ] && ext_may_destroy; then
    while IFS=$'\t' read -r spec u <&3; do
      [ -n "$spec" ] && [ -n "$u" ] || continue
      case "$u" in mysql.*|mariadb.sys) continue ;; esac
      ext_tool_required "$u" && continue
      if [ "$u" = root ]; then
        # root keeps working for 'sudo mysql', but nobody else can use the empty password any more
        if timeout 15 "${cli[@]}" -e "ALTER USER ${spec} IDENTIFIED WITH auth_socket;" >/dev/null 2>&1 || timeout 15 "${cli[@]}" -e "ALTER USER ${spec} IDENTIFIED VIA unix_socket;" >/dev/null 2>&1; then
          ext_change "mysql" "$spec" "socket login only" "root had no password"
        fi
      else
        timeout 15 "${cli[@]}" -e "ALTER USER ${spec} ACCOUNT LOCK;" >/dev/null 2>&1 && ext_change "mysql" "$spec" "account locked" "it had no password"
      fi
    done 3< <(timeout 15 "${cli[@]}" -e "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)), User FROM mysql.user WHERE User<>'' AND authentication_string='' AND plugin IN ('mysql_native_password','caching_sha2_password','sha256_password','')" 2>/dev/null)
  fi
  [ -n "$out" ] && ext_todo "mysql" "MySQL accounts without a password (locked where possible, set one if the README needs the account): $(printf '%s' "$out" | tr '\n' ' ')"
  out=$(timeout 15 "${cli[@]}" -e "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE (Super_priv='Y' OR File_priv='Y' OR Grant_priv='Y' OR Shutdown_priv='Y') AND User NOT IN ('root','mysql.session','mysql.sys','mariadb.sys','debian-sys-maint','mysql.infoschema')" 2>/dev/null)
  [ -n "$out" ] && ext_todo "mysql" "Non-root MySQL accounts with admin privileges (SUPER/FILE/GRANT): $(printf '%s' "$out" | tr '\n' ' ')"
  [ -f /etc/mysql/debian.cnf ] && ext_tighten 600 /etc/mysql/debian.cnf
  return 0
}

ext_postgres() {
  local hba tmp bad
  for hba in /etc/postgresql/*/*/pg_hba.conf; do
    [ -f "$hba" ] || continue
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    awk '
      /^[ \t]*#/ || NF < 4 { print; next }
      {
        for (i = 4; i <= NF; i++) {
          if ($i ~ /^(trust|reject|md5|password|scram-sha-256|gss|sspi|ident|peer|pam|ldap|radius|cert)$/) {
            if ($i == "trust") { $i = ($1 == "local") ? "peer" : "md5" }
            else if ($i == "password") { $i = "md5" }
            break
          }
        }
        print
      }' "$hba" > "$tmp"
    if [ -s "$tmp" ] && ! cmp -s "$tmp" "$hba"; then
      ext_backup "$hba"
      cat "$tmp" > "$hba"
      ext_change "postgresql" "$hba" "trust/password authentication replaced" "local -> peer, host -> md5"
      systemctl reload postgresql >/dev/null 2>&1 || true
      sleep 1
      bad=$(cd / && timeout 15 runuser -u postgres -- psql -tAc "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL" 2>/dev/null | tr -d '[:space:]')
      if [ -n "$bad" ] && [ "$bad" != "0" ]; then
        ext_restore "$hba"
        systemctl reload postgresql >/dev/null 2>&1 || true
        ext_fail "postgresql" "pg_hba.conf had errors after editing; restored $hba"
      fi
    fi
    rm -f "$tmp"
  done
  return 0
}

ext_redis() {
  local f=/etc/redis/redis.conf ch=0
  [ -f "$f" ] || return 0
  ext_kv "$f" protected-mode yes " " redis && ch=1
  if [ "${REQ_REDIS:-no}" != "yes" ] && grep -Eq '^[[:space:]]*bind[[:space:]].*(0[.]0[.]0[.]0|[*]|::)' "$f"; then
    ext_kv "$f" bind "127.0.0.1" " " redis && ch=1
  fi
  grep -Eq '^[[:space:]]*requirepass[[:space:]]+[^[:space:]]' "$f" || [ "${REQ_REDIS:-no}" != "yes" ] || ext_todo "redis" "Redis has no password (requirepass) - set one if README allows"
  [ "$ch" -eq 1 ] && ext_restart_or_restore redis-server "$f"
  return 0
}

ext_bind() {
  local f=/etc/bind/named.conf.options ch=0
  [ -f "$f" ] && command -v named-checkconf >/dev/null 2>&1 || return 0
  grep -Eq '^[[:space:]]*options[[:space:]]*[{]' "$f" || return 0
  ext_backup "$f"
  if ! grep -Eq '^[^#/]*version[[:space:]]+"' "$f"; then
    sed -i -E '0,/^[[:space:]]*options[[:space:]]*[{]/s//&\n\tversion "none";/' "$f"; ch=1
    ext_change "dns" "$f" "version hidden" 'version "none"'
  fi
  if ! grep -Eq '^[^#/]*allow-transfer' "$f"; then
    sed -i -E '0,/^[[:space:]]*options[[:space:]]*[{]/s//&\n\tallow-transfer { none; };/' "$f"; ch=1
    ext_change "dns" "$f" "zone transfers blocked" "allow-transfer { none; }"
  fi
  if ! grep -Eq '^[^#/]*allow-recursion' "$f"; then
    sed -i -E '0,/^[[:space:]]*options[[:space:]]*[{]/s//&\n\tallow-recursion { localhost; localnets; };/' "$f"; ch=1
    ext_change "dns" "$f" "recursion limited" "allow-recursion { localhost; localnets; }"
  fi
  if [ "$ch" -eq 1 ]; then
    if named-checkconf >/dev/null 2>&1; then
      systemctl reload named >/dev/null 2>&1 || systemctl reload bind9 >/dev/null 2>&1 || true
    else
      ext_restore "$f"
      ext_fail "dns" "named-checkconf failed after hardening; restored $f"
    fi
  fi
  return 0
}

ext_mail() {
  local mn rr ch=0 f
  if command -v postconf >/dev/null 2>&1 && [ -f /etc/postfix/main.cf ]; then
    ext_backup /etc/postfix/main.cf
    mn=$(postconf -h mynetworks 2>/dev/null)
    case " $mn " in
      *" 0.0.0.0/0 "*|*" 0/0 "*|*"::/0"*)
        postconf -e 'mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128' && { ch=1; ext_change "mail" "postfix mynetworks" "open relay closed" "was: $mn"; } ;;
    esac
    rr=$(postconf -h smtpd_relay_restrictions 2>/dev/null)
    case "$rr" in
      *reject_unauth_destination*|*defer_unauth_destination*) ;;
      *) postconf -e 'smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination' && { ch=1; ext_change "mail" "postfix smtpd_relay_restrictions" "relaying restricted" "was: ${rr:-<empty>}"; } ;;
    esac
    [ "$(postconf -h disable_vrfy_command 2>/dev/null)" = "yes" ] || { postconf -e 'disable_vrfy_command = yes' && { ch=1; ext_change "mail" "postfix" "VRFY disabled" "user enumeration"; }; }
    [ "$(postconf -h smtpd_helo_required 2>/dev/null)" = "yes" ] || { postconf -e 'smtpd_helo_required = yes' && { ch=1; ext_change "mail" "postfix" "HELO required"; }; }
    case "$(postconf -h smtpd_banner 2>/dev/null)" in
      *mail_name*|*Postfix*|*Debian*|*Ubuntu*) postconf -e 'smtpd_banner = $myhostname ESMTP' && { ch=1; ext_change "mail" "postfix" "banner hides software version"; } ;;
    esac
    if [ "${REQ_MAIL:-no}" != "yes" ] && [ "$(postconf -h inet_interfaces 2>/dev/null)" = "all" ]; then
      postconf -e 'inet_interfaces = loopback-only' && { ch=1; ext_change "mail" "postfix" "listens on loopback only" "mail server not required by README"; }
    fi
    if [ "$ch" -eq 1 ]; then
      if postfix check >/dev/null 2>&1; then
        systemctl restart postfix >/dev/null 2>&1 || true
      else
        ext_restore /etc/postfix/main.cf
        ext_fail "mail" "postfix check failed after hardening; restored main.cf"
      fi
    fi
  fi
  if command -v doveconf >/dev/null 2>&1; then
    ch=0
    f=/etc/dovecot/conf.d/10-auth.conf
    [ -f "$f" ] && ! doveconf -n 2>/dev/null | head -n 1 | grep -Eq ' (2[.][4-9]|[3-9][.])' && ext_kv "$f" disable_plaintext_auth yes " = " mail && ch=1
    if [ "$ch" -eq 1 ]; then
      if doveconf -n >/dev/null 2>&1; then ext_restart_or_restore dovecot "$f"; else ext_restore "$f"; ext_fail "mail" "doveconf rejected the change; restored $f"; fi
    fi
  fi
  return 0
}

ext_snmp_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  local -a w=()
  case "$lc" in ""|"#"*) return 1 ;; esac
  read -ra w <<< "$lc"
  case "${w[0],,}" in
    rwcommunity|rwcommunity6|rwuser) return 0 ;;
    rocommunity|rocommunity6) case "${w[1],,}" in public|private|community|"") return 0 ;; esac ;;
    com2sec|com2sec6) case "${w[3],,}" in public|private|community) return 0 ;; esac ;;
    extend|extend-sh|exec|sh|pass|pass_persist|extendfix)
      ext_cmd_is_malicious "${w[*]:2}" && return 0
      ext_cmd_is_malicious "${w[*]:3}" && return 0 ;;
  esac
  return 1
}

ext_snmp() {
  local f=/etc/snmp/snmpd.conf
  [ -f "$f" ] || return 0
  if ext_comment_lines "$f" "snmp" ext_snmp_line_bad; then
    ext_restart_or_restore snmpd "$f"
  fi
  return 0
}

ext_inetd_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" svc
  local re_sh='[[:space:]]/(usr/)?bin/(ba|da|z|k)?sh([[:space:]]|$)'
  case "$lc" in ""|"#"*) return 1 ;; esac
  read -r svc _ <<< "$lc"
  case "${svc,,}" in telnet|shell|login|exec|rsh|rlogin|rexec|tftp|finger|chargen|daytime|echo|discard|time|talk|ntalk|uucp|netstat|systat) return 0 ;; esac
  [[ "$lc" =~ $re_sh ]] && return 0
  ext_is_backdoor_text "$lc"
}

ext_inetd() {
  local f ch=0 name
  if [ -f /etc/inetd.conf ] && ext_comment_lines /etc/inetd.conf "inetd" ext_inetd_line_bad; then
    systemctl restart inetd >/dev/null 2>&1 || systemctl restart openbsd-inetd >/dev/null 2>&1 || true
  fi
  for f in /etc/xinetd.d/*; do
    [ -f "$f" ] || continue
    name="${f##*/}"
    case "${name,,}" in
      telnet*|rsh*|rlogin*|rexec*|tftp*|finger*|chargen*|daytime*|echo*|discard*|time*|talk*|ntalk*) ;;
      *) grep -Eq '^[[:space:]]*server[[:space:]]*=[[:space:]]*/(usr/)?bin/(ba|da|z)?sh' "$f" || continue ;;
    esac
    grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*yes' "$f" && continue
    ext_backup "$f"
    if grep -Eq '^[[:space:]]*disable[[:space:]]*=' "$f"; then
      sed -i -E 's/^([[:space:]]*disable[[:space:]]*=[[:space:]]*).*/\1yes/' "$f"
    else
      sed -i -E '0,/^[[:space:]]*[{]/s//&\n\tdisable = yes/' "$f"
    fi
    ext_change "inetd" "$f" "xinetd service disabled"
    ch=1
  done
  [ "$ch" -eq 1 ] && { systemctl restart xinetd >/dev/null 2>&1 || true; }
  return 0
}

# Takes the unencrypted Docker API port (anyone who reaches it is root) out of the start settings.
ext_docker_tcp() {
  local f tmp
  local -a edited=()
  f=/etc/docker/daemon.json
  if [ -f "$f" ] && grep -q '2375' "$f" && command -v python3 >/dev/null 2>&1; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
    if python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
h=d.get("hosts",[])
h=[h] if isinstance(h,str) else h
k=[x for x in h if not (x.startswith("tcp://") and x.rstrip("/").endswith(":2375"))]
d.pop("hosts",None)
if k: d["hosts"]=k
print(json.dumps(d,indent=2))' "$f" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
      ext_backup "$f"
      cat "$tmp" > "$f"; edited+=("$f")
    fi
    rm -f "$tmp"
  fi
  for f in /etc/default/docker /etc/systemd/system/docker.service.d/*.conf /etc/systemd/system/docker.service; do
    [ -f "$f" ] && grep -Eq '^[^#]*tcp://[^[:space:]"]*:2375' "$f" || continue
    ext_backup "$f"
    sed -i -E 's#[[:space:]]*(-H|--host)[[:space:]=]*tcp://[^[:space:]"]*:2375/?##g' "$f"
    edited+=("$f")
  done
  [ "${#edited[@]}" -gt 0 ] || return 0
  for f in "${edited[@]}"; do ext_change "docker" "$f" "unencrypted API port closed" "tcp port 2375 gives root to everyone who reaches it"; done
  systemctl daemon-reload >/dev/null 2>&1
  systemctl is-active --quiet docker 2>/dev/null && ext7_docker_restart old "${edited[@]}"
  return 0
}

ext_misc_daemons() {
  local f
  ext_squid
  ext_may_destroy && ext_docker_tcp
  for f in /etc/docker/daemon.json /etc/default/docker; do
    [ -f "$f" ] && grep -Eq 'tcp://(0[.]0[.]0[.]0|[*]|:)?:?2375' "$f" && ext_todo "docker" "Docker API is exposed without TLS on port 2375 ($f)"
  done
  if [ -S /var/run/docker.sock ] && [ -n "$(find /var/run/docker.sock -perm -0002 2>/dev/null)" ]; then
    chmod o-rw /var/run/docker.sock 2>/dev/null && ext_change "docker" "/var/run/docker.sock" "world access removed" "anyone could become root through the Docker socket"
  fi
  return 0
}

ext_services_config() {
  ext_server_configs
  ext_nfs
  ext_samba
  ext_vsftpd
  ext_apache
  ext_nginx
  ext_php
  ext_mysql
  ext_postgres
  ext_redis
  ext_bind
  ext_mail
  ext_snmp
  ext_inetd
  ext_misc_daemons
  return 0
}

# ---------------------------------------------------------------------
# EXT 9: kernel parameters (sysctl)
# ---------------------------------------------------------------------
declare -A CPX_SYSCTL_WANT=()

ext_sysctl_conflict() {
  local lc="${1#"${1%%[![:space:]]*}"}" k v want
  case "$lc" in ""|"#"*|";"*) return 1 ;; esac
  [[ "$lc" == *=* ]] || return 1
  k="${lc%%=*}"
  v="${lc#*=}"
  k="${k//[[:space:]]/}"
  k="${k#-}"
  k="${k//\//.}"
  [ -n "$k" ] || return 1
  v=$(trim_ws "$v")
  want="${CPX_SYSCTL_WANT[$k]-}"
  [ -n "$want" ] || return 1
  [ "$v" = "$want" ] && return 1
  return 0
}

ext_sysctl() {
  echo -e "\n${CPX_CYAN}--- EXT: kernel parameters (sysctl) ---${N}"
  local f=/etc/sysctl.d/99-cp-ext.conf k v line tmp live bad="" router="no"
  local -a order=()
  CPX_SYSCTL_WANT=()
  if [ -f /etc/sysctl.d/99-cp-hardening.conf ]; then
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      case "$line" in ""|"#"*|";"*) continue ;; esac
      [[ "$line" == *=* ]] || continue
      k="${line%%=*}"; k="${k//[[:space:]]/}"
      v=$(trim_ws "${line#*=}")
      [ -n "$k" ] && CPX_SYSCTL_WANT[$k]="$v"
    done 3< /etc/sysctl.d/99-cp-hardening.conf
  fi
  if command -v docker >/dev/null 2>&1 || command -v lxd >/dev/null 2>&1 || command -v libvirtd >/dev/null 2>&1 || [ "${REQ_VPN:-no}" = "yes" ]; then router="yes"; fi
  for line in kernel.kexec_load_disabled=1 dev.tty.ldisc_autoload=0 vm.unprivileged_userfaultfd=0 \
              net.ipv6.conf.all.forwarding=0 net.ipv6.conf.default.forwarding=0 net.ipv4.ip_forward=0 \
              net.ipv4.conf.all.proxy_arp=0 net.ipv4.conf.default.proxy_arp=0 kernel.randomize_va_space=2 fs.suid_dumpable=0 \
              kernel.kptr_restrict=2 kernel.dmesg_restrict=1 net.ipv4.tcp_syncookies=1 net.ipv4.conf.all.accept_redirects=0 \
              net.ipv4.conf.default.accept_redirects=0 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0 \
              net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.default.accept_source_route=0 net.ipv4.conf.all.secure_redirects=0 \
              net.ipv4.conf.default.secure_redirects=0 net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1 \
              net.ipv4.icmp_echo_ignore_broadcasts=1 net.ipv4.icmp_ignore_bogus_error_responses=1 net.ipv4.conf.all.rp_filter=1 \
              net.ipv4.conf.default.rp_filter=1 net.ipv6.conf.all.accept_redirects=0 net.ipv6.conf.default.accept_redirects=0 \
              net.ipv6.conf.all.accept_source_route=0 net.ipv6.conf.default.accept_source_route=0 kernel.yama.ptrace_scope=1 \
              fs.protected_hardlinks=1 fs.protected_symlinks=1 fs.protected_fifos=2 fs.protected_regular=2 kernel.sysrq=0 \
              kernel.perf_event_paranoid=3 kernel.unprivileged_bpf_disabled=1 net.core.bpf_jit_harden=2 net.ipv4.tcp_rfc1337=1 \
              net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0; do
    k="${line%%=*}"
    v="${line#*=}"
    if [ "$router" = "yes" ]; then
      case "$k" in *forwarding|net.ipv4.ip_forward) continue ;; esac
    fi
    [ -n "${CPX_SYSCTL_WANT[$k]+x}" ] && continue
    [ -e "/proc/sys/${k//.//}" ] || continue
    CPX_SYSCTL_WANT[$k]="$v"
    order+=("$k")
  done
  if [ "$router" = "yes" ]; then
    unset 'CPX_SYSCTL_WANT[net.ipv4.ip_forward]' 'CPX_SYSCTL_WANT[net.ipv6.conf.all.forwarding]' 'CPX_SYSCTL_WANT[net.ipv6.conf.default.forwarding]'
  fi
  v=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
  case "$v" in
    '|'*) case "$v" in *apport*|*systemd-coredump*|*abrt*) ;; *) CPX_SYSCTL_WANT[kernel.core_pattern]="core"; order+=(kernel.core_pattern) ;; esac ;;
  esac
  if [ -e /proc/sys/kernel/modprobe ]; then
    v=$(cat /proc/sys/kernel/modprobe 2>/dev/null)
    case "$v" in /sbin/modprobe|/usr/sbin/modprobe|/bin/kmod|/usr/bin/kmod|"") ;; *) CPX_SYSCTL_WANT[kernel.modprobe]="/sbin/modprobe"; order+=(kernel.modprobe) ;; esac
  fi
  if [ "${#order[@]}" -gt 0 ]; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
    {
      echo "# CyberPatriot Extension Pack kernel hardening (keys not already set by 99-cp-hardening.conf)"
      for k in "${order[@]}"; do echo "$k = ${CPX_SYSCTL_WANT[$k]}"; done
    } > "$tmp"
    if ! cmp -s "$tmp" "$f"; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      chmod 644 "$f"
      ext_change "sysctl" "$f" "written" "${#order[@]} kernel settings"
    fi
    rm -f "$tmp"
  fi
  # Files read after ours (sysctl.conf, planted 99-zz files) must not undo the hardening.
  for line in /etc/sysctl.conf /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /etc/ufw/sysctl.conf; do
    [ -f "$line" ] && [ ! -L "$line" ] || continue
    case "${line##*/}" in 99-cp-ext.conf|99-cp-hardening.conf) continue ;; esac
    ext_comment_lines "$line" "sysctl" ext_sysctl_conflict
  done
  sysctl --system >/dev/null 2>&1
  for k in "${!CPX_SYSCTL_WANT[@]}"; do
    [ -e "/proc/sys/${k//.//}" ] || continue
    live=$(sysctl -n "$k" 2>/dev/null | tr -s '[:space:]' ' ')
    live=$(trim_ws "$live")
    [ "$live" = "${CPX_SYSCTL_WANT[$k]}" ] || bad="$bad $k=$live(want ${CPX_SYSCTL_WANT[$k]})"
  done
  [ -n "$bad" ] && ext_todo "sysctl" "Kernel settings not active after sysctl --system:$bad"
  return 0
}

# ---------------------------------------------------------------------
# EXT 10: audit rules (validated live before being written)
# ---------------------------------------------------------------------
ext_audit() {
  local f=/etc/audit/rules.d/60-cpx.rules m arch a r out tmp p key real
  local -a rules=() good=() parts=()
  command -v auditctl >/dev/null 2>&1 || return 0
  echo -e "\n${CPX_CYAN}--- EXT: audit rules ---${N}"
  if ! systemctl is-active --quiet auditd 2>/dev/null; then
    systemctl enable --now auditd >/dev/null 2>&1
    sleep 1
    if ! systemctl is-active --quiet auditd 2>/dev/null; then ext_todo "audit" "auditd is installed but not running"; return 0; fi
    ext_change "audit" "auditd" "enabled and started"
  fi
  case "$(auditctl -s 2>/dev/null)" in *"enabled 2"*) ext_todo "audit" "Audit rules are locked (immutable) until reboot - extension rules not added"; return 0 ;; esac
  command -v augenrules >/dev/null 2>&1 && augenrules --load >/dev/null 2>&1
  for p in "/etc/passwd identity" "/etc/shadow identity" "/etc/group identity" "/etc/gshadow identity" "/etc/security/opasswd identity" \
           "/etc/sudoers sudoers" "/etc/sudoers.d/ sudoers" "/etc/pam.d/ pam" "/etc/security/ pam" "/etc/login.defs login" \
           "/etc/ssh/sshd_config sshd" "/etc/ssh/sshd_config.d/ sshd" "/etc/crontab cron" "/etc/cron.d/ cron" "/var/spool/cron/ cron" \
           "/etc/systemd/system/ systemd" "/etc/ld.so.preload preload" "/etc/ld.so.conf preload" "/etc/ld.so.conf.d/ preload" \
           "/etc/profile.d/ profile" "/etc/bash.bashrc profile" "/etc/environment profile" "/etc/apparmor/ mac" "/etc/apparmor.d/ mac" \
           "/etc/hosts network" "/etc/hostname network" "/etc/issue network" "/etc/issue.net network" "/etc/netplan/ network" \
           "/etc/network/ network" "/etc/nsswitch.conf nss" "/etc/modprobe.d/ modules" "/etc/ufw/ firewall" "/etc/default/ufw firewall" \
           "/etc/apt/sources.list apt" "/etc/apt/sources.list.d/ apt" "/etc/apt/apt.conf.d/ apt" "/var/log/lastlog logins" \
           "/var/log/faillog logins" "/var/run/faillock/ logins" "/var/log/wtmp session" "/var/log/btmp session" "/var/run/utmp session" \
           "/var/log/sudo.log actions"; do
    read -r real key <<< "$p"
    [ -e "$real" ] || [ -d "$(dirname "$real")" ] || continue
    rules+=("-w $real -p wa -k cpx_$key")
  done
  for p in sudo su passwd chsh chfn newgrp gpasswd crontab mount umount pkexec chage usermod useradd userdel groupadd groupdel visudo; do
    real=$(command -v "$p" 2>/dev/null) || continue
    real=$(readlink -f -- "$real" 2>/dev/null) || continue
    [ -f "$real" ] && rules+=("-a always,exit -F path=$real -F perm=x -F auid>=1000 -F auid!=4294967295 -k cpx_priv")
  done
  m=$(uname -m 2>/dev/null)
  case "$m" in x86_64|aarch64|ppc64*|s390x|riscv64|loongarch64) arch=b64 ;; *) arch=b32 ;; esac
  for a in "$arch" $([ "$m" = "x86_64" ] && echo b32); do
    rules+=("-a always,exit -F arch=$a -S execve -C uid!=euid -F euid=0 -k cpx_setuid")
    rules+=("-a always,exit -F arch=$a -S execve -C gid!=egid -F egid=0 -k cpx_setuid")
    if [ "$m" = "aarch64" ] || [ "$m" = "riscv64" ] || [ "$m" = "loongarch64" ]; then
      rules+=("-a always,exit -F arch=$a -S fchmod,fchmodat -F auid>=1000 -F auid!=4294967295 -k cpx_perm_mod")
      rules+=("-a always,exit -F arch=$a -S fchown,fchownat -F auid>=1000 -F auid!=4294967295 -k cpx_perm_mod")
      rules+=("-a always,exit -F arch=$a -S unlinkat,renameat -F auid>=1000 -F auid!=4294967295 -k cpx_delete")
      rules+=("-a always,exit -F arch=$a -S openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k cpx_access")
      rules+=("-a always,exit -F arch=$a -S openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k cpx_access")
    else
      rules+=("-a always,exit -F arch=$a -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=4294967295 -k cpx_perm_mod")
      rules+=("-a always,exit -F arch=$a -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=4294967295 -k cpx_perm_mod")
      rules+=("-a always,exit -F arch=$a -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k cpx_delete")
      rules+=("-a always,exit -F arch=$a -S open,openat,creat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k cpx_access")
      rules+=("-a always,exit -F arch=$a -S open,openat,creat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k cpx_access")
    fi
    rules+=("-a always,exit -F arch=$a -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k cpx_perm_mod")
    rules+=("-a always,exit -F arch=$a -S mount -F auid>=1000 -F auid!=4294967295 -k cpx_mounts")
    rules+=("-a always,exit -F arch=$a -S init_module,finit_module,delete_module -k cpx_modules")
    rules+=("-a always,exit -F arch=$a -S sethostname,setdomainname -k cpx_network")
    rules+=("-a always,exit -F arch=$a -S adjtimex,settimeofday,clock_settime -k cpx_time")
  done
  for r in "${rules[@]}"; do
    read -ra parts <<< "$r"
    out=$(auditctl "${parts[@]}" 2>&1)
    if [ $? -eq 0 ] || [[ "$out" == *xists* ]]; then good+=("$r"); fi
  done
  [ "${#good[@]}" -gt 0 ] || { ext_todo "audit" "No extension audit rule could be loaded on this kernel"; return 0; }
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  { echo "## CyberPatriot Extension Pack audit rules (each one validated on this kernel)"; printf '%s\n' "${good[@]}"; } > "$tmp"
  if ! cmp -s "$tmp" "$f"; then
    mkdir -p /etc/audit/rules.d
    ext_backup "$f"
    cat "$tmp" > "$f"
    chmod 640 "$f"
    ext_change "audit" "$f" "written" "${#good[@]} validated rules (keys cpx_*)"
  fi
  rm -f "$tmp"
  if command -v augenrules >/dev/null 2>&1; then
    augenrules --load >/dev/null 2>&1
    if ! auditctl -l 2>/dev/null | grep -q 'cpx_'; then
      ext_todo "audit" "augenrules stopped at an error in another rules file - extension rules are loaded now but may not survive a reboot"
      for r in "${good[@]}"; do read -ra parts <<< "$r"; auditctl "${parts[@]}" >/dev/null 2>&1; done
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 11: display manager (auto-login, guest, XDMCP/VNC)
# ---------------------------------------------------------------------
ext_lightdm_fix_file() {
  local f="$1" tmp
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk '
    /^[ \t]*\[/ { s = tolower($0); sub(/^[ \t]*\[/, "", s); sub(/\].*$/, "", s); sec = s; print; next }
    /^[ \t]*[#;]/ || index($0, "=") == 0 { print; next }
    {
      eq = index($0, "="); k = tolower(substr($0, 1, eq - 1)); gsub(/[ \t]/, "", k)
      v = substr($0, eq + 1); gsub(/^[ \t]+/, "", v); gsub(/[ \t]+$/, "", v); lv = tolower(v)
      if (sec ~ /^seat/ && k == "autologin-user" && v != "") { print "autologin-user="; next }
      if (sec ~ /^seat/ && k == "autologin-user-timeout") { next }
      if ((k == "allow-guest" || k == "autologin-guest" || k == "greeter-allow-guest") && lv != "false") { print k "=false"; next }
      if ((sec == "xdmcpserver" || sec == "vncserver") && k == "enabled" && lv != "false") { print "enabled=false"; next }
      print
    }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    ext_change "display" "$f" "auto-login/guest/remote login disabled"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

ext_display() {
  local f
  echo -e "\n${CPX_CYAN}--- EXT: display manager ---${N}"
  if [ -d /etc/lightdm ]; then
    for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
      [ -f "$f" ] || continue
      case "${f##*/}" in 50-cp-hardening.conf|99-cpx.conf) continue ;; esac
      ext_lightdm_fix_file "$f"
    done
    mkdir -p /etc/lightdm/lightdm.conf.d
    if [ ! -f /etc/lightdm/lightdm.conf.d/99-cpx.conf ]; then
      printf '[Seat:*]\nallow-guest=false\nautologin-guest=false\nautologin-user=\ngreeter-allow-guest=false\n\n[XDMCPServer]\nenabled=false\n\n[VNCServer]\nenabled=false\n' > /etc/lightdm/lightdm.conf.d/99-cpx.conf
      chmod 644 /etc/lightdm/lightdm.conf.d/99-cpx.conf
      ext_change "display" "/etc/lightdm/lightdm.conf.d/99-cpx.conf" "created" "no guest, no auto-login, no XDMCP/VNC (loaded after vendor files)"
    fi
  fi
  for f in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf /etc/gdm/custom.conf; do
    [ -f "$f" ] || continue
    ext_ini_set "$f" daemon AutomaticLoginEnable false display
    ext_ini_set "$f" daemon TimedLoginEnable false display
    ext_ini_set "$f" security DisallowTCP true display
    ext_ini_set "$f" xdmcp Enable false display
  done
  for f in /etc/sddm.conf /etc/sddm.conf.d/*.conf; do
    [ -f "$f" ] || continue
    grep -Eiq '^[[:space:]]*\[Autologin\]' "$f" && ext_ini_set "$f" Autologin User "" display
  done
  ext_display_hooks
  return 0
}

# ---------------------------------------------------------------------
# EXT 12: unneeded / insecure services, console hardening, risky kernel modules
# ---------------------------------------------------------------------
ext_svc_off() {
  local u="$1" why="$2" mask="${3:-}" base state
  ext_unit_exists "$u" || return 1
  base="${u%.*}"
  base="${base%@}"
  is_kept_family "$base" && return 1
  ext_word_in "$base" "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}" && return 1
  state=$(systemctl is-enabled "$u" 2>/dev/null)
  if [ "$state" = "enabled" ] || systemctl is-active --quiet "$u" 2>/dev/null; then
    systemctl disable --now "$u" >/dev/null 2>&1 || systemctl stop "$u" >/dev/null 2>&1
    [ "$mask" = "mask" ] && systemctl mask "$u" >/dev/null 2>&1
    ext_change "services" "$u" "stopped and disabled${mask:+ (masked)}" "$why"
    return 0
  fi
  if [ "$mask" = "mask" ] && [ "$state" != "masked" ]; then
    systemctl mask "$u" >/dev/null 2>&1 && ext_change "services" "$u" "masked" "$why"
  fi
  return 1
}

ext_services_hygiene() {
  echo -e "\n${CPX_CYAN}--- EXT: services, console and kernel modules ---${N}"
  local u f m reload=0
  for u in telnet.socket inetd.service openbsd-inetd.service inetutils-inetd.service xinetd.service rsh.socket rlogin.socket rexec.socket \
           tftp.socket atftpd.service nis.service ypbind.service ypserv.service rsync.service talk.socket ntalk.socket fingerd.socket cfingerd.service; do
    ext_svc_off "$u" "insecure legacy network service" mask
  done
  [ "${REQ_FTP:-no}" = "yes" ] || ext_svc_off tftpd-hpa.service "TFTP not required" mask
  if [ "${REQ_PRINTING:-no}" != "yes" ]; then
    for u in cups.service cups.socket cups.path cups-browsed.service avahi-daemon.service avahi-daemon.socket; do ext_svc_off "$u" "printing/zeroconf not required by README"; done
  fi
  [ "${REQ_NFS:-no}" = "yes" ] || for u in nfs-server.service nfs-kernel-server.service rpcbind.service rpcbind.socket; do ext_svc_off "$u" "NFS not required by README"; done
  [ "${REQ_SAMBA:-no}" = "yes" ] || for u in smbd.service nmbd.service samba-ad-dc.service; do ext_svc_off "$u" "Samba not required by README"; done
  [ "${REQ_FTP:-no}" = "yes" ] || for u in vsftpd.service proftpd.service pure-ftpd.service; do ext_svc_off "$u" "FTP not required by README"; done
  if [ "${REQ_APACHE:-no}" != "yes" ] && [ "${REQ_WEB:-no}" != "yes" ]; then ext_svc_off apache2.service "Apache not required by README"; fi
  if [ "${REQ_NGINX:-no}" != "yes" ] && [ "${REQ_WEB:-no}" != "yes" ]; then ext_svc_off nginx.service "Nginx not required by README"; fi
  if [ "${REQ_LIGHTTPD:-no}" != "yes" ] && [ "${REQ_WEB:-no}" != "yes" ]; then ext_svc_off lighttpd.service "lighttpd not required by README"; fi
  [ "${REQ_MYSQL:-no}" = "yes" ] || for u in mysql.service mariadb.service; do ext_svc_off "$u" "database not required by README"; done
  [ "${REQ_POSTGRESQL:-no}" = "yes" ] || ext_svc_off postgresql.service "PostgreSQL not required by README"
  [ "${REQ_REDIS:-no}" = "yes" ] || ext_svc_off redis-server.service "Redis not required by README"
  [ "${REQ_MONGODB:-no}" = "yes" ] || ext_svc_off mongod.service "MongoDB not required by README"
  [ "${REQ_MEMCACHED:-no}" = "yes" ] || ext_svc_off memcached.service "memcached not required by README"
  [ "${REQ_DNS:-no}" = "yes" ] || for u in named.service bind9.service dnsmasq.service; do ext_svc_off "$u" "DNS server not required by README"; done
  [ "${REQ_DHCP:-no}" = "yes" ] || for u in isc-dhcp-server.service isc-dhcp-server6.service kea-dhcp4-server.service; do ext_svc_off "$u" "DHCP server not required by README"; done
  [ "${REQ_SNMP:-no}" = "yes" ] || ext_svc_off snmpd.service "SNMP not required by README"
  [ "${REQ_MAIL:-no}" = "yes" ] || ext_svc_off dovecot.service "mail server not required by README"
  [ "${REQ_LDAP:-no}" = "yes" ] || ext_svc_off slapd.service "LDAP server not required by README"
  [ "${REQ_PROXY:-no}" = "yes" ] || ext_svc_off squid.service "proxy not required by README"
  [ "${REQ_COCKPIT:-no}" = "yes" ] || ext_svc_off cockpit.socket "Cockpit not required by README"
  [ "${REQ_REMOTE_ACCESS:-no}" = "yes" ] || for u in xrdp.service xrdp-sesman.service x11vnc.service; do ext_svc_off "$u" "remote desktop not required by README"; done

  if ext_unit_exists debug-shell.service && [ "$(systemctl is-enabled debug-shell.service 2>/dev/null)" != "masked" ]; then
    systemctl mask --now debug-shell.service >/dev/null 2>&1 && ext_change "services" "debug-shell.service" "masked" "password-less root shell on tty9"
  fi
  if [ "$(systemctl is-enabled ctrl-alt-del.target 2>/dev/null)" != "masked" ]; then
    systemctl mask ctrl-alt-del.target >/dev/null 2>&1 && ext_change "services" "ctrl-alt-del.target" "masked" "Ctrl+Alt+Del reboot disabled"
  fi
  for f in /etc/systemd/system/getty@*.service.d/*.conf /etc/systemd/system/serial-getty@*.service.d/*.conf /etc/systemd/system/console-getty.service.d/*.conf; do
    [ -f "$f" ] || continue
    grep -Eq -- '--autologin|[[:space:]]-a[[:space:]]+[A-Za-z_]' "$f" || continue
    if ext_may_destroy; then ext_quarantine "$f" "console auto-login override" && reload=1; else ext_todo "services" "Console auto-login override $f"; fi
  done
  [ "$reload" -eq 1 ] && systemctl daemon-reload >/dev/null 2>&1

  if ! systemctl is-active --quiet systemd-timesyncd 2>/dev/null && ! systemctl is-active --quiet chrony 2>/dev/null && \
     ! systemctl is-active --quiet chronyd 2>/dev/null && ! systemctl is-active --quiet ntp 2>/dev/null && \
     ! systemctl is-active --quiet ntpsec 2>/dev/null && ! systemctl is-active --quiet openntpd 2>/dev/null; then
    if ext_unit_exists systemd-timesyncd.service; then
      systemctl unmask systemd-timesyncd.service >/dev/null 2>&1
      systemctl enable --now systemd-timesyncd.service >/dev/null 2>&1 && ext_change "services" "systemd-timesyncd" "enabled" "no time synchronisation was running"
    else
      ext_todo "services" "No time synchronisation service is running"
    fi
  fi
  # Protection that an image often ships switched off or masked (a masked unit ignores "enable")
  local st
  for u in ufw.service apparmor.service auditd.service fail2ban.service rsyslog.service unattended-upgrades.service logrotate.timer; do
    ext_unit_exists "$u" || continue
    st=$(systemctl is-enabled "$u" 2>/dev/null)
    case "$st" in masked|masked-runtime|disabled) ;; *) continue ;; esac
    systemctl unmask "$u" >/dev/null 2>&1
    [ "$st" = "masked-runtime" ] && systemctl unmask --runtime "$u" >/dev/null 2>&1
    if systemctl enable "$u" >/dev/null 2>&1; then
      systemctl start "$u" >/dev/null 2>&1
      ext_change "services" "$u" "enabled" "protection was switched off ($st)"
    else
      ext_todo "services" "$u is $st and could not be enabled"
    fi
  done
  if [ -f /etc/default/apport ] && grep -Eq '^[[:space:]]*enabled[[:space:]]*=[[:space:]]*1' /etc/default/apport; then
    ext_backup /etc/default/apport
    sed -i -E 's/^([[:space:]]*enabled[[:space:]]*=[[:space:]]*)1/\10/' /etc/default/apport
    systemctl disable --now apport.service >/dev/null 2>&1
    ext_change "services" "apport" "disabled" "crash dumps can leak memory contents"
  fi
  f=/etc/modprobe.d/cpx-blacklist.conf
  if [ ! -f "$f" ]; then
    {
      echo "# CyberPatriot Extension Pack: unused or risky kernel modules"
      for m in cramfs freevxfs jffs2 hfs hfsplus dccp sctp rds tipc usb-storage firewire-core thunderbolt; do
        echo "install $m /bin/false"
        echo "blacklist $m"
      done
    } > "$f"
    chmod 644 "$f"
    ext_change "kernel" "$f" "created" "blocked cramfs freevxfs jffs2 hfs hfsplus dccp sctp rds tipc usb-storage firewire thunderbolt"
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 13: firewall extras
# ---------------------------------------------------------------------
ext_ufw_port_bad() {
  local port="$1" proto="$2"
  [ "$port" = "${SSH_PORT:-22}" ] && [ "${SSH_REQUIRED:-no}" = "yes" ] && return 1
  ext_port_readme_allowed "$port" "$proto" && return 1
  case " 23 2323 4444 4445 1337 31337 5555 6666 6667 6697 12345 54321 1080 512 513 514 873 2375 2376 69 9001 9050 " in
    *" $port "*) return 0 ;;
  esac
  case " 21 139 445 3306 5432 6379 27017 11211 111 2049 161 3389 5900 5901 25 110 143 " in
    *" $port "*) ext_port_required "$port" "$proto" && return 1; return 0 ;;
  esac
  return 1
}

ext_ufw() {
  local f=/etc/default/ufw ch=0 line rest to num spec pr app
  local re_num='^[[][[:space:]]*([0-9]+)[]][[:space:]]+(.*)$'
  local re_any='^Anywhere( [(]v6[)])?[[:space:]]+ALLOW (IN )?[[:space:]]*Anywhere( [(]v6[)])?[[:space:]]*$'
  local -a del=() specs=()
  command -v ufw >/dev/null 2>&1 || return 0
  [ "${FIREWALL_REQUIRED:-yes}" = "no" ] && return 0
  echo -e "\n${CPX_CYAN}--- EXT: firewall ---${N}"
  if [ -f "$f" ]; then
    ext_kv "$f" IPV6 yes "=" firewall && ch=1
    ext_kv "$f" DEFAULT_INPUT_POLICY '"DROP"' "=" firewall && ch=1
    [ "${REQ_VPN:-no}" = "yes" ] || { ext_kv "$f" DEFAULT_FORWARD_POLICY '"DROP"' "=" firewall && ch=1; }
  fi
  if ! ufw status 2>/dev/null | grep -q 'Status: active'; then
    [ "${SSH_REQUIRED:-no}" = "yes" ] && ufw allow "${SSH_PORT:-22}/tcp" >/dev/null 2>&1
    ufw --force enable >/dev/null 2>&1 && ext_change "firewall" "ufw" "enabled"
  elif [ "$ch" -eq 1 ]; then
    ufw reload >/dev/null 2>&1
  fi
  ext_ufw_rule_files
  ufw status verbose 2>/dev/null | grep -q 'Logging: off' && { ufw logging low >/dev/null 2>&1 && ext_change "firewall" "ufw" "logging enabled"; }
  while IFS= read -r line <&3; do
    [[ "$line" =~ $re_num ]] || continue
    num="${BASH_REMATCH[1]}"
    rest="${BASH_REMATCH[2]}"
    [[ "$rest" == *" ALLOW "* ]] || continue
    if [[ "$rest" =~ $re_any ]]; then del+=("$num"); continue; fi
    read -r to _ <<< "$rest"
    specs=()
    if [[ "$to" =~ ^[0-9] ]]; then
      pr="${to##*/}"
      [ "$pr" = "$to" ] && pr=""
      IFS=',' read -ra specs <<< "${to%%/*}"
    elif [[ "$to" =~ ^[A-Za-z] ]] && [ "$to" != "Anywhere" ]; then
      app=$(ufw app info "$to" 2>/dev/null | awk '/^Ports?:/ {f = 1; next} f && NF {print $1}' | head -n 5 | tr '\n' ' ')
      for spec in $app; do specs+=("${spec%%/*}"); done
      pr=""
    fi
    for spec in "${specs[@]}"; do
      if [[ "$spec" =~ ^([0-9]+):([0-9]+)$ ]] && [ "$((10#${BASH_REMATCH[2]} - 10#${BASH_REMATCH[1]}))" -ge 1000 ]; then
        case " ${UFW_ALLOW//:/-} " in *" ${spec/:/-} "*|*" ${spec/:/-}/"*) ;; *) del+=("$num"); break ;; esac
      fi
      [[ "$spec" =~ ^[0-9]+$ ]] || continue
      if ext_ufw_port_bad "$spec" "${pr:-tcp}"; then del+=("$num"); break; fi
    done
  done 3< <(ufw status numbered 2>/dev/null)
  if [ "${#del[@]}" -gt 0 ]; then
    for num in $(printf '%s\n' "${del[@]}" | sort -rnu); do
      ufw --force delete "$num" >/dev/null 2>&1 && ext_change "firewall" "ufw rule #$num" "deleted" "allowed everything, a backdoor port or an unneeded service port"
    done
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 14: prohibited software (packages, snaps, unpackaged tools)
# ---------------------------------------------------------------------
ext_purge_pkg() {
  local p="$1" d
  is_kept_family "$p" && return 1
  ext_word_in "$p" "${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}" && return 1
  [[ "$p" =~ $CPX_PROTECTED_PKG_RE ]] && return 1
  if d=$(cp_purge_blocker "$p"); then
    ext_todo "packages" "Not purging $p automatically: apt would also remove $d"
    return 1
  fi
  if DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold purge "$p" >/dev/null 2>&1; then
    ext_change "packages" "$p" "purged" "hacking tool / game / P2P / insecure service"
    return 0
  fi
  ext_fail "packages" "apt-get purge $p failed"
  return 1
}

ext_packages() {
  echo -e "\n${CPX_CYAN}--- EXT: prohibited software ---${N}"
  local p f d name s
  local -a expr=()
  local -A inst=()
  while IFS= read -r p; do
    [ -n "$p" ] && inst[$p]=1
  done < <(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 2>/dev/null | awk '$2 ~ /^ii/ {print $1}')
  for p in $CPX_EXTRA_PROHIBITED; do
    [ -n "${inst[$p]+x}" ] || continue
    ext_purge_pkg "$p"
  done
  if command -v snap >/dev/null 2>&1; then
    while IFS= read -r s <&3; do
      [ -n "$s" ] || continue
      if ext_word_in "$s" "$CPX_TOOL_NAMES $CPX_EXTRA_PROHIBITED john-the-ripper ${EXTRA_PROHIBITED:-}"; then
        ext_word_in "$s" "${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}" && continue
        if ext_may_destroy && timeout 300 snap remove --purge "$s" >/dev/null 2>&1; then ext_change "packages" "snap:$s" "removed" "prohibited software"
        else ext_todo "packages" "Prohibited snap package installed: $s"; fi
      fi
    done 3< <(snap list 2>/dev/null | awk 'NR > 1 {print $1}')
  fi
  if [ -n "${EXTRA_PROHIBITED:-}" ] && command -v flatpak >/dev/null 2>&1; then
    while IFS= read -r s <&3; do
      [ -n "$s" ] && ext_word_in "${s,,}" "$EXTRA_PROHIBITED" || continue
      if ext_may_destroy && timeout 300 flatpak uninstall -y "$s" >/dev/null 2>&1; then ext_change "packages" "flatpak:$s" "removed" "not allowed by the README"
      else ext_todo "packages" "Prohibited Flatpak installed: $s"; fi
    done 3< <(flatpak list --app --columns=application 2>/dev/null | sort -u)
  fi
  for name in $CPX_TOOL_NAMES; do expr+=(-o -iname "$name"); done
  expr=("${expr[@]:1}")
  while IFS= read -r -d '' f <&3; do
    [ -f "$f" ] || continue
    ext_pkg_owned "$f" && continue
    [ -x "$f" ] || [[ "$f" == *.sh ]] || [[ "$f" == *.py ]] || continue
    if ext_may_destroy; then ext_quarantine "$f" "hacking tool / miner (not from any package)"
    else ext_todo "packages" "Hacking tool file $f"; fi
  done 3< <(find /usr/local /opt /root /home /tmp /var/tmp /srv /var/www -xdev -maxdepth 6 -type f \( "${expr[@]}" \) -print0 2>/dev/null)
  for d in /opt/* /usr/local/share/* /usr/local/src/* /usr/local/lib/*; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    name="${d##*/}"
    [[ "${name,,}" =~ $CPX_TOOL_DIRS_RE ]] || continue
    ext_pkg_owned "$d" && continue
    if ext_may_destroy; then ext_quarantine "$d" "hacking tool directory (not from any package)"
    else ext_todo "packages" "Hacking tool directory $d"; fi
  done
  return 0
}

# ---------------------------------------------------------------------
# EXT 15: file permissions, ACLs, attributes, trust files
# ---------------------------------------------------------------------
ext_clear_attrs() {
  local f a
  command -v lsattr >/dev/null 2>&1 || return 0
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* /etc/ssh /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ssh/sshd_config.d/* \
           /etc/pam.d /etc/pam.d/* /etc/security /etc/security/*.conf /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.allow /etc/at.allow /etc/cron.deny /etc/at.deny \
           /etc/hosts /etc/hosts.allow /etc/hosts.deny /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d /etc/login.defs /etc/default/ufw /etc/ufw /etc/ufw/*.rules \
           /etc/sysctl.conf /etc/sysctl.d /etc/sysctl.d/* /etc/profile /etc/profile.d /etc/profile.d/* /etc/bash.bashrc /etc/environment /etc/rc.local \
           /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/sources.list.d/* /etc/apt/apt.conf.d /etc/apt/apt.conf.d/* /etc/apt/preferences.d \
           /etc/modprobe.d /etc/modprobe.d/* /etc/audit/rules.d /etc/audit/auditd.conf /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d /etc/gdm3/custom.conf \
           /etc/vsftpd.conf /etc/samba/smb.conf /etc/default/grub /etc/shells /etc/securetty /etc/passwd- /etc/shadow- /etc/group- /etc/gshadow-; do
    { [ -f "$f" ] || [ -d "$f" ]; } && [ ! -L "$f" ] || continue
    a=$(lsattr -d -- "$f" 2>/dev/null | awk '{print $1}')
    case "$a" in
      *i*|*a*) chattr -ia -- "$f" 2>/dev/null && ext_change "perms" "$f" "immutable/append-only flag removed" "it blocked legitimate fixes" ;;
    esac
  done
  return 0
}

ext_perms() {
  echo -e "\n${CPX_CYAN}--- EXT: file permissions ---${N}"
  local f d h mp n=0 sg="root"
  local -a mps=() homes=()
  mapfile -t mps < <(findmnt -rn -o TARGET,FSTYPE 2>/dev/null | awk '$2 ~ /^(ext2|ext3|ext4|xfs|btrfs|f2fs|jfs|reiserfs|zfs)$/ {print $1}' | grep -vE '^/(proc|sys|run|snap|dev)(/|$)')
  [ "${#mps[@]}" -gt 0 ] || mps=(/)
  ext_clear_attrs
  while IFS= read -r -d '' d <&3; do
    ext_protected_path "$d" && continue
    chmod +t -- "$d" 2>/dev/null && ext_change "perms" "$d" "sticky bit set" "world-writable directory"
  done 3< <(for mp in "${mps[@]}"; do find "$mp" -xdev -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null; done)
  while IFS= read -r -d '' f <&3; do
    case "$f" in /tmp/*|/var/tmp/*|/dev/*|/proc/*|/sys/*|/run/*|/snap/*|/var/lib/docker/*|/var/lib/lxcfs/*) continue ;; esac
    ext_protected_path "$f" && continue
    if chmod o-w -- "$f" 2>/dev/null; then
      n=$((n + 1))
      [ "$n" -le 150 ] && ext_change "perms" "$f" "world-write removed"
    fi
  done 3< <(for mp in "${mps[@]}"; do find "$mp" -xdev -type f -perm -0002 -print0 2>/dev/null; done)
  [ "$n" -gt 150 ] && ext_change "perms" "(many files)" "world-write removed" "$n files in total"
  n=0
  while IFS= read -r -d '' f <&3; do
    case "$f" in /proc/*|/sys/*|/dev/*|/run/*|/snap/*) continue ;; esac
    case "$f" in /home/*|/tmp/*|/var/tmp/*) ext_may_destroy || { n=$((n + 1)); continue; } ;; esac
    ext_protected_path "$f" && continue
    chown -h root:root -- "$f" 2>/dev/null && ext_change "perms" "$f" "unowned file given to root"
  done 3< <(for mp in "${mps[@]}"; do find "$mp" -xdev \( -nouser -o -nogroup \) -print0 2>/dev/null | head -z -n 300; done)
  [ "$n" -gt 0 ] && ext_todo "perms" "$n files in home/temp directories belong to deleted users - review them (find /home -nouser)"

  getent group shadow >/dev/null 2>&1 && sg="shadow"
  ext_tighten 644 /etc/passwd root:root
  ext_tighten 644 /etc/group root:root
  ext_tighten 640 /etc/shadow "root:$sg"
  ext_tighten 640 /etc/gshadow "root:$sg"
  ext_tighten 644 /etc/passwd- root:root
  ext_tighten 644 /etc/group- root:root
  ext_tighten 640 /etc/shadow- "root:$sg"
  ext_tighten 640 /etc/gshadow- "root:$sg"
  ext_tighten 440 /etc/sudoers root:root
  ext_tighten 755 /etc/sudoers.d root:root
  for f in /etc/sudoers.d/*; do [ -f "$f" ] && ext_tighten 440 "$f" root:root; done
  ext_tighten 700 /root root:root
  ext_tighten 600 /etc/ssh/sshd_config root:root
  for f in /etc/ssh/sshd_config.d/*.conf; do [ -f "$f" ] && ext_tighten 600 "$f" root:root; done
  for f in /etc/ssh/ssh_host_*_key; do [ -f "$f" ] && ext_tighten 600 "$f" root:root; done
  for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && ext_tighten 644 "$f" root:root; done
  ext_tighten 600 /etc/security/opasswd root:root
  for f in /etc/hosts.allow /etc/hosts.deny /etc/login.defs /etc/issue /etc/issue.net /etc/motd; do [ -f "$f" ] && ext_tighten 644 "$f" root:root; done
  for d in /etc /usr /usr/bin /usr/sbin /usr/lib /bin /sbin /lib /boot; do
    [ -d "$d" ] && [ ! -L "$d" ] && ext_tighten 755 "$d"
  done
  if command -v getfacl >/dev/null 2>&1 && command -v setfacl >/dev/null 2>&1; then
    for f in /etc/shadow /etc/gshadow /etc/passwd /etc/group /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* /etc/ssh/sshd_config /etc/crontab /root /etc/pam.d; do
      [ -e "$f" ] || continue
      if [ -n "$(getfacl --skip-base -p -- "$f" 2>/dev/null)" ]; then
        setfacl -b -- "$f" 2>/dev/null && ext_change "perms" "$f" "extended ACL removed" "hidden access grant"
      fi
    done
  fi
  mapfile -t homes < <(ext_homes)
  for h in "${homes[@]}"; do
    [ "$h" = /root ] && continue
    [ -d "$h" ] && [ ! -L "$h" ] || continue
    ext_protected_path "$h" && continue
    if [ "${REQ_APACHE:-no}" = "yes" ] || [ "${REQ_NGINX:-no}" = "yes" ] || [ "${REQ_WEB:-no}" = "yes" ]; then
      ext_tighten 755 "$h"
    else
      ext_tighten 750 "$h"
    fi
    if [ -d "$h/.ssh" ] && [ ! -L "$h/.ssh" ]; then
      ext_tighten 700 "$h/.ssh"
      for f in "$h"/.ssh/authorized_keys "$h"/.ssh/authorized_keys2 "$h"/.ssh/id_*; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        case "$f" in *.pub) ext_tighten 644 "$f" ;; *) ext_tighten 600 "$f" ;; esac
      done
    fi
    for f in "$h/.rhosts" "$h/.shosts" "$h/.netrc"; do
      [ -f "$f" ] || continue
      case "$f" in
        */.netrc) if ext_may_destroy; then ext_quarantine "$f" "plain-text passwords"; else ext_tighten 600 "$f"; ext_todo "perms" "$f stores plain-text passwords - delete it if not needed"; fi ;;
        *) if ext_may_destroy; then ext_quarantine "$f" "rhosts-style trust file"; else ext_todo "perms" "Trust file $f"; fi ;;
      esac
    done
    while IFS= read -r -d '' f <&3; do
      chmod go-w -- "$f" 2>/dev/null && ext_change "perms" "$f" "group/other write removed" "start-up file writable by others"
    done 3< <(find "$h" -maxdepth 1 -name '.*' -type f -perm /022 -print0 2>/dev/null)
  done
  if [ -d /root/.ssh ] && [ ! -L /root/.ssh ]; then
    ext_tighten 700 /root/.ssh root:root
    [ -f /root/.ssh/authorized_keys ] && ext_tighten 600 /root/.ssh/authorized_keys
  fi
  for f in /etc/hosts.equiv /etc/shosts.equiv /root/.rhosts /root/.shosts; do
    [ -f "$f" ] || continue
    if ext_may_destroy; then ext_quarantine "$f" "host-based trust file"; else ext_todo "perms" "Trust file $f"; fi
  done
  return 0
}

# ---------------------------------------------------------------------
# EXT 16: GRUB kernel command line (no password changes, no bootloader reinstall)
# ---------------------------------------------------------------------
ext_grub() {
  local f tmp err ch=0
  local -a files=() edited=()
  [ -f /etc/default/grub ] && files+=(/etc/default/grub)
  for f in /etc/default/grub.d/*.cfg; do [ -f "$f" ] && files+=("$f"); done
  [ "${#files[@]}" -gt 0 ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: GRUB kernel command line ---${N}"
  for f in "${files[@]}"; do
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    err=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmp"; continue; }
    awk '
      /^[ \t]*GRUB_CMDLINE_LINUX(_DEFAULT)?=/ {
        q = index($0, "\"")
        if (q == 0) { print; next }
        pre = substr($0, 1, q); rest = substr($0, q + 1)
        e = index(rest, "\"")
        if (e == 0) { print; next }
        val = substr(rest, 1, e - 1); post = substr(rest, e)
        n = split(val, t, /[ \t]+/); out = ""
        for (i = 1; i <= n; i++) {
          w = t[i]; lw = tolower(w)
          if (w == "") continue
          if (lw ~ /^init=\/(usr\/)?bin\/(ba|da|z)?sh$/ || lw ~ /^init=\/(tmp|var\/tmp|dev\/shm|home)\// || lw ~ /^rd\.break/ || \
              lw ~ /^systemd\.unit=(rescue|emergency)/ || lw == "single" || lw == "s" || lw == "1" || lw == "emergency" || \
              lw == "selinux=0" || lw == "apparmor=0" || lw == "audit=0" || lw ~ /^systemd\.debug[-_]shell/ || \
              lw == "mitigations=off" || lw == "nokaslr" || lw == "nopti" || lw == "nosmep" || lw == "nosmap" || lw == "security=none") {
            removed = removed " " w; continue
          }
          out = out (out == "" ? "" : " ") w
        }
        print pre out post
        next
      }
      { print }
      END { if (removed != "") print removed > "/dev/stderr" }' "$f" > "$tmp" 2> "$err"
    if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      edited+=("$f")
      ch=1
      ext_change "grub" "$f" "removed dangerous kernel arguments" "$(cat "$err" 2>/dev/null)"
    fi
    rm -f "$tmp" "$err"
  done
  if [ "$ch" -eq 0 ] && [ -f /boot/grub/grub.cfg ] && \
     grep -Eq '^[[:space:]]*linux[[:space:]].*[[:space:]](init=/(usr/)?bin/(ba|da)?sh|rd[.]break|systemd[.]unit=(rescue|emergency)|audit=0|apparmor=0)' /boot/grub/grub.cfg; then
    ch=1
    ext_change "grub" "/boot/grub/grub.cfg" "regenerating" "grub.cfg was edited by hand with dangerous kernel arguments"
  fi
  if [ "$ch" -eq 1 ] && command -v update-grub >/dev/null 2>&1; then
    if ! update-grub >/dev/null 2>&1; then
      for f in "${edited[@]}"; do ext_restore "$f"; done
      update-grub >/dev/null 2>&1
      ext_fail "grub" "update-grub failed; restored ${edited[*]}"
    fi
  fi
  [ -f /etc/grub.d/40_custom ] && grep -Eq '^[[:space:]]*(menuentry|linux)[[:space:]]' /etc/grub.d/40_custom && \
    ext_todo "grub" "/etc/grub.d/40_custom adds custom boot entries - review them"
  [ -f /boot/grub/grub.cfg ] && ext_tighten 600 /boot/grub/grub.cfg root:root
  return 0
}

# ---------------------------------------------------------------------
# EXT 17: package integrity - reinstall packages whose system binaries were modified
# ---------------------------------------------------------------------
# Packages that own the binaries/libraries backdoors usually replace. Verifying only these keeps the
# step to a few seconds; set CPX_FULL_VERIFY=yes to verify every installed package instead.
CPX_VERIFY_PKGS="coreutils procps passwd login sudo openssh-server openssh-client openssh-sftp-server libpam-modules libpam-modules-bin libpam-runtime libpam0g util-linux bsdutils bash dash findutils grep sed gawk mawk net-tools iproute2 iputils-ping systemd systemd-sysv cron cron-daemon-common at libc-bin libc6 libcrypt1 libssl3 libssl3t64 libssl1.1 openssl tar gzip ncurses-bin hostname kmod lsof psmisc diffutils debianutils which mount e2fsprogs apt dpkg adduser ufw iptables nftables cups-daemon apache2-bin nginx-core vsftpd samba"

ext_integrity() {
  command -v dpkg >/dev/null 2>&1 || return 0
  echo -e "\n${CPX_CYAN}--- EXT: package file integrity (dpkg --verify on system binaries) ---${N}"
  local out line path pkg left
  local re_imp='^/(usr/)?(s?bin|lib/[^/]+/security|lib/security|lib/openssh|libexec|lib/sudo|lib/systemd/system)/|^/(usr/)?lib/[^/]+/lib(pam|crypt|c|nss_[a-z]+|ssl|crypto|audit|selinux|systemd)[.-]'
  local re_miss='^/(usr/)?s?bin/'
  local re_conf='[[:space:]]c[[:space:]]/'
  local -a pkgs=() vpk=()
  local -A seen=()
  if [ "${CPX_FULL_VERIFY:-no}" = "yes" ]; then
    out=$(timeout 300 dpkg --verify 2>/dev/null)
  else
    # shellcheck disable=SC2086
    while IFS= read -r pkg; do [ -n "$pkg" ] && vpk+=("$pkg"); done < <(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' $CPX_VERIFY_PKGS 2>/dev/null | awk '$2 ~ /^ii/ { print $1 }')
    [ "${#vpk[@]}" -gt 0 ] || return 0
    out=$(timeout 120 dpkg --verify "${vpk[@]}" 2>/dev/null)
  fi
  while IFS= read -r line <&3; do
    [ -n "$line" ] || continue
    path="${line##* }"
    case "$line" in
      missing*) [[ "$path" =~ $re_miss ]] || continue ;;
      ??5*) ;;
      *) continue ;;
    esac
    [[ "$line" =~ $re_conf ]] && continue
    [[ "$path" =~ $re_imp ]] || continue
    pkg=$(ext_pkg_owner "$path") || continue
    pkg="${pkg%%,*}"
    [ -n "$pkg" ] || continue
    [ -n "${seen[$pkg]+x}" ] && continue
    seen[$pkg]=1
    pkgs+=("$pkg")
    log "[EXT:integrity] modified or missing system file: $path ($pkg)"
  done 3<<< "$out"
  if [ "${#pkgs[@]}" -eq 0 ]; then
    log "[EXT:integrity] no modified system binaries found"
    return 0
  fi
  for pkg in "${pkgs[@]:0:15}"; do
    if DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall -o Acquire::Retries=1 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold "$pkg" </dev/null >/dev/null 2>&1; then
      left=$(dpkg --verify "$pkg" 2>/dev/null | grep -Ev "$re_conf")
      if [ -z "$left" ]; then ext_change "integrity" "$pkg" "reinstalled" "package files had been modified"
      else ext_todo "integrity" "$pkg still has modified files after reinstall"; fi
    else
      ext_todo "integrity" "Could not reinstall $pkg (modified system files) - run: apt-get install --reinstall $pkg"
    fi
  done
  [ "${#pkgs[@]}" -gt 15 ] && ext_todo "integrity" "More than 15 packages have modified files - run dpkg --verify"
  return 0
}

# ---------------------------------------------------------------------
# APT trust / update repair (runs before the upgrade module)
# ---------------------------------------------------------------------
CPX_CODENAMES=""
CPX_ST=()
CPX_ST_CHANGED=0

ext_apt_opt_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" low
  case "$lc" in ""|"//"*|"#"*) return 1 ;; esac
  low="${lc,,}"
  case "$low" in
    *allowunauthenticated*|*allowinsecurerepositories*|*allowdowngradetoinsecurerepositories*|*allow-unauthenticated*)
      case "$low" in *'"false"'*|*'"0"'*|*'"no"'*) return 1 ;; esac
      return 0 ;;
    *verify-peer*|*verify-host*|*check-valid-until*|*check-date*)
      case "$low" in *'"false"'*|*'"0"'*|*'"no"'*) return 0 ;; esac
      return 1 ;;
    *'::proxy'*)
      case "$low" in *3142*) [ -x /usr/sbin/apt-cacher-ng ] && return 1 ;; esac
      case "$low" in *127.0.0.1*|*localhost*|*'[::1]'*|*0.0.0.0*) return 0 ;; esac
      return 1 ;;
  esac
  return 1
}

ext_apt_periodic_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" low
  case "$lc" in ""|"//"*|"#"*) return 1 ;; esac
  low="${lc,,}"
  case "$low" in
    *'apt::periodic::update-package-lists'*|*'apt::periodic::unattended-upgrade'*|*'apt::periodic::enable'*)
      case "$low" in *'"0"'*|*'"false"'*) return 0 ;; esac ;;
  esac
  return 1
}

ext_official_host() {
  case "${1,,}" in
    debian.org|*.debian.org|ubuntu.com|*.ubuntu.com|*.canonical.com|linuxmint.com|*.linuxmint.com) return 0 ;;
  esac
  return 1
}

ext_url_host() {
  local h="${1#*://}"
  h="${h%%/*}"
  h="${h##*@}"
  h="${h%%:*}"
  printf '%s\n' "$h"
}

ext_codenames() {
  if [ -z "$CPX_CODENAMES" ]; then
    CPX_CODENAMES=$( ( . /etc/os-release >/dev/null 2>&1; printf '%s %s %s' "${VERSION_CODENAME:-}" "${UBUNTU_CODENAME:-}" "${DEBIAN_CODENAME:-}" ) 2>/dev/null )
    if command -v lsb_release >/dev/null 2>&1; then CPX_CODENAMES="$CPX_CODENAMES $(lsb_release -cs 2>/dev/null)"; fi
    CPX_CODENAMES=" $(printf '%s' "$CPX_CODENAMES" | tr -s ' ') "
  fi
  printf '%s\n' "$CPX_CODENAMES"
}

# ext_official_source URI SUITE: official archive host, or a mirror of one serving this release.
ext_official_source() {
  local uri="$1" suite="${2:-}" host path c
  host=$(ext_url_host "$uri")
  ext_official_host "$host" && return 0
  path="${uri#*://}"
  path="/${path#*/}"
  path="${path%/}"
  case "${path,,}" in
    */ubuntu|*/ubuntu-ports|*/debian|*/debian-security|*linuxmint*) ;;
    *) return 1 ;;
  esac
  [ -n "$suite" ] || return 1
  for c in $(ext_codenames); do
    case "$suite" in "$c"|"$c"-*|"$c"/*) return 0 ;; esac
  done
  return 1
}

ext_apt_trust_opt() {
  local key="${1%%=*}" val="${1#*=}"
  key="${key,,}"; key="${key%[+-]}"; val="${val,,}"
  case "$key" in
    trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)
      case "$val" in no|false|0|off|disable|without) return 1 ;; esac
      return 0 ;;
  esac
  return 1
}

ext_sources_fix_list() {
  local f="$1" tmp line lc kind opts url rest suite newopts o changed=0 bad
  local -a ol=()
  local re_opt='^(deb|deb-src)[[:space:]]+[[]([^]]*)[]][[:space:]]+([^[:space:]]+)(.*)$'
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    lc="${line#"${line%%[![:space:]]*}"}"
    if [[ "$lc" =~ $re_opt ]]; then
      kind="${BASH_REMATCH[1]}"; opts="${BASH_REMATCH[2]}"; url="${BASH_REMATCH[3]}"; rest="${BASH_REMATCH[4]}"
      read -r suite _ <<< "$rest"
      read -ra ol <<< "$opts"
      bad="no"; newopts=""
      for o in "${ol[@]}"; do
        if ext_apt_trust_opt "$o"; then bad="yes"; continue; fi
        newopts="$newopts${newopts:+ }$o"
      done
      if [ "$bad" = "yes" ]; then
        if ext_official_source "$url" "$suite" && ! ext_apt_replaceable "$url" "$suite"; then
          if [ -n "$newopts" ]; then line="$kind [$newopts] $url$rest"; else line="$kind $url$rest"; fi
          ext_change "apt" "$f" "removed unsafe source option" "$url: $opts"
        else
          line="# CPX-disabled: $line"
          ext_change "apt" "$f" "disabled unverified third-party source" "$url ($opts)"
        fi
        changed=$((changed + 1))
      fi
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$f"
  if [ "$changed" -gt 0 ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
  fi
  rm -f "$tmp"
  [ "$changed" -gt 0 ]
}

# deb822 (.sources) stanza writer used by ext_sources_fix_deb822 (buffer in CPX_ST).
ext_deb822_emit() {
  local out="$1" f="$2" l low uri="" suite="" bad="no"
  local re_tr='^(trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)[[:space:]]*:[[:space:]]*(yes|true|1|on|enable)'
  [ "${#CPX_ST[@]}" -gt 0 ] || return 0
  for l in "${CPX_ST[@]}"; do
    low="${l,,}"
    [[ "$low" =~ $re_tr ]] && bad="yes"
    case "$low" in
      uris:*) [ -n "$uri" ] || read -r uri _ <<< "${l#*:}" ;;
      suites:*) [ -n "$suite" ] || read -r suite _ <<< "${l#*:}" ;;
    esac
  done
  if [ "$bad" = "yes" ]; then
    if ext_official_source "$uri" "$suite" && ! ext_apt_replaceable "$uri" "$suite"; then
      for l in "${CPX_ST[@]}"; do
        low="${l,,}"
        [[ "$low" =~ $re_tr ]] && continue
        printf '%s\n' "$l" >> "$out"
      done
      ext_change "apt" "$f" "removed Trusted/Allow-Insecure from official source" "$uri"
    else
      for l in "${CPX_ST[@]}"; do
        low="${l,,}"
        case "$low" in enabled:*) continue ;; esac
        printf '%s\n' "$l" >> "$out"
      done
      printf 'Enabled: no\n' >> "$out"
      ext_change "apt" "$f" "disabled unverified third-party source" "$uri"
    fi
    CPX_ST_CHANGED=$((CPX_ST_CHANGED + 1))
  else
    printf '%s\n' "${CPX_ST[@]}" >> "$out"
  fi
  CPX_ST=()
  return 0
}

ext_sources_fix_deb822() {
  local f="$1" tmp line
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  grep -Eiq '^(Trusted|Allow-Insecure|Allow-Weak|Allow-Downgrade-To-Insecure)[[:space:]]*:[[:space:]]*(yes|true|1|on|enable)' "$f" || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  CPX_ST=()
  CPX_ST_CHANGED=0
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    if [ -z "${line//[[:space:]]/}" ]; then
      ext_deb822_emit "$tmp" "$f"
      printf '%s\n' "$line" >> "$tmp"
    else
      CPX_ST+=("$line")
    fi
  done 3< "$f"
  ext_deb822_emit "$tmp" "$f"
  if [ "$CPX_ST_CHANGED" -gt 0 ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
  fi
  rm -f "$tmp"
  [ "$CPX_ST_CHANGED" -gt 0 ]
}

# Prints BAD (negative pin on security packages from official archives), NEG (other negative pins) or OK.
ext_pin_verdict() {
  awk '
    BEGIN { RS = ""; v = "OK" }
    {
      n = split($0, L, "\n"); pkg = ""; pin = ""; pri = ""
      for (i = 1; i <= n; i++) {
        l = L[i]; sub(/^[ \t]+/, "", l); low = tolower(l)
        if (substr(low, 1, 1) == "#") continue
        if (index(low, "package:") == 1) pkg = " " substr(low, 9) " "
        else if (index(low, "pin-priority:") == 1) { pri = substr(low, 14); gsub(/[ \t]/, "", pri) }
        else if (index(low, "pin:") == 1) pin = " " substr(low, 5)
      }
      if (pri + 0 >= 500 && (pin ~ /^[ \t]*version/ || pin ~ /[ ,]a=now/) && (pkg ~ /[ \t][*][ \t]/ || pkg ~ /(openssh|sudo|apt|ufw|libpam|openssl|libssl|bash|coreutils|passwd|login|systemd|unattended|ca-certificates|clamav|auditd|apparmor|linux-|firefox|chrom|thunderbird|apache2|nginx|vsftpd|samba|mysql|mariadb|php)/)) v = "BAD"
      if (substr(pri, 1, 1) != "-") next
      if (v == "OK") v = "NEG"
      sec = 0
      if (pkg ~ /[ \t][*][ \t]/) sec = 1
      if (pkg ~ /(openssh|sudo|apt|ufw|libpam|openssl|libssl|bash|coreutils|passwd|login|systemd|unattended|ca-certificates|clamav|auditd|apparmor|linux-)/) sec = 1
      off = 0
      if (pin ~ /^[ \t]*version/) off = 1
      if (pin ~ /^[ \t]*release[ \t]*$/) off = 1
      if (pin ~ /[ ,](o|l)=(debian|ubuntu|linuxmint)/) off = 1
      if (pin !~ /[ ,](o|l)=/ && pin ~ /[ ,](a|n)=/) off = 1
      if (pin ~ /origin[ \t]+"?[^ \t"]*(debian[.]org|ubuntu[.]com|linuxmint[.]com)/) off = 1
      if (sec && off) v = "BAD"
    }
    END { print v }
  ' "$1" 2>/dev/null
}

# True when a proxy named in the text answers. A proxy that does not answer only blocks the updates.
ext_proxy_alive() {
  local rest="$1" hp h p re='://([^/"[:space:]]+)'
  while [[ "$rest" =~ $re ]]; do
    hp="${BASH_REMATCH[1]}"; rest="${rest#*"${BASH_REMATCH[0]}"}"
    hp="${hp##*@}"; h="${hp%:*}"; p="${hp##*:}"
    [[ "$p" =~ ^[0-9]+$ ]] || p=80
    [ -n "$h" ] && timeout 4 bash -c ': <"/dev/tcp/$1/$2"' _ "$h" "$p" >/dev/null 2>&1 && return 0
  done
  return 1
}

ext_apt_proxy_line() {
  local lc="${1#"${1%%[![:space:]]*}"}" o c re='proxy[[:space:]]+"(https?|socks5h?)://'
  case "$lc" in ""|"#"*|"//"*) return 1 ;; esac
  [[ "${lc,,}" =~ $re ]] || return 1
  o="${lc//[!\{]/}"; c="${lc//[!\}]/}"
  [ "${#o}" -eq "${#c}" ]
}

sec_ext_pre() {
  echo -e "\n${Y}=== Extension Pack: APT trust and update repair ===${N}"
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  ext_init
  local f p proxies tmp verdict line host url suite others=""
  local -a changed=() w=()
  for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.dpkg-*|*.ucf-*|*~|*.save|*.bak|*.cpx*|*.disabled) continue ;; esac
    ext_comment_lines "$f" "apt" ext_apt_opt_bad && changed+=("$f")
    if [ "${MINT_AUTO_UPDATES:-yes}" != "no" ] && [ "${f##*/}" != "20auto-upgrades" ]; then
      ext_comment_lines "$f" "apt" ext_apt_periodic_bad && changed+=("$f")
    fi
  done
  if [ "${#changed[@]}" -gt 0 ] && command -v apt-config >/dev/null 2>&1 && ! apt-config dump >/dev/null 2>&1; then
    for f in "${changed[@]}"; do ext_restore "$f"; done
    ext_fail "apt" "APT configuration was invalid after edits; restored ${changed[*]}"
  fi
  if [ "${MINT_AUTO_UPDATES:-yes}" != "no" ]; then
    f=/etc/apt/apt.conf.d/20auto-upgrades
    if ! grep -Eq '^[[:space:]]*APT::Periodic::Update-Package-Lists[[:space:]]+"1"' "$f" 2>/dev/null || \
       ! grep -Eq '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' "$f" 2>/dev/null; then
      tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null)
      if [ -n "$tmp" ]; then
        if [ -f "$f" ]; then grep -Ev 'APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)[[:space:]]' "$f" > "$tmp" 2>/dev/null; fi
        printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >> "$tmp"
        ext_backup "$f"
        command -v chattr >/dev/null 2>&1 && [ -f "$f" ] && chattr -ia -- "$f" 2>/dev/null
        cat "$tmp" > "$f" && chmod 644 "$f"
        rm -f "$tmp"
        ext_change "apt" "$f" "automatic updates enabled" "daily package list refresh + unattended security upgrades"
      fi
    fi
    ext_unattended_origins
  fi
  ext_unattended_blacklist
  proxies=$(apt-config dump 2>/dev/null | grep -Ei '::proxy[[:space:]]+"(https?|socks5h?)://' | head -n 3 | tr '\n' ' ')
  if [ -n "$proxies" ] && ext_may_destroy && ! ext_proxy_alive "$proxies"; then
    changed=()
    for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      case "$f" in *.dpkg-*|*.ucf-*|*~|*.save|*.bak|*.cpx*|*.disabled) continue ;; esac
      ext_comment_lines "$f" "apt" ext_apt_proxy_line && changed+=("$f")
    done
    if [ "${#changed[@]}" -gt 0 ] && ! apt-config dump >/dev/null 2>&1; then for f in "${changed[@]}"; do ext_restore "$f"; done; fi
    proxies=$(apt-config dump 2>/dev/null | grep -Ei '::proxy[[:space:]]+"(https?|socks5h?)://' | head -n 3 | tr '\n' ' ')
  fi
  [ -n "$proxies" ] && ext_todo "apt" "APT downloads through a proxy - confirm it is expected: $proxies"
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] && ext_sources_fix_list "$f"
  done
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && ext_sources_fix_deb822 "$f"
  done
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] || continue
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      line="${line#"${line%%[![:space:]]*}"}"
      case "$line" in "deb "*|"deb-src "*) ;; *) continue ;; esac
      read -ra w <<< "$line"
      url="${w[1]:-}"; suite="${w[2]:-}"
      case "$url" in "["*)
        for p in "${!w[@]}"; do
          case "${w[$p]}" in *"]") url="${w[$((p + 1))]:-}"; suite="${w[$((p + 2))]:-}"; break ;; esac
        done ;;
      esac
      case "$url" in cdrom:*|file:*|copy:*|"") continue ;; esac
      ext_official_source "$url" "$suite" && continue
      host=$(ext_url_host "$url")
      case " $others " in *" $host "*) ;; *) others="$others $host" ;; esac
    done 3< "$f"
  done
  [ -n "$others" ] && ext_todo "apt" "Third-party APT sources are enabled:$others - keep only those the README software needs"
  ext_apt_suites
  for p in $(apt-mark showhold 2>/dev/null); do
    case "$p" in
      grub*|shim*|initramfs*|*-dkms|virtualbox-guest*|open-vm-tools*)
        ext_todo "apt" "Package $p is on hold - leave it unless the README says otherwise"; continue ;;
      linux-*|systemd*|libc6*)
        ext_may_destroy || { ext_todo "apt" "Package $p is on hold - leave it unless the README says otherwise"; continue; } ;;
    esac
    apt-mark unhold "$p" >/dev/null 2>&1 && ext_change "apt" "$p" "hold removed" "held packages never receive security updates"
  done
  for f in /etc/apt/preferences /etc/apt/preferences.d/*; do
    [ -f "$f" ] || continue
    case "${f##*/}" in nosnap.pref|official-*.pref|*.dpkg-*|*~|*.cpx*) continue ;; esac
    ext_pkg_owned "$f" && continue
    verdict=$(ext_pin_verdict "$f")
    case "$verdict" in
      BAD)
        if ext_may_destroy; then ext_quarantine "$f" "APT pin blocking security updates from the official archive"
        else ext_todo "apt" "APT pin $f blocks security updates from the official archive"; fi ;;
      NEG)
        if ext_may_destroy && ! grep -Eiq 'snap|mozilla|firefox|thunderbird' "$f"; then ext_quarantine "$f" "APT pin that blocks packages (negative priority)"
        else ext_todo "apt" "APT preference file $f blocks some packages (negative Pin-Priority) - review it"; fi ;;
    esac
    if [ -f "$f" ] && grep -Eq '^[[:space:]]*Pin-Priority:[[:space:]]*[1-9][0-9]{3,}' "$f"; then
      if ext_may_destroy && ! grep -Eiq 'mozilla|firefox|thunderbird|docker|nodesource|esm|linuxmint|ubuntu-pro' "$f"; then ext_quarantine "$f" "APT pin that forces old package versions (priority 1000 or higher)"
      else ext_todo "apt" "APT preference file $f forces package versions (priority 1000 or higher allows downgrades)"; fi
    fi
  done
  ext_apt_ready
  if ! DEBIAN_FRONTEND=noninteractive timeout 600 dpkg --force-confdef --force-confold --configure -a </dev/null >/dev/null 2>&1; then
    ext_todo "apt" "dpkg --configure -a reported errors (another package job may be running)"
  fi
  return 0
}

# ---------------------------------------------------------------------
# Early step: remove immutable/append-only flags before the core account modules run
# ---------------------------------------------------------------------
sec_ext_early() {
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  echo -e "\n${Y}=== Extension Pack: clearing immutable flags on security files ===${N}"
  ext_init
  ext_clear_attrs
  ext7_preflight
  ext_apt_ready
  return 0
}

# ---------------------------------------------------------------------
# Main extension run
# ---------------------------------------------------------------------
sec_ext_aggressive() {
  local step
  echo -e "\n${Y}=== Extension Pack: aggressive score-focused remediation ===${N}"
  if [ "${SELF_TEST:-no}" = "yes" ]; then log "[EXT] self-test mode: extension pack skipped"; return 0; fi
  if ! ask "Run the Extension Pack (accounts, persistence, services, kernel, firewall, permissions)?" "Y"; then
    warn "[EXT] Extension Pack skipped by the operator"
    return 0
  fi
  ext_init
  log "[EXT] auto-approve high-confidence destructive fixes: $AGGRESSIVE_AUTO | backups: $CPX_BACKUP_DIR | logs: $CPX_DIR"
  for step in ext_backup_sweep ext_accounts ext_sudo_extra ext_suid_caps ext_pam ext_lockout_fallback ext_logindefs_extra ext_pwquality_extra \
              ext_pwhistory_conf ext_persistence ext_polkit ext_processes ext_hosts ext_ssh ext_ssh_sync ext_services_config \
              ext_ftp_extra ext_webroot ext_wordpress ext_sysctl ext_coredumps ext_audit ext_display ext_lightdm_extra \
              ext_gnome_locks ext_remote_desktop ext_firefox_prefs ext_office_macros ext_services_hygiene ext_ufw ext_packages \
              ext_ssh_start_options ext_persist_misc_hooks ext_new_user_defaults ext_private_keys ext_temp_files ext_tool_archives ext_secret_files ext_access_files ext_modprobe ext_logging ext_client_settings \
              ext_perms ext_grub ext_integrity; do
    declare -F "$step" >/dev/null 2>&1 || continue
    "$step" || ext_fail "$step" "step reported an error"
  done
  CPX_RAN="yes"
  echo -e "\n${CPX_CYAN}=== Extension Pack summary ===${N}"
  echo "  Changes made       : $CPX_CHANGES   (ledger: $CPX_LEDGER)"
  echo "  Manual follow-ups  : $CPX_TODOS   (checklist: $CPX_CHECKLIST)"
  echo "  Failed/rolled back : $CPX_FAILS"
  echo "  Backups/quarantine : $CPX_BACKUP_DIR"
  [ -s "$CPX_PWFILE" ] && echo -e "  ${Y}Generated passwords: $CPX_PWFILE (root only)${N}"
  log "[EXT] finished: $CPX_CHANGES changes, $CPX_TODOS manual items, $CPX_FAILS failures"
  return 0
}

# ---------------------------------------------------------------------
# Read-back verification of the extension items
# ---------------------------------------------------------------------
CPX_HC_PASS=0
CPX_HC_FAIL=0

ext_hc() {
  if [ "$2" = "PASS" ]; then
    CPX_HC_PASS=$((CPX_HC_PASS + 1))
    echo -e "  ${G}[PASS]${N} $1"
  else
    CPX_HC_FAIL=$((CPX_HC_FAIL + 1))
    echo -e "  ${R}[FAIL]${N} $1${3:+ - $3}"
    ext_todo "verify" "$1${3:+ - $3}"
  fi
  printf '%s\t%s\t%s\n' "$2" "$1" "${3:-}" >> "$CPX_HEALTH_REPORT" 2>/dev/null
  return 0
}

sec_ext_health() {
  local out u k want live
  [ "${CPX_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== Extension Pack read-back verification ===${N}"
  CPX_HC_PASS=0
  CPX_HC_FAIL=0
  printf 'status\tcheck\tdetail\n' > "$CPX_HEALTH_REPORT" 2>/dev/null
  out=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "Only root has UID 0" PASS; else ext_hc "Only root has UID 0" FAIL "$out"; fi
  out=$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "No account has an empty password" PASS; else ext_hc "No account has an empty password" FAIL "$out"; fi
  if [ -n "${AUTHORIZED_USERS:-}${ADMIN_USERS:-}" ]; then
    out=""
    for u in $(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd); do
      ext_is_authorized "$u" || out="$out $u"
    done
    if [ -z "$out" ]; then ext_hc "Every human account is in the README list" PASS; else ext_hc "Every human account is in the README list" FAIL "unlisted:$out"; fi
  fi
  if [ ! -s /etc/ld.so.preload ] || ! grep -Eq '^[[:space:]]*[^#[:space:]]' /etc/ld.so.preload; then ext_hc "/etc/ld.so.preload is empty" PASS
  else ext_hc "/etc/ld.so.preload is empty" FAIL "$(head -n 2 /etc/ld.so.preload | tr '\n' ' ')"; fi
  out=$(grep -rhsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n 2 | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "No NOPASSWD sudo rules" PASS; else ext_hc "No NOPASSWD sudo rules" FAIL "$out"; fi
  if ! command -v visudo >/dev/null 2>&1 || visudo -c >/dev/null 2>&1; then ext_hc "sudoers syntax is valid" PASS; else ext_hc "sudoers syntax is valid" FAIL "run visudo -c"; fi
  out=$(grep -lsE '^[^#]*pam_unix[.]so.*nullok' /etc/pam.d/* 2>/dev/null | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "PAM does not accept empty passwords (nullok)" PASS; else ext_hc "PAM does not accept empty passwords (nullok)" FAIL "$out"; fi
  if [ -f /etc/pam.d/common-auth ]; then
    if grep -Eq '^[[:space:]]*auth[[:space:]].*pam_deny[.]so' /etc/pam.d/common-auth; then ext_hc "common-auth ends failed logins with pam_deny" PASS
    else ext_hc "common-auth ends failed logins with pam_deny" FAIL "pam_deny.so missing"; fi
  fi
  if command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ]; then
    [ -d /run/sshd ] || mkdir -p -m 0755 /run/sshd 2>/dev/null
    out=$(sshd -T 2>/dev/null)
    if [ -z "$out" ]; then ext_hc "sshd configuration parses" FAIL "sshd -T failed"
    elif printf '%s\n' "$out" | grep -qx 'permitemptypasswords no'; then ext_hc "sshd refuses empty passwords" PASS
    else ext_hc "sshd refuses empty passwords" FAIL "PermitEmptyPasswords is not no"; fi
  fi
  if command -v ufw >/dev/null 2>&1 && [ "${FIREWALL_REQUIRED:-yes}" != "no" ]; then
    if ufw status 2>/dev/null | grep -q 'Status: active'; then ext_hc "UFW firewall is active" PASS; else ext_hc "UFW firewall is active" FAIL "ufw inactive"; fi
  fi
  for k in kernel.randomize_va_space=2 net.ipv4.tcp_syncookies=1 fs.suid_dumpable=0 kernel.kptr_restrict=2; do
    want="${k#*=}"
    k="${k%%=*}"
    [ -e "/proc/sys/${k//.//}" ] || continue
    live=$(sysctl -n "$k" 2>/dev/null)
    if [ "$live" = "$want" ]; then ext_hc "sysctl $k = $want" PASS; else ext_hc "sysctl $k = $want" FAIL "live value $live"; fi
  done
  if command -v auditctl >/dev/null 2>&1; then
    if systemctl is-active --quiet auditd 2>/dev/null; then ext_hc "auditd is running" PASS; else ext_hc "auditd is running" FAIL "inactive"; fi
  fi
  out=$(find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 3 | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "No world-writable files in /etc" PASS; else ext_hc "No world-writable files in /etc" FAIL "$out"; fi
  out=$(stat -c %a /etc/shadow 2>/dev/null)
  case "$out" in 640|600|400|440|0) ext_hc "/etc/shadow permissions ($out)" PASS ;; *) ext_hc "/etc/shadow permissions" FAIL "mode $out" ;; esac
  if command -v ss >/dev/null 2>&1; then
    out=$(ss -Htulnp 2>/dev/null | grep -E '"(nc|ncat|netcat|nc[.]traditional|nc[.]openbsd|socat)"' | head -n 2 | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "No netcat/socat listeners" PASS; else ext_hc "No netcat/socat listeners" FAIL "$out"; fi
  fi
  if [ "${MINT_AUTO_UPDATES:-yes}" != "no" ]; then
    if grep -Eq 'Update-Package-Lists[[:space:]]+"1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then ext_hc "Automatic update checks enabled" PASS
    else ext_hc "Automatic update checks enabled" FAIL "20auto-upgrades"; fi
  fi
  out=""
  for u in /var/spool/cron/crontabs/*; do
    [ -f "$u" ] || continue
    getent passwd "${u##*/}" >/dev/null 2>&1 || out="$out ${u##*/}"
  done
  if [ -z "$out" ]; then ext_hc "No crontabs for deleted users" PASS; else ext_hc "No crontabs for deleted users" FAIL "$out"; fi
  if [ -f /etc/default/grub ]; then
    if grep -Eq '^[[:space:]]*GRUB_CMDLINE_LINUX.*(init=/(usr/)?bin/(ba|da)?sh|rd[.]break|audit=0|apparmor=0)' /etc/default/grub; then ext_hc "GRUB kernel command line is clean" FAIL "/etc/default/grub"
    else ext_hc "GRUB kernel command line is clean" PASS; fi
  fi
  ext_health_extra
  declare -F ext_health_extra2 >/dev/null 2>&1 && ext_health_extra2
  declare -F ext_health_extra3 >/dev/null 2>&1 && ext_health_extra3
  declare -F ext_health_extra4 >/dev/null 2>&1 && ext_health_extra4
  declare -F ext_health_extra5 >/dev/null 2>&1 && ext_health_extra5
  echo "  Verification: $CPX_HC_PASS passed, $CPX_HC_FAIL failed  (report: $CPX_HEALTH_REPORT)"
  log "[EXT] verification: $CPX_HC_PASS passed, $CPX_HC_FAIL failed"
  return 0
}

# ---------------------------------------------------------------------
# EXT 18: competition robustness + extra scoring items
# ---------------------------------------------------------------------
CPX_SSHD_EFF=""

# True while another package job (usually boot-time automatic updates) holds the apt/dpkg locks.
ext_apt_busy() {
  if command -v fuser >/dev/null 2>&1; then
    fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock >/dev/null 2>&1
    return $?
  fi
  # (not "-x unattended-upgr": the always-running unattended-upgrade-shutdown helper has the same short name)
  pgrep -x 'apt|apt-get|aptitude|dpkg' >/dev/null 2>&1 || pgrep -f '/usr/bin/unattended-upgrade( |$)' >/dev/null 2>&1
}

# Make apt wait for the package lock instead of failing with "Could not get lock", and wait here
# for a running job. dpkg is never killed: after ~2 minutes unattended-upgrade is asked to stop
# with SIGTERM, which it handles by finishing the current package first (same as at shutdown).
ext_apt_ready() {
  local i=0 f=/etc/apt/apt.conf.d/00-cpx-lock-timeout asked="no"
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  if [ -d /etc/apt/apt.conf.d ] && [ ! -f "$f" ]; then
    if printf '// CyberPatriot Extension Pack: wait for the package lock instead of failing\nDPkg::Lock::Timeout "600";\n' > "$f" 2>/dev/null; then
      chmod 644 "$f" 2>/dev/null
      ext_change "apt" "$f" "created" "apt waits up to 10 minutes for the package lock"
    fi
  fi
  ext_apt_busy || return 0
  echo -e "${Y}[i] Another package job is running (usually automatic updates after boot) - waiting for it to finish...${N}"
  while ext_apt_busy; do
    i=$((i + 1))
    if [ "$i" -ge 24 ] && [ "$asked" = "no" ]; then
      if pkill -TERM -f '/usr/bin/unattended-upgrade( |$)' >/dev/null 2>&1; then
        log "[EXT:apt] asked unattended-upgrade to stop after its current package so the script can use apt"
      fi
      asked="yes"
    fi
    if [ "$i" -ge 120 ]; then
      ext_todo "apt" "Package manager still busy after 10 minutes - apt steps may fail; re-run the script when it is idle"
      return 0
    fi
    [ $((i % 6)) -eq 0 ] && echo "    ...still waiting ($((i * 5)) seconds)"
    sleep 5
  done
  echo "    package manager is free - continuing"
  return 0
}

# Security origins commented out of unattended-upgrades silently stop automatic security updates.
ext_unattended_origins() {
  local f=/etc/apt/apt.conf.d/50unattended-upgrades tmp prev line n=0 inblk="no" seen="no"
  local re='^[[:space:]]*//+[[:space:]]*("[^"]*[Ss]ecurity[^"]*";)[[:space:]]*$'
  local re_open='^[[:space:]]*Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)[[:space:]]*[{]'
  [ -f "$f" ] && [ ! -L "$f" ] || return 0
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    if [[ "$line" =~ $re_open ]]; then inblk="yes"; seen="yes"; fi
    if [ "$inblk" = "yes" ] && [[ "$line" =~ $re ]]; then
      printf '        %s\n' "${BASH_REMATCH[1]}" >> "$tmp"
      n=$((n + 1))
      continue
    fi
    printf '%s\n' "$line" >> "$tmp"
    case "$line" in *"};"*) inblk="no" ;; esac
  done 3< "$f"
  [ "$seen" = "yes" ] || ext_todo "apt" "$f has no active Allowed-Origins/Origins-Pattern block - automatic security updates may install nothing"
  if [ "$n" -gt 0 ]; then
    prev=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmp"; return 1; }
    cat "$f" > "$prev"
    ext_backup "$f"
    cat "$tmp" > "$f"
    if command -v apt-config >/dev/null 2>&1 && ! apt-config dump >/dev/null 2>&1; then
      cat "$prev" > "$f"
      ext_fail "apt" "unattended-upgrades configuration was invalid after re-enabling security origins; restored"
    else
      ext_change "apt" "$f" "re-enabled $n security origin line(s)" "automatic security updates were disabled"
    fi
    rm -f "$prev"
  fi
  rm -f "$tmp"
  return 0
}

# Account lockout on releases without pam_faillock (Ubuntu 20.04 / Mint 20 ship pam_tally2).
ext_lockout_fallback() {
  local fa=/etc/pam.d/common-auth fc=/etc/pam.d/common-account tally deny unlock tmp line ins
  local re_auth='^[[:space:]]*-?auth[[:space:]]' re_acct='^[[:space:]]*-?account[[:space:]]' re_num='^[0-9]+$'
  [ -f "$fa" ] && [ -f "$fc" ] || return 0
  [ "${ENABLE_FAILLOCK:-yes}" = "no" ] && return 0
  if [ -n "$(ext_pam_module_path pam_faillock.so)" ]; then
    grep -Eq '^[[:space:]]*auth[[:space:]].*pam_tally2?[.]so' "$fa" && return 0
    ext_faillock_complete "$fa" && return 0
    echo -e "\n${CPX_CYAN}--- EXT: account lockout ---${N}"
    ext_faillock_direct "$fa"
    return 0
  fi
  grep -Eq '^[[:space:]]*auth[[:space:]].*pam_tally2?[.]so' "$fa" && return 0
  echo -e "\n${CPX_CYAN}--- EXT: account lockout ---${N}"
  tally=$(ext_pam_module_path pam_tally2.so) || tally=""
  if [ -z "$tally" ]; then
    ext_todo "pam" "No pam_faillock or pam_tally2 module is available - configure account lockout manually"
    return 0
  fi
  deny="${FAILLOCK_DENY:-5}"
  unlock="${FAILLOCK_UNLOCK:-900}"
  [[ "$deny" =~ $re_num ]] || deny=5
  [[ "$unlock" =~ $re_num ]] || unlock=900
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  ext_backup "$fa"
  ext_backup "$fc"
  # auth: first rule of the stack so failures are counted before pam_unix decides
  ins="no"
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    if [ "$ins" = "no" ] && [[ "$line" =~ $re_auth ]]; then
      printf 'auth\trequired\t\t\tpam_tally2.so onerr=fail deny=%s unlock_time=%s\n' "$deny" "$unlock" >> "$tmp"
      ins="yes"
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$fa"
  [ "$ins" = "yes" ] || printf 'auth\trequired\t\t\tpam_tally2.so onerr=fail deny=%s unlock_time=%s\n' "$deny" "$unlock" >> "$tmp"
  cat "$tmp" > "$fa"
  # account: resets the failure counter after a successful login
  if ! grep -Eq '^[[:space:]]*account[[:space:]].*pam_tally2[.]so' "$fc"; then
    : > "$tmp"
    ins="no"
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      if [ "$ins" = "no" ] && [[ "$line" =~ $re_acct ]]; then
        printf 'account\trequired\t\t\tpam_tally2.so\n' >> "$tmp"
        ins="yes"
      fi
      printf '%s\n' "$line" >> "$tmp"
    done 3< "$fc"
    [ "$ins" = "yes" ] || printf 'account\trequired\t\t\tpam_tally2.so\n' >> "$tmp"
    cat "$tmp" > "$fc"
  fi
  rm -f "$tmp"
  ext_change "pam" "$fa" "account lockout enabled with pam_tally2" "deny=$deny unlock_time=${unlock}s; counter reset in common-account"
  return 0
}

# Rewrite the active KEY lines of sshd_config that sit above the first Match block as one block
# of "Key value" pairs (comments are left alone). Returns 0 only when the file changed.
ext_sshd_main_set() {
  local f="$1" tmp
  shift
  [ "$#" -gt 0 ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  CPX_KV="$(printf '%s\n' "$@")" awk '
    BEGIN {
      nb = split(ENVIRON["CPX_KV"], block, "\n")
      for (i = 1; i <= nb; i++) { k = block[i]; sub(/[ \t].*$/, "", k); want[tolower(k)] = 1 }
      hdr = "# CyberPatriot hardening (CPX) - keep these lines above any Match block"
    }
    function key_of(s,   t) { t = s; sub(/^[ \t]+/, "", t); sub(/[ \t=].*$/, "", t); return tolower(t) }
    function emit(   i) { print hdr; for (i = 1; i <= nb; i++) print block[i]; done = 1 }
    {
      if (!inmatch && $0 ~ /^[ \t]*[Mm][Aa][Tt][Cc][Hh][ \t]/) { if (!done) emit(); inmatch = 1 }
      if (!inmatch) {
        if ($0 == hdr) next
        if ($0 ~ /^[ \t]*[A-Za-z][A-Za-z0-9]*([ \t=]|$)/ && (key_of($0) in want)) next
      }
      print
    }
    END { if (!done) emit() }
  ' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

ext_ssh_eff() { printf '%s\n' "$CPX_SSHD_EFF" | awk -v k="$1" '$1 == k { print $2; exit }'; }

ext_ssh_dropin_sets() {
  local k="$1" f
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -f "$f" ] || continue
    grep -Eiq "^[[:space:]]*${k}([[:space:]]|=)" "$f" && return 0
  done
  return 1
}

CPX_SSH_KEY=""
ext_sshd_key_line() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  lc="${lc%%[[:space:]=]*}"
  [ "${lc,,}" = "${CPX_SSH_KEY,,}" ]
}

# Comments KEY out in every drop-in that is not from this script; 0 when no drop-in sets it any more.
ext_ssh_dropin_drop() {
  local f
  CPX_SSH_KEY="$1"
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -f "$f" ] || continue
    case "${f##*/}" in *cp-*|*cpx*|*cyberpatriot*) continue ;; esac
    ext_comment_lines "$f" "ssh" ext_sshd_key_line
  done
  ! ext_ssh_dropin_sets "$1"
}

# Secure SSH values are made effective AND written into /etc/ssh/sshd_config itself, because some
# scorers read the main file. Values set by README-driven drop-ins are never overridden.
ext_ssh_sync() {
  local main=/etc/ssh/sshd_config spec key lk target kind v a b cc ok prev u
  local re_num='^[0-9]+$'
  local -a pairs=() fixed=()
  command -v sshd >/dev/null 2>&1 && [ -f "$main" ] && [ ! -L "$main" ] || return 0
  [ -d /run/sshd ] || mkdir -p -m 0755 /run/sshd 2>/dev/null
  CPX_SSHD_EFF=$(sshd -T 2>/dev/null)
  if [ -z "$CPX_SSHD_EFF" ]; then
    ext_todo "ssh" "sshd -T failed - check /etc/ssh/sshd_config with: sudo sshd -t"
    return 0
  fi
  echo -e "\n${CPX_CYAN}--- EXT: SSH secure values in sshd_config ---${N}"
  # kind: eq = must equal target | max = 1..target | max0 = 0..target | lvl = INFO/VERBOSE |
  #       start = MaxStartups | keep = only mirrored into the main file when already equal
  for spec in "PermitEmptyPasswords no eq" "X11Forwarding no eq" "MaxAuthTries 4 max" "LoginGraceTime 60 max" \
              "HostbasedAuthentication no eq" "IgnoreRhosts yes eq" "PermitUserEnvironment no eq" "UsePAM yes eq" \
              "StrictModes yes eq" "MaxSessions 10 max" "ClientAliveInterval 300 max" "ClientAliveCountMax 3 max0" \
              "LogLevel VERBOSE lvl" "MaxStartups 10:30:60 start" "PermitRootLogin no keep" "AllowTcpForwarding no keep" \
              "AllowAgentForwarding no keep" "PermitTunnel no keep" "GatewayPorts no keep" \
              "KerberosAuthentication no keep" "GSSAPIAuthentication no keep" "UseDNS no eq" \
              "PubkeyAuthentication yes keep" "IgnoreUserKnownHosts yes keep"; do
    read -r key target kind <<< "$spec"
    lk="${key,,}"
    v=$(ext_ssh_eff "$lk")
    [ -n "$v" ] || continue
    ok="no"
    case "$kind" in
      eq|keep) [ "${v,,}" = "${target,,}" ] && ok="yes" ;;
      max) [[ "$v" =~ $re_num ]] && [ "$v" -ge 1 ] && [ "$v" -le "$target" ] && ok="yes" ;;
      max0) [[ "$v" =~ $re_num ]] && [ "$v" -le "$target" ] && ok="yes" ;;
      lvl) case "${v^^}" in INFO|VERBOSE) ok="yes"; v="${v^^}" ;; esac ;;
      start)
        IFS=: read -r a b cc <<< "$v"
        if [[ "$a" =~ $re_num ]] && [ "$a" -le 10 ]; then
          if [ -z "$cc" ]; then ok="yes"; elif [[ "$cc" =~ $re_num ]] && [ "$cc" -le 60 ]; then ok="yes"; fi
        fi ;;
    esac
    if [ "$ok" = "yes" ]; then
      pairs+=("$key $v")
    elif [ "$kind" != "keep" ]; then
      if ext_ssh_dropin_sets "$key" && ! { ext_may_destroy && ext_ssh_dropin_drop "$key"; }; then
        ext_todo "ssh" "sshd $key is '$v' (set in /etc/ssh/sshd_config.d) - expected $target unless the README needs it"
      else
        pairs+=("$key $target")
        fixed+=("$key=$target")
      fi
    fi
  done
  [ "${#pairs[@]}" -gt 0 ] || return 0
  prev=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  cat "$main" > "$prev"
  if ext_sshd_main_set "$main" "${pairs[@]}"; then
    if sshd -t >/dev/null 2>&1; then
      for u in ssh sshd; do
        if systemctl is-active --quiet "$u" 2>/dev/null; then
          systemctl reload "$u" >/dev/null 2>&1 || systemctl restart "$u" >/dev/null 2>&1
          break
        fi
      done
      ext_change "ssh" "$main" "secure values written into the main file" "${#pairs[@]} settings; newly enforced: ${fixed[*]:-none}"
    else
      cat "$prev" > "$main"
      ext_fail "ssh" "sshd -t rejected the rewritten sshd_config; restored the previous file"
    fi
  fi
  rm -f "$prev"
  return 0
}

ext_is_gnome() { [ -d /usr/share/gnome-shell ] || [ -d /etc/gdm3 ]; }

# GNOME desktops the base script did not configure (Debian): 5-minute screen lock, no removable-media
# autorun/automount, GDM user list hidden. dconf ignores keys of desktops that are not installed.
ext_gnome_locks() {
  local prof=/etc/dconf/profile/user base kf=/etc/dconf/db/local.d/99-cpx-desktop lk=/etc/dconf/db/local.d/locks/99-cpx-desktop
  local gk=/etc/dconf/db/gdm.d/99-cpx-login-screen tmp extra=""
  command -v dconf >/dev/null 2>&1 && ext_is_gnome || return 0
  grep -RqsE '^[[:space:]]*lock-enabled[[:space:]]*=[[:space:]]*true' /etc/dconf/db/local.d 2>/dev/null && return 0
  echo -e "\n${CPX_CYAN}--- EXT: desktop screen lock and media autorun ---${N}"
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks 2>/dev/null || return 1
  if [ ! -f "$prof" ] || ! grep -qx 'system-db:local' "$prof"; then
    base="$prof"
    [ -f "$base" ] || base=/usr/share/dconf/profile/user
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
    {
      echo 'user-db:user'
      [ -f "$base" ] && grep -vxE 'user-db:user|system-db:local' "$base" | grep -v '^[[:space:]]*$'
      echo 'system-db:local'
    } > "$tmp"
    [ -f "$prof" ] && ext_backup "$prof"
    cat "$tmp" > "$prof"
    rm -f "$tmp"
  fi
  printf '[org/gnome/desktop/session]\nidle-delay=uint32 300\n\n[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n\n[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n' > "$kf"
  printf '/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n/org/gnome/desktop/screensaver/lock-delay\n/org/gnome/desktop/media-handling/automount\n/org/gnome/desktop/media-handling/automount-open\n/org/gnome/desktop/media-handling/autorun-never\n' > "$lk"
  if grep -qsx 'system-db:gdm' /etc/dconf/profile/gdm /usr/share/dconf/profile/gdm && \
     ! grep -RqsE '^[[:space:]]*disable-user-list[[:space:]]*=' /etc/dconf/db/gdm.d 2>/dev/null; then
    mkdir -p /etc/dconf/db/gdm.d 2>/dev/null
    printf '[org/gnome/login-screen]\ndisable-user-list=true\n' > "$gk" && extra=", GDM user list hidden"
  fi
  chmod 755 /etc/dconf /etc/dconf/profile /etc/dconf/db /etc/dconf/db/local.d /etc/dconf/db/local.d/locks 2>/dev/null
  chmod 644 "$prof" "$kf" "$lk" 2>/dev/null
  [ -f "$gk" ] && chmod 755 /etc/dconf/db/gdm.d 2>/dev/null && chmod 644 "$gk" 2>/dev/null
  if (umask 022; dconf update) >/dev/null 2>&1; then
    find /etc/dconf/db -maxdepth 1 -type f -exec chmod 644 {} + 2>/dev/null
    ext_change "display" "$kf" "5-minute screen lock, removable-media autorun/automount off$extra" "dconf system database"
  else
    ext_fail "display" "dconf update failed - screen lock keyfile written but not compiled"
  fi
  return 0
}

# No core dumps for any login session or systemd-coredump.
ext_coredumps() {
  local f=/etc/security/limits.d/99-cpx-coredump.conf c=/etc/systemd/coredump.conf.d/99-cpx.conf
  if [ -d /etc/security ] && ! grep -RqsE '^[[:space:]]*[*][[:space:]]+hard[[:space:]]+core[[:space:]]+0([[:space:]]|$)' /etc/security/limits.conf /etc/security/limits.d 2>/dev/null; then
    mkdir -p /etc/security/limits.d 2>/dev/null
    if printf '# CyberPatriot Extension Pack: no core dumps\n*    hard    core    0\n' > "$f" 2>/dev/null; then
      chmod 644 "$f" 2>/dev/null
      ext_change "kernel" "$f" "core dumps disabled for every login" "* hard core 0"
    fi
  fi
  if [ ! -f "$c" ] && { [ -x /lib/systemd/systemd-coredump ] || [ -x /usr/lib/systemd/systemd-coredump ]; }; then
    mkdir -p /etc/systemd/coredump.conf.d 2>/dev/null
    if printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > "$c" 2>/dev/null; then
      chmod 644 "$c" 2>/dev/null
      ext_change "kernel" "$c" "systemd-coredump storage disabled" "Storage=none"
    fi
  fi
  return 0
}

# login.defs / adduser / useradd defaults that hardening checklists look for.
ext_logindefs_extra() {
  local f=/etc/login.defs v
  if [ -f "$f" ]; then
    v=$(awk '$1 == "ENCRYPT_METHOD" { print toupper($2) }' "$f" 2>/dev/null | tail -n 1)
    case "$v" in
      SHA512|YESCRYPT) ;;
      *) ext_conf_set "$f" ENCRYPT_METHOD SHA512 " " && ext_change "accounts" "$f" "ENCRYPT_METHOD SHA512" "was ${v:-unset}" ;;
    esac
    for v in SYSLOG_SU_ENAB SYSLOG_SG_ENAB; do
      [ "$(awk -v k="$v" '$1 == k { print tolower($2) }' "$f" 2>/dev/null | tail -n 1)" = "yes" ] && continue
      ext_conf_set "$f" "$v" yes " " && ext_change "accounts" "$f" "$v yes" "every su/sg use is logged"
    done
    v=$(awk '$1 == "HOME_MODE" { print $2 }' "$f" 2>/dev/null | tail -n 1)
    case "$v" in
      0700|700|0750|750) ;;
      *) ext_conf_set "$f" HOME_MODE 0750 " " && ext_change "accounts" "$f" "HOME_MODE 0750" "new home directories are private (was ${v:-unset})" ;;
    esac
  fi
  f=/etc/adduser.conf
  if [ -f "$f" ]; then
    v=$(awk -F= '$1 ~ /^[ \t]*DIR_MODE[ \t]*$/ { v = $2; gsub(/[ \t"]/, "", v); print v }' "$f" 2>/dev/null | tail -n 1)
    # newer adduser builds default to 0700 and only show it commented out
    if [ -z "$v" ] && grep -Eq '^[[:space:]]*#[[:space:]]*DIR_MODE[[:space:]]*=[[:space:]]*0?7[05]0' "$f"; then v="0700"; fi
    case "$v" in
      0750|750|0700|700) ;;
      *) ext_conf_set "$f" DIR_MODE 0750 "=" && ext_change "accounts" "$f" "DIR_MODE=0750" "new home directories are not world-readable (was ${v:-unset})" ;;
    esac
  fi
  if command -v useradd >/dev/null 2>&1; then
    v=$(useradd -D 2>/dev/null | awk -F= '$1 == "INACTIVE" { print $2 }')
    case "$v" in
      ""|-1) useradd -D -f 30 >/dev/null 2>&1 && ext_change "accounts" "/etc/default/useradd" "INACTIVE=30" "new accounts lock 30 days after their password expires" ;;
    esac
  fi
  return 0
}

# Extra read-back checks for the items above.
ext_health_extra() {
  if [ -f /etc/pam.d/common-auth ] && [ "${ENABLE_FAILLOCK:-yes}" != "no" ]; then
    if ext_faillock_complete /etc/pam.d/common-auth || grep -Eq '^[[:space:]]*auth[[:space:]].*pam_tally2?[.]so' /etc/pam.d/common-auth; then ext_hc "Account lockout is configured" PASS
    else ext_hc "Account lockout is configured" FAIL "no complete pam_faillock/pam_tally2 setup in common-auth"; fi
  fi
  if command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ]; then
    if grep -Eiq '^[[:space:]]*PermitEmptyPasswords[[:space:]]+no' /etc/ssh/sshd_config && grep -Eiq '^[[:space:]]*X11Forwarding[[:space:]]+no' /etc/ssh/sshd_config; then
      ext_hc "sshd_config itself shows hardened values" PASS
    else
      ext_hc "sshd_config itself shows hardened values" FAIL "PermitEmptyPasswords/X11Forwarding not explicit in the main file"
    fi
  fi
  if command -v dconf >/dev/null 2>&1 && ext_is_gnome; then
    if grep -RqsE '^[[:space:]]*lock-enabled[[:space:]]*=[[:space:]]*true' /etc/dconf/db/local.d; then ext_hc "Screen lock is enforced (dconf)" PASS
    else ext_hc "Screen lock is enforced (dconf)" FAIL "no lock-enabled=true keyfile"; fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 20: new strong password for every README-authorized account
# (called from the core password module; never touches the account running the script)
# ---------------------------------------------------------------------
ext_reset_authorized_passwords() {
  local u uid n=0 re_num='^[0-9]+$'
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  ext_init
  echo -e "\n${CPX_CYAN}--- EXT: new passwords for every authorized account ---${N}"
  for u in $(normalize_list "${AUTHORIZED_USERS:-} ${ADMIN_USERS:-}"); do
    [ -n "$u" ] && [ "$u" != "root" ] || continue
    ext_is_operator "$u" && continue
    inlist "$u" "${README_LOCK_USERS:-}" && continue
    uid=$(getent passwd "$u" | cut -d: -f3)
    [[ "$uid" =~ $re_num ]] || continue
    [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || continue
    case "$CPX_PW_RESET_DONE" in *" $u "*) continue ;; esac
    ext_set_password "$u" "README-authorized account given a new strong password" && n=$((n + 1))
  done
  log "[EXT] new passwords set for $n authorized account(s)"
  if [ "$n" -gt 0 ] && [ -s "$CPX_PWFILE" ]; then
    echo -e "${Y}[EXT] Generated passwords are saved in $CPX_PWFILE (root only).${N}"
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 21: Firefox profile preferences - scorers read prefs.js in each profile
# ---------------------------------------------------------------------
CPX_FF_PREFS="dom.disable_open_during_load=true browser.safebrowsing.malware.enabled=true browser.safebrowsing.phishing.enabled=true browser.safebrowsing.downloads.enabled=true browser.safebrowsing.downloads.remote.block_potentially_unwanted=true browser.safebrowsing.downloads.remote.block_uncommon=true xpinstall.whitelist.required=true signon.rememberSignons=false privacy.donottrackheader.enabled=true privacy.trackingprotection.enabled=true dom.security.https_only_mode=true"
CPX_FF_STOPPED="no"

ext_ff_running() { pgrep -x 'firefox|firefox-esr|firefox-bin' >/dev/null 2>&1; }

ext_ff_stop() {
  local i
  ext_ff_running || return 0
  pkill -TERM -x 'firefox|firefox-esr|firefox-bin' >/dev/null 2>&1
  for i in 1 2 3 4 5 6 7 8; do
    ext_ff_running || break
    sleep 1
  done
  ext_ff_running && pkill -KILL -x 'firefox|firefox-esr|firefox-bin' >/dev/null 2>&1
  sleep 1
  CPX_FF_STOPPED="yes"
  return 0
}

# ext_ff_rewrite FILE PROFILE_DIR: drop the managed prefs, append the secure values (owner/mode kept).
ext_ff_rewrite() {
  local f="$1" d="$2" tmp kv names=""
  for kv in $CPX_FF_PREFS; do names="$names ${kv%%=*}"; done
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  if [ -f "$f" ]; then
    if ! CPX_FF_NAMES="$names" awk -v q='"' '
      BEGIN { n = split(ENVIRON["CPX_FF_NAMES"], a, " "); for (i = 1; i <= n; i++) m[a[i]] = 1 }
      {
        s = $0
        if (s ~ /^[ \t]*(user_)?pref[ \t]*[(][ \t]*"/) {
          sub(/^[ \t]*(user_)?pref[ \t]*[(][ \t]*"/, "", s)
          p = index(s, q)
          if (p > 1 && (substr(s, 1, p - 1) in m)) next
        }
        print
      }' "$f" > "$tmp"; then
      rm -f "$tmp"
      return 1
    fi
  fi
  for kv in $CPX_FF_PREFS; do printf 'user_pref("%s", %s);\n' "${kv%%=*}" "${kv#*=}" >> "$tmp"; done
  if [ -f "$f" ] && cmp -s "$tmp" "$f"; then
    rm -f "$tmp"
    return 1
  fi
  if [ -f "$f" ]; then
    ext_backup "$f"
    command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
    cat "$tmp" > "$f"
  else
    cat "$tmp" > "$f" && chmod 644 "$f" && chown --reference="$d" "$f" 2>/dev/null
  fi
  rm -f "$tmp"
  return 0
}

ext_firefox_prefs() {
  local h d f n=0
  local -a profs=()
  [ "${HARDEN_BROWSER:-yes}" = "no" ] && return 0
  echo -e "\n${CPX_CYAN}--- EXT: Firefox profile settings (pop-up blocker, safe browsing, add-on warnings) ---${N}"
  while IFS= read -r h <&4; do
    for d in "$h"/.mozilla/firefox/*/ "$h"/snap/firefox/common/.mozilla/firefox/*/ "$h"/.var/app/org.mozilla.firefox/.mozilla/firefox/*/; do
      [ -d "$d" ] && [ -f "${d}prefs.js" ] || continue
      profs+=("${d%/}")
    done
  done 4< <(ext_homes)
  if [ "${#profs[@]}" -eq 0 ]; then
    log "[EXT:firefox] no Firefox profiles with prefs.js found"
    return 0
  fi
  ext_ff_stop
  for d in "${profs[@]}"; do
    for f in "$d/prefs.js" "$d/user.js"; do
      ext_ff_rewrite "$f" "$d" && n=$((n + 1))
    done
  done
  if [ "$n" -gt 0 ]; then
    ext_change "firefox" "${#profs[@]} profile(s)" "secure preferences written" "prefs.js + user.js: pop-ups blocked, safe browsing, add-on install warnings, HTTPS-only, no saved logins"
  fi
  if [ "$CPX_FF_STOPPED" = "yes" ]; then
    echo -e "${Y}[EXT] Firefox was closed so its settings could be saved - reopen it after the script finishes.${N}"
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 22: password-quality extras and a strong pam_unix hash
# ---------------------------------------------------------------------
ext_pwquality_extra() {
  local f=/etc/security/pwquality.conf cp=/etc/pam.d/common-password tmp
  echo -e "\n${CPX_CYAN}--- EXT: password quality extras and pam_unix hashing ---${N}"
  if [ -d /etc/security ]; then
    [ -f "$f" ] || : > "$f"
    if ! grep -Eq '^[[:space:]]*gecoscheck[[:space:]]*=[[:space:]]*1' "$f" 2>/dev/null; then
      ext_conf_set "$f" gecoscheck 1 && ext_change "pam" "$f" "gecoscheck = 1" "passwords may not contain the user's full name"
    fi
  fi
  [ -f "$cp" ] && [ ! -L "$cp" ] || return 0
  grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix[.]so' "$cp" || return 0
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk '
    /^[ \t]*password[ \t]/ && /pam_unix[.]so/ {
      n = split($0, w, /[ \t]+/); out = ""; good = 0; weak = 0
      for (i = 1; i <= n; i++) {
        if (w[i] == "md5" || w[i] == "bigcrypt" || w[i] == "blowfish" || w[i] == "sha256") { weak = 1; continue }
        if (w[i] == "sha512" || w[i] == "yescrypt") good = 1
        if (w[i] != "") out = (out == "") ? w[i] : out " " w[i]
      }
      if (good && !weak) { print; next }
      if (!good) out = out " sha512"
      print out
      next
    }
    { print }' "$cp" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$cp"; then
    ext_backup "$cp"
    cat "$tmp" > "$cp"
    ext_change "pam" "$cp" "pam_unix uses a strong password hash" "sha512/yescrypt on the pam_unix password line"
  fi
  rm -f "$tmp"
  return 0
}

# ---------------------------------------------------------------------
# EXT 23: LightDM main file (some scorers only read /etc/lightdm/lightdm.conf)
# ---------------------------------------------------------------------
ext_lightdm_extra() {
  local f=/etc/lightdm/lightdm.conf
  [ -d /etc/lightdm ] || return 0
  [ -L "$f" ] && return 0
  echo -e "\n${CPX_CYAN}--- EXT: LightDM main configuration file ---${N}"
  if [ ! -f "$f" ]; then
    printf '[Seat:*]\n' > "$f" 2>/dev/null || return 0
    chmod 644 "$f"
    ext_change "display" "$f" "created" "secure greeter values in the main LightDM file"
  fi
  ext_ini_set "$f" "Seat:*" allow-guest false display
  ext_ini_set "$f" "Seat:*" greeter-allow-guest false display
  ext_ini_set "$f" "Seat:*" greeter-show-remote-login false display
  ext_ini_set "$f" "Seat:*" greeter-show-manual-login true display
  ext_ini_set "$f" "Seat:*" greeter-hide-users true display
  return 0
}

# ---------------------------------------------------------------------
# EXT 24: fast security updates now, the full upgrade in the background
# ---------------------------------------------------------------------
CPX_QUICK_UPGRADE_PKGS="openssh-server openssh-client openssh-sftp-server sudo bash firefox firefox-esr thunderbird chromium chromium-browser google-chrome-stable libc6 libc-bin openssl libssl3 libssl3t64 libssl1.1 policykit-1 polkitd pkexec apache2 apache2-bin nginx nginx-core vsftpd proftpd-basic pure-ftpd samba samba-common-bin smbclient mysql-server mariadb-server postgresql bind9 isc-dhcp-server cups cups-daemon libpam-modules libpam-runtime passwd login util-linux ufw apparmor xz-utils liblzma5 git curl wget gnupg ca-certificates"
CPX_BG_UPGRADE="no"
CPX_BG_UPGRADE_FULL="no"
CPX_BG_LOG="/var/log/cp-apt-upgrade.log"

ext_quick_security_upgrades() {
  local p
  local -a pk=()
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  # shellcheck disable=SC2086
  while IFS= read -r p; do [ -n "$p" ] && pk+=("$p"); done < <(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' $CPX_QUICK_UPGRADE_PKGS 2>/dev/null | awk '$2 ~ /^ii/ { print $1 }')
  [ "${#pk[@]}" -gt 0 ] || return 0
  echo "    Updating ${#pk[@]} security-relevant packages first (browsers, SSH, sudo, libc, OpenSSL, servers)..."
  if DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade -o DPkg::Lock::Timeout=300 \
       -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${pk[@]}" >> "${LOG:-/dev/null}" 2>&1; then
    ext_change "apt" "${#pk[@]} security-relevant packages" "updated" "browsers, OpenSSH, sudo, libc, OpenSSL and installed servers"
  else
    ext_todo "apt" "Some security updates failed - run: sudo apt-get update && sudo apt-get upgrade"
  fi
  return 0
}

ext_queue_background_upgrade() {
  CPX_BG_UPGRADE="yes"
  CPX_BG_UPGRADE_FULL="${1:-no}"
  log "[EXT] the full package upgrade will run in the background when the script finishes"
}

# Room for new packages (a new kernel needs about 300 MB in /boot and more on /).
ext_space_ok() {
  local root boot
  root=$(df -Pk / 2>/dev/null | awk 'NR == 2 {print $4}')
  boot=$(df -Pk /boot 2>/dev/null | awk 'NR == 2 {print $4}')
  [[ "$root" =~ ^[0-9]+$ ]] && [ "$root" -gt 2097152 ] || return 1
  [[ "$boot" =~ ^[0-9]+$ ]] && [ "$boot" -gt 307200 ] || return 1
  return 0
}

ext_start_background_upgrade() {
  local job="$CPX_DIR/background-upgrade.sh" free inhibit=""
  [ "$CPX_BG_UPGRADE" = "yes" ] || return 0
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  command -v apt-get >/dev/null 2>&1 || return 0
  free=$(df -Pk /var 2>/dev/null | awk 'NR == 2 {print $4}')
  if [[ "$free" =~ ^[0-9]+$ ]] && [ "$free" -lt 1048576 ]; then
    ext_todo "apt" "Remaining package updates skipped: only $((free / 1024)) MB free (they need about 1 GB). Free some space, then run: sudo apt-get upgrade"
    CPX_BG_UPGRADE=no
    return 0
  fi
  echo "=== background package upgrade started $(date '+%F %T' 2>/dev/null) ===" > "$CPX_BG_LOG" || {
    ext_fail "apt" "Cannot write $CPX_BG_LOG. Background upgrade skipped."
    CPX_BG_UPGRADE=no
    return 1
  }
  # --with-new-pkgs lets held-back security updates (new kernels, new library dependencies) install,
  # but only when the disk has room for them.
  {
    echo '#!/bin/bash'
    echo 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l UCF_FORCE_CONFFOLD=1 APT_LISTCHANGES_FRONTEND=none'
    printf 'FULL=%q; NEWPKGS=%q; KEEP=%q\n' "$CPX_BG_UPGRADE_FULL" "$(ext_space_ok && echo --with-new-pkgs)" "^Remv ${CP_PROTECTED_PKG_RE#^}"
    cat <<'CPXUPGRADE'
o="-o DPkg::Lock::Timeout=900 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
rc=0
apt-get $o upgrade -y $NEWPKGS || rc=1
if [ "$FULL" = yes ] && [ "$rc" = 0 ]; then
  bad=$(apt-get -s dist-upgrade 2>/dev/null | grep -E "$KEEP" | head -n 5)
  if [ -n "$bad" ]; then echo "Full upgrade skipped, it would remove: $bad"
  else apt-get $o dist-upgrade -y || rc=1; fi
fi
dpkg --force-confdef --force-confold --configure -a || rc=1
# every kernel needs its start-up image, otherwise the VM cannot start
if command -v update-initramfs >/dev/null 2>&1; then
  for k in /boot/vmlinuz-*; do
    v=${k#/boot/vmlinuz-}
    [ -f "$k" ] && [ -d "/lib/modules/$v" ] && [ ! -s "/boot/initrd.img-$v" ] || continue
    echo "Creating the missing start-up image of kernel $v"
    update-initramfs -c -k "$v" || rc=1
    command -v update-grub >/dev/null 2>&1 && update-grub
  done
fi
if [ "$rc" = 0 ]; then echo CP_UPGRADE_DONE; else echo CP_UPGRADE_FAILED; exit 1; fi
CPXUPGRADE
  } > "$job" 2>/dev/null || { ext_fail "apt" "Cannot write $job. Background upgrade skipped."; CPX_BG_UPGRADE=no; return 1; }
  chmod 700 "$job"
  # The VM asks before it shuts down or sleeps while packages are being replaced.
  if command -v systemd-inhibit >/dev/null 2>&1 && timeout 10 systemd-inhibit --what=shutdown:sleep --mode=block true >/dev/null 2>&1; then
    inhibit="systemd-inhibit --what=shutdown:sleep --mode=block --who=CyberPatriot-script --why=Installing-updates"
  fi
  # shellcheck disable=SC2086
  if command -v systemd-run >/dev/null 2>&1 && \
     systemd-run --unit="cp-apt-upgrade-$$" --description="CyberPatriot background package upgrade" --property=Nice=10 \
       $inhibit /bin/bash -c "/bin/bash '$job' >> $CPX_BG_LOG 2>&1" >/dev/null 2>&1; then
    :
  else
    nohup setsid nice -n 10 $inhibit /bin/bash -c "/bin/bash '$job' >> $CPX_BG_LOG 2>&1" >/dev/null 2>&1 < /dev/null &
  fi
  ext_change "apt" "full package upgrade" "started in the background" "log: $CPX_BG_LOG"
  echo -e "\n${Y}[EXT] The remaining package upgrades are installing in the BACKGROUND.${N}"
  echo -e "${Y}      Do NOT restart or switch off the VM until the log says CP_UPGRADE_DONE. If it says CP_UPGRADE_FAILED, read the log.${N}"
  echo -e "${Y}      tail -f $CPX_BG_LOG${N}"
  return 0
}

# ---------------------------------------------------------------------
# Read-back checks for the items above (called from sec_ext_health)
# ---------------------------------------------------------------------
ext_health_extra2() {
  local h d bad="" n=0
  while IFS= read -r h <&4; do
    for d in "$h"/.mozilla/firefox/*/ "$h"/snap/firefox/common/.mozilla/firefox/*/ "$h"/.var/app/org.mozilla.firefox/.mozilla/firefox/*/; do
      [ -f "${d}prefs.js" ] || continue
      n=$((n + 1))
      grep -Eq '"dom[.]disable_open_during_load",[[:space:]]*false' "${d}prefs.js" && bad="$bad ${d%/}"
    done
  done 4< <(ext_homes)
  if [ "$n" -gt 0 ]; then
    if [ -z "$bad" ]; then ext_hc "Firefox pop-up blocker on in every profile ($n)" PASS
    else ext_hc "Firefox pop-up blocker on in every profile" FAIL "$bad"; fi
  fi
  if [ -f /etc/pam.d/common-password ]; then
    if grep -E '^[[:space:]]*password[[:space:]].*pam_unix[.]so' /etc/pam.d/common-password | grep -Eq '(^|[[:space:]])(sha512|yescrypt)([[:space:]]|$)'; then
      ext_hc "pam_unix hashes passwords with sha512/yescrypt" PASS
    else
      ext_hc "pam_unix hashes passwords with sha512/yescrypt" FAIL "/etc/pam.d/common-password"
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 25: web roots - web shells, phpinfo pages, leaked backups, PHP handler tricks,
#         code injected through auto_prepend_file, world-writable web content
# ---------------------------------------------------------------------
CPX_WEBROOTS="/var/www /srv/www /srv/http /usr/share/nginx/html /opt/lampp/htdocs"
CPX_RE_WEBSHELL='(^|[^a-z0-9_>:$])(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|assert|eval|create_function|call_user_func|call_user_func_array)[[:space:]]*[(][[:space:]]*@?[[:space:]]*((stripslashes|base64_decode|urldecode|rawurldecode|trim|str_rot13|hex2bin)[[:space:]]*[(][[:space:]]*)?[$]_(get|post|request|cookie|server|files)|`[[:space:]]*[$]_(get|post|request|cookie)|(^|[^a-z0-9_>:$])(eval|assert)[[:space:]]*[(][[:space:]]*@?[[:space:]]*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode|convert_uudecode)[[:space:]]*[(]|filesman|c99shell|r57shell|b374k|weevely|pentestmonkey|php-reverse-shell|indoxploit|fsockopen[[:space:]]*[(].*(/bin/(ba)?sh|cmd[.]exe)|getruntime[(][)][.]exec[(][[:space:]]*request[.]getparameter'
CPX_RE_HTA_MAP='^(addtype|addhandler)[[:space:]]+[^[:space:]]*(php|x-httpd|cgi-script)[^[:space:]]*([[:space:]]+[^[:space:]]+)*[[:space:]]+[.]?(jpe?g|png|gif|bmp|ico|txt|pdf|svg|zip|docx?)([[:space:]]|$)'
CPX_RE_HTA_FORCE='^(forcetype|sethandler)[[:space:]]+[^[:space:]]*(x-httpd-php|php[0-9.]*-script|cgi-script)'
CPX_RE_HTA_PREPEND='^php_(admin_)?value[[:space:]]+auto_(prepend|append)_file[[:space:]]+[^[:space:]]'
CPX_RE_HTA_NONE='[[:space:]]"?none"?[[:space:]]*$'
CPX_RE_HTA_PHP='^php_(admin_)?(flag|value)[[:space:]]+(display_errors|display_startup_errors|allow_url_include|register_globals|expose_php|enable_dl)[[:space:]]+"?(on|1|true|yes|stdout)"?'
CPX_WEB_HITS=0

ext_webroots() {
  local r
  for r in $CPX_WEBROOTS; do [ -d "$r" ] && printf '%s\n' "$r"; done
}

# ext_append_line FILE LINE: append LINE, adding the missing newline at the end of FILE first.
ext_append_line() {
  local f="$1"
  [ -f "$f" ] || return 1
  [ -s "$f" ] && [ -n "$(tail -c 1 -- "$f" 2>/dev/null)" ] && printf '\n' >> "$f"
  printf '%s\n' "$2" >> "$f"
}

# ext_web_remove FILE WHY: quarantine a web file unless a package owns it.
ext_web_remove() {
  local f="$1" why="$2"
  [ -f "$f" ] || return 1
  CPX_WEB_HITS=$((CPX_WEB_HITS + 1))
  if ext_pkg_owned "$f"; then
    ext_todo "web" "File from a package matches: $why - verify $f"
    return 1
  fi
  if ext_may_destroy; then
    ext_quarantine "$f" "$why"
    return $?
  fi
  ext_todo "web" "$why: $f"
  return 1
}

# .htaccess lines that make images/text run as PHP or inject code into every page.
ext_hta_line_bad() {
  local lc="${1,,}" f="${2,,}"
  lc="${lc#"${lc%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*) return 1 ;; esac
  [[ "$lc" =~ $CPX_RE_HTA_MAP ]] && return 0
  [[ "$lc" =~ $CPX_RE_HTA_PHP ]] && return 0
  if [[ "$lc" =~ $CPX_RE_HTA_PREPEND ]]; then
    [[ "$lc" =~ $CPX_RE_HTA_NONE ]] && return 1
    return 0
  fi
  if [[ "$lc" =~ $CPX_RE_HTA_FORCE ]]; then
    case "$f" in */upload*|*/images/*|*/img/*|*/files/*|*/media/*|*/tmp/*|*/cache/*|*/attachments/*) return 0 ;; esac
  fi
  return 1
}

# Exit 0 when an ini file sets auto_prepend_file/auto_append_file to a real file.
ext_ini_prepends() {
  awk -F= 'tolower($1) ~ /^[ \t]*auto_(prepend|append)_file[ \t]*$/ { v = $2; sub(/;.*/, "", v); gsub(/[ \t"]/, "", v); if (v != "" && tolower(v) != "none") f = 1 } END { exit !f }' "$1" 2>/dev/null
}

ext_webroot() {
  local f ww=0 web="" grp ini ch
  local -a roots=() svc=()
  mapfile -t roots < <(ext_webroots)
  [ "${#roots[@]}" -gt 0 ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: web roots (web shells, phpinfo pages, leaked backups, world-writable files) ---${N}"
  CPX_WEB_HITS=0
  while IFS= read -r -d '' f <&3; do
    ext_web_remove "$f" "web shell (runs commands sent from a browser)"
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.inc' -o -iname '*.jsp' -o -iname '*.jspx' \) -size -2048k -print0 2>/dev/null | xargs -0 -r grep -lZEi -- "$CPX_RE_WEBSHELL" 2>/dev/null)
  while IFS= read -r -d '' f <&3; do
    ext_web_remove "$f" "phpinfo() page (shows the server configuration to anyone)"
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' \) -size -4k -print0 2>/dev/null | xargs -0 -r grep -lZEi -- 'phpinfo[[:space:]]*[(]' 2>/dev/null)
  while IFS= read -r -d '' f <&3; do
    ext_web_remove "$f" "database dump / source backup inside the web root (anyone could download it)"
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f \( -iname '*.sql' -o -iname '*.sql.gz' -o -iname '*.sql.bz2' -o -iname '*.sql.xz' -o -iname '*.sql.zip' -o -iname '*.php.bak' -o -iname '*.php~' -o -iname '*.php.old' -o -iname '*.php.orig' -o -iname '*.php.save' -o -iname '*.php.swp' -o -iname 'wp-config.php.*' -o -iname '.env.bak' \) -print0 2>/dev/null)
  while IFS= read -r -d '' f <&3; do
    ext_comment_lines "$f" "web" ext_hta_line_bad && CPX_WEB_HITS=$((CPX_WEB_HITS + 1))
    ext_apache_fix_options "$f"
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f -name '.htaccess' -print0 2>/dev/null)
  while IFS= read -r -d '' f <&3; do
    ext_ini_prepends "$f" && ext_web_remove "$f" ".user.ini that injects a file into every PHP page (auto_prepend_file)"
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f -name '.user.ini' -print0 2>/dev/null)
  if ext_may_destroy; then
    while IFS= read -r -d '' f <&3; do
      ext_web_remove "$f" "PHP file inside an uploads folder (uploads must never run code)"
    done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f -path '*/uploads/*' \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.phar' \) ! -name 'index.php' -print0 2>/dev/null)
  fi
  f=$(find -H "${roots[@]}" -xdev -maxdepth 12 -type f -path '*/uploads/*' \( -iname '*.php' -o -iname '*.phtml' -o -iname '*.phar' \) ! -name 'index.php' 2>/dev/null | head -n 5 | tr '\n' ' ')
  [ -n "$f" ] && ext_todo "web" "PHP files inside an uploads folder (uploads should never run code) - check: $f"
  for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini /etc/php/*/cli/php.ini; do
    [ -f "$ini" ] && ext_ini_prepends "$ini" || continue
    ch=0
    ext_kv "$ini" auto_prepend_file "" " = " php && ch=1
    ext_kv "$ini" auto_append_file "" " = " php && ch=1
    [ "$ch" -eq 1 ] || continue
    case "$ini" in
      */apache2/*) svc+=(apache2) ;;
      */fpm/*) svc+=("php$(printf '%s' "$ini" | cut -d/ -f4)-fpm") ;;
    esac
  done
  for f in $(printf '%s\n' "${svc[@]}" | sort -u); do
    systemctl try-restart "$f" >/dev/null 2>&1 || ext_fail "php" "$f did not restart after auto_prepend_file was cleared"
  done
  getent group www-data >/dev/null 2>&1 && web=www-data
  while IFS= read -r -d '' f <&3; do
    ext_protected_path "$f" && continue
    if [ -d "$f" ] && [ -n "$web" ]; then
      grp=$(stat -c %G -- "$f" 2>/dev/null)
      if [ "$grp" = "root" ] && [ "$(stat -c %U -- "$f" 2>/dev/null)" != "$web" ]; then
        chgrp "$web" -- "$f" 2>/dev/null && chmod g+rwx -- "$f" 2>/dev/null
      fi
    fi
    chmod o-w -- "$f" 2>/dev/null && ww=$((ww + 1))
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 12 \( -type f -o -type d \) -perm -0002 ! -type l -print0 2>/dev/null)
  [ "$ww" -gt 0 ] && ext_change "web" "$ww path(s) under ${roots[*]}" "world-write permission removed" "root-group folders the site writes to were given to ${web:-the web} group"
  log "[EXT:web] web roots scanned: ${roots[*]} ($CPX_WEB_HITS finding(s))"
  return 0
}

# WordPress: no theme/plugin editor in the dashboard, no debug output, wp-config.php not world-readable.
ext_wordpress() {
  local f tmp web="" own grp what
  local -a roots=()
  mapfile -t roots < <(ext_webroots)
  [ "${#roots[@]}" -gt 0 ] || return 0
  getent group www-data >/dev/null 2>&1 && web=www-data
  while IFS= read -r -d '' f <&3; do
    ext_protected_path "$f" && continue
    echo -e "\n${CPX_CYAN}--- EXT: WordPress configuration ($f) ---${N}"
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    what=""
    if grep -Eiq "define[[:space:]]*[(][[:space:]]*['\"]DISALLOW_FILE_EDIT['\"]" "$f"; then
      sed -E "s/^([[:space:]]*define[[:space:]]*[(][[:space:]]*['\"]DISALLOW_FILE_EDIT['\"][[:space:]]*,[[:space:]]*)false/\1true/I" "$f" > "$tmp"
      cmp -s "$tmp" "$f" || what="DISALLOW_FILE_EDIT true"
    else
      if awk -v ins="define( 'DISALLOW_FILE_EDIT', true );" '
          !done && (/That.s all, stop editing/ || /require_once.*wp-settings[.]php/) { print ins; done = 1 }
          { print }
          END { exit !done }' "$f" > "$tmp"; then
        what="DISALLOW_FILE_EDIT added"
      else
        cat "$f" > "$tmp"
        ext_todo "wordpress" "Could not place DISALLOW_FILE_EDIT in $f - add: define( 'DISALLOW_FILE_EDIT', true );"
      fi
    fi
    if grep -Eiq "^[[:space:]]*define[[:space:]]*[(][[:space:]]*['\"]WP_DEBUG(_DISPLAY)?['\"][[:space:]]*,[[:space:]]*true" "$tmp"; then
      sed -i -E "s/^([[:space:]]*define[[:space:]]*[(][[:space:]]*['\"]WP_DEBUG(_DISPLAY)?['\"][[:space:]]*,[[:space:]]*)true/\1false/I" "$tmp"
      what="${what:+$what, }WP_DEBUG off"
    fi
    if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
      if command -v php >/dev/null 2>&1 && ! php -l "$tmp" >/dev/null 2>&1; then
        ext_fail "wordpress" "php -l rejected the edited $f; left unchanged"
      else
        ext_backup "$f"
        cat "$tmp" > "$f" && ext_change "wordpress" "$f" "hardened" "$what"
      fi
    fi
    rm -f "$tmp"
    own=$(stat -c %U -- "$f" 2>/dev/null)
    grp=$(stat -c %G -- "$f" 2>/dev/null)
    if [ -n "$web" ] && { [ "$own" = "$web" ] || [ "$grp" = "$web" ]; }; then
      ext_tighten 640 "$f"
    else
      ext_tighten 644 "$f"
      if [ -n "$web" ] && ext_may_destroy && chgrp "$web" -- "$f" 2>/dev/null; then ext_tighten 640 "$f"; fi
      [ -n "$(find "$f" -perm -0004 2>/dev/null)" ] && ext_todo "wordpress" "$f is world-readable (database password) - chgrp www-data and chmod 640 it"
    fi
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 6 -type f -name 'wp-config.php' -print0 2>/dev/null)
  return 0
}

# ---------------------------------------------------------------------
# EXT 26: sudo reads its drop-in folder, has a safe secure_path, tight file modes
# ---------------------------------------------------------------------
ext_sudo_extra() {
  local f dropin=/etc/sudoers.d/98-cpx-secure-path re_inc='^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers[.]d/?[[:space:]]*$'
  local sp='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin'
  local -a act=()
  command -v visudo >/dev/null 2>&1 && [ -f /etc/sudoers ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: sudo drop-ins, secure_path and file modes ---${N}"
  if [ -d /etc/sudoers.d ] && ! grep -Eq "$re_inc" /etc/sudoers; then
    ext_backup /etc/sudoers
    ext_append_line /etc/sudoers '#includedir /etc/sudoers.d'
    if visudo -c >/dev/null 2>&1; then
      ext_change "sudoers" "/etc/sudoers" "#includedir /etc/sudoers.d restored" "the hardening files in /etc/sudoers.d were being ignored"
    else
      ext_restore /etc/sudoers
      ext_fail "sudoers" "visudo rejected the restored #includedir line; /etc/sudoers restored"
    fi
  fi
  act=(/etc/sudoers)
  for f in /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    case "${f##*/}" in *.*|*~) continue ;; esac
    act+=("$f")
  done
  if ! grep -hsE '^[[:space:]]*Defaults[[:space:]]+([^#]*[[:space:],])?secure_path[[:space:]]*=' "${act[@]}" | grep -q . && grep -Eq "$re_inc" /etc/sudoers; then
    if printf 'Defaults secure_path="%s"\n' "$sp" > "$dropin" 2>/dev/null; then
      chown root:root "$dropin" 2>/dev/null
      chmod 440 "$dropin" 2>/dev/null
      if visudo -c >/dev/null 2>&1; then
        ext_change "sudoers" "$dropin" "secure_path set" "sudo runs programs from a fixed, root-owned PATH"
      else
        rm -f "$dropin"
        ext_fail "sudoers" "visudo rejected $dropin; removed"
      fi
    fi
  fi
  ext_tighten 440 /etc/sudoers root:root
  [ -d /etc/sudoers.d ] && ext_tighten 755 /etc/sudoers.d root:root
  for f in /etc/sudoers.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 440 "$f" root:root
  done
  return 0
}

# ---------------------------------------------------------------------
# EXT 27: polkit rules that hand out admin rights without a password
# ---------------------------------------------------------------------
# 0 = backdoor, 1 = harmless, 2 = needs a human look
ext_polkit_js_verdict() {
  local f="$1" g u cond=0 bad=0
  if grep -q 'polkit[.]Result[.]YES' "$f"; then
    while IFS= read -r g; do
      [ -n "$g" ] || continue
      cond=1
      case "$g" in sudo|admin|wheel|root) ;; *) bad=1 ;; esac
    done < <(grep -oE "isInGroup[[:space:]]*[(][[:space:]]*[\"'][^\"']+" "$f" 2>/dev/null | sed -E "s/.*[\"']//")
    while IFS= read -r u; do
      [ -n "$u" ] || continue
      cond=1
      ext_is_admin "$u" || bad=1
    done < <(grep -oE "subject[.]user[[:space:]]*===?[[:space:]]*[\"'][^\"']+" "$f" 2>/dev/null | sed -E "s/.*[\"']//")
    [ "$cond" -eq 0 ] && return 0
    [ "$bad" -eq 1 ] && return 0
  fi
  if grep -q 'addAdminRule' "$f"; then
    while IFS= read -r g; do
      case "$g" in
        unix-group:sudo|unix-group:admin|unix-group:wheel|unix-group:root|unix-user:root|unix-user:0) ;;
        unix-user:*) ext_is_admin "${g#unix-user:}" || return 0 ;;
        *) return 0 ;;
      esac
    done < <(grep -oE 'unix-(user|group|netgroup):[A-Za-z0-9_.*-]+' "$f" 2>/dev/null)
  fi
  grep -q 'polkit[.]Result[.]YES' "$f" && return 2
  return 1
}

ext_polkit() {
  local f tok ids bad n=0
  [ -d /etc/polkit-1 ] || [ -d /usr/share/polkit-1 ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: polkit (password-free admin rules) ---${N}"
  while IFS= read -r -d '' f <&3; do
    ext_pkg_owned "$f" && continue
    grep -Eiq '^[[:space:]]*Result(Any|Inactive|Active)[[:space:]]*=[[:space:]]*yes[[:space:]]*$' "$f" || continue
    n=$((n + 1))
    if grep -Eiq '^[[:space:]]*Identity[[:space:]]*=.*unix-(user|group|netgroup):[*]' "$f" || \
       grep -Eiq '^[[:space:]]*Action[[:space:]]*=.*([*]|policykit[.]exec|systemd1[.]manage|accounts[.]user-administration|packagekit[.]package-install)' "$f"; then
      if ext_may_destroy; then ext_quarantine "$f" "polkit rule granting admin actions without a password"
      else ext_todo "polkit" "$f grants admin actions without a password"; fi
    else
      if ext_may_destroy && ! ext_tool_required "${f##*/}"; then ext_quarantine "$f" "polkit rule that skips the password for some actions"
      else ext_todo "polkit" "$f lets some users skip the password for some actions - confirm the README allows it"; fi
    fi
  done 3< <(find /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority -xdev -type f -name '*.pkla' -print0 2>/dev/null)
  for f in /etc/polkit-1/localauthority.conf.d/*.conf; do
    [ -f "$f" ] || continue
    ext_pkg_owned "$f" && continue
    ids=$(grep -Ei '^[[:space:]]*AdminIdentities[[:space:]]*=' "$f" | tail -n 1 | cut -d= -f2-)
    [ -n "$ids" ] || continue
    bad=0
    for tok in ${ids//;/ }; do
      case "$tok" in
        unix-group:sudo|unix-group:admin|unix-group:wheel|unix-group:root|unix-user:root|unix-user:0) ;;
        unix-user:*) ext_is_admin "${tok#unix-user:}" || bad=1 ;;
        *) bad=1 ;;
      esac
    done
    [ "$bad" -eq 1 ] || continue
    n=$((n + 1))
    if ext_may_destroy; then ext_quarantine "$f" "polkit AdminIdentities includes non-admin users/groups ($ids)"
    else ext_todo "polkit" "$f makes non-admins polkit administrators: $ids"; fi
  done
  while IFS= read -r -d '' f <&3; do
    ext_pkg_owned "$f" && continue
    ext_polkit_js_verdict "$f"
    case $? in
      0)
        n=$((n + 1))
        if ext_may_destroy; then ext_quarantine "$f" "polkit rule returning YES (no password) or adding non-admin administrators"
        else ext_todo "polkit" "$f gives admin rights without a password"; fi ;;
      2)
        n=$((n + 1))
        if ext_may_destroy && ! ext_tool_required "${f##*/}"; then ext_quarantine "$f" "polkit rule that lets admins skip the password prompt"
        else ext_todo "polkit" "$f lets admins skip the polkit password prompt - review it"; fi ;;
    esac
  done 3< <(find /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /usr/local/share/polkit-1/rules.d -xdev -type f -name '*.rules' -print0 2>/dev/null)
  log "[EXT:polkit] custom polkit rules reviewed ($n finding(s))"
  return 0
}

# ---------------------------------------------------------------------
# EXT 28: ProFTPD and Pure-FTPd (vsftpd is handled by the core and ext_vsftpd)
# ---------------------------------------------------------------------
# ext_proftpd_fix FILE WANT NOANON INSERT
#   WANT   = "Key=Value|Key=Value" top-level directives to enforce (case-insensitive match)
#   NOANON = yes -> comment out every <Anonymous> block
#   INSERT = yes -> add missing directives after the first top-level directive
ext_proftpd_fix() {
  local f="$1" want="$2" noanon="$3" ins="$4" tmp
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk -v want="$want" -v noanon="$noanon" -v ins="$ins" '
    BEGIN {
      n = split(want, kv, "|")
      for (i = 1; i <= n; i++) {
        p = index(kv[i], "="); k = tolower(substr(kv[i], 1, p - 1))
        key[k] = substr(kv[i], 1, p - 1); val[k] = substr(kv[i], p + 1); order[i] = k
      }
    }
    function emit_missing(   i, k) {
      for (i = 1; i <= n; i++) { k = order[i]; if (!(k in done)) { print key[k] " " val[k]; done[k] = 1 } }
      inserted = 1
    }
    {
      line = $0; t = line; sub(/^[ \t]+/, "", t); lt = tolower(t)
      if (anon) { print "# CPX-disabled: " line; if (lt ~ /^<\/anonymous>/) anon = 0; next }
      if (t == "" || lt ~ /^#/) { print; next }
      if (noanon == "yes" && lt ~ /^<anonymous([ \t>]|$)/) { anon = 1; print "# CPX-disabled: " line; next }
      if (lt ~ /^<\//) { if (depth > 0) depth--; print; next }
      if (lt ~ /^</) { depth++; print; next }
      if (depth == 0) {
        split(lt, w, /[ \t]+/)
        if (w[1] in key) {
          if (!(w[1] in done)) { print key[w[1]] " " val[w[1]]; done[w[1]] = 1 }
          next
        }
        if (ins == "yes" && !inserted && w[1] != "include" && w[1] != "loadmodule") { print; emit_missing(); next }
      }
      print
    }
    END { if (ins == "yes" && !inserted) emit_missing() }
  ' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

ext_proftpd() {
  local f=/etc/proftpd/proftpd.conf cf noanon="yes" anonmsg=", anonymous FTP blocks disabled"
  local -a edited=()
  [ -f "$f" ] && command -v proftpd >/dev/null 2>&1 || return 0
  echo -e "\n${CPX_CYAN}--- EXT: ProFTPD ---${N}"
  case "${FTP_MODE:-local}" in anonymous|both) noanon="no" ;; esac
  [ "${FTP_ANON_WRITE:-no}" = "yes" ] && noanon="no"
  [ "$noanon" = "yes" ] || anonmsg=""
  ext_proftpd_fix "$f" "ServerIdent=off|DefaultRoot=~|RootLogin=off|MaxLoginAttempts=3" "$noanon" yes && edited+=("$f")
  for cf in /etc/proftpd/conf.d/*.conf; do
    [ -f "$cf" ] || continue
    ext_proftpd_fix "$cf" "ServerIdent=off|RootLogin=off" "$noanon" no && edited+=("$cf")
  done
  if [ "${#edited[@]}" -gt 0 ]; then
    if proftpd -t >/dev/null 2>&1; then
      for cf in "${edited[@]}"; do
        ext_change "ftp" "$cf" "ProFTPD hardened" "ServerIdent off, users jailed to home (DefaultRoot ~), no root login, 3 login attempts$anonmsg"
      done
      ext_restart_or_restore proftpd "${edited[@]}"
    else
      for cf in "${edited[@]}"; do ext_restore "$cf"; done
      ext_fail "ftp" "proftpd -t rejected the hardened configuration; restored"
    fi
  fi
  if ! grep -RqsiE '^[[:space:]]*TLSEngine[[:space:]]+on' /etc/proftpd 2>/dev/null && ext_may_destroy; then
    cf=/etc/proftpd/conf.d/cpx-tls.conf
    if [ -f /usr/lib/proftpd/mod_tls.so ] && grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/proftpd/conf[.]d/' "$f" && ext_self_cert; then
      {
        printf '<IfModule !mod_tls.c>\n  LoadModule mod_tls.c\n</IfModule>\n<IfModule mod_tls.c>\n  TLSEngine on\n  TLSProtocol TLSv1.2\n'
        printf '  TLSRSACertificateFile %s\n  TLSRSACertificateKeyFile %s\n  TLSVerifyClient off\n  TLSRequired off\n</IfModule>\n' "$CPX_CERT" "$CPX_KEY"
      } > "$cf"
      chmod 644 "$cf"
      if proftpd -t >/dev/null 2>&1; then
        ext_change "ftp" "$cf" "TLS switched on" "FTP passwords can travel encrypted"
        systemctl is-active --quiet proftpd 2>/dev/null && { systemctl restart proftpd >/dev/null 2>&1; systemctl is-active --quiet proftpd 2>/dev/null || { rm -f "$cf"; systemctl restart proftpd >/dev/null 2>&1; ext_fail "ftp" "proftpd did not start with TLS; removed $cf"; }; }
      else
        rm -f "$cf"
      fi
    fi
  fi
  grep -RqsiE '^[[:space:]]*TLSEngine[[:space:]]+on' /etc/proftpd 2>/dev/null || [ "${REQ_FTP:-no}" != "yes" ] || ext_todo "ftp" "ProFTPD has no TLS (TLSEngine on) - FTP passwords travel in clear text"
  return 0
}

ext_pureftpd() {
  local d=/etc/pure-ftpd/conf kv k v cur ch=0
  local -a files=()
  [ -d "$d" ] || return 0
  command -v pure-ftpd >/dev/null 2>&1 || command -v pure-ftpd-wrapper >/dev/null 2>&1 || [ -x /usr/sbin/pure-ftpd ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: Pure-FTPd ---${N}"
  for kv in NoAnonymous=yes ChrootEveryone=yes ProhibitDotFilesWrite=yes AnonymousCantUpload=yes; do
    k="${kv%%=*}"
    v="${kv#*=}"
    if [ "$k" = "NoAnonymous" ]; then
      case "${FTP_MODE:-local}" in anonymous|both) continue ;; esac
    fi
    [ "$k" = "AnonymousCantUpload" ] && [ "${FTP_ANON_WRITE:-no}" = "yes" ] && continue
    cur=""
    [ -f "$d/$k" ] && cur=$(tr -d '[:space:]' 2>/dev/null < "$d/$k")
    [ "${cur,,}" = "$v" ] && continue
    ext_backup "$d/$k"
    printf '%s\n' "$v" > "$d/$k" && chmod 644 "$d/$k" 2>/dev/null
    ext_change "ftp" "$d/$k" "set to $v" "Pure-FTPd hardening"
    files+=("$d/$k")
    ch=1
  done
  [ "$ch" -eq 1 ] && ext_restart_or_restore pure-ftpd "${files[@]}"
  return 0
}

ext_ftp_extra() {
  ext_proftpd
  ext_pureftpd
  return 0
}

# ---------------------------------------------------------------------
# EXT 29: desktop/screen sharing (GNOME remote desktop, Vino, media/file sharing)
# ---------------------------------------------------------------------
ext_dconf_local_profile() {
  local prof=/etc/dconf/profile/user base tmp
  mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks 2>/dev/null || return 1
  [ -f "$prof" ] && grep -qx 'system-db:local' "$prof" && return 0
  base="$prof"
  [ -f "$base" ] || base=/usr/share/dconf/profile/user
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  {
    echo 'user-db:user'
    [ -f "$base" ] && grep -vxE 'user-db:user|system-db:local' "$base" | grep -v '^[[:space:]]*$'
    echo 'system-db:local'
  } > "$tmp"
  [ -f "$prof" ] && ext_backup "$prof"
  cat "$tmp" > "$prof"
  rm -f "$tmp"
  chmod 644 "$prof" 2>/dev/null
  return 0
}

ext_remote_desktop() {
  local kf=/etc/dconf/db/local.d/98-cpx-sharing lk=/etc/dconf/db/local.d/locks/98-cpx-sharing f s tmp tmpl keepfiles=0
  [ "${REQ_REMOTE_ACCESS:-no}" = "yes" ] && return 0
  for s in vnc rdp vino vino-server gnome-remote-desktop remote-desktop remotedesktop screen-sharing desktop-sharing xrdp x11vnc; do
    ext_word_in "$s" "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}" && return 0
  done
  for s in file-sharing rygel gnome-user-share media-sharing dlna samba smb; do
    ext_word_in "$s" "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}" && keepfiles=1
  done
  echo -e "\n${CPX_CYAN}--- EXT: desktop/screen sharing ---${N}"
  ext_svc_off gnome-remote-desktop.service "GNOME remote desktop / remote login not required by README"
  if [ -e /usr/lib/systemd/user/gnome-remote-desktop.service ] || [ -e /lib/systemd/user/gnome-remote-desktop.service ]; then
    if [ "$(systemctl --global is-enabled gnome-remote-desktop.service 2>/dev/null)" = "enabled" ]; then
      systemctl --global disable gnome-remote-desktop.service >/dev/null 2>&1 && \
        ext_change "remote" "gnome-remote-desktop.service (user)" "disabled for every user" "screen sharing not required by README"
    fi
    while IFS= read -r -d '' f <&3; do
      rm -f -- "$f" && ext_change "remote" "$f" "removed" "per-user auto-start of GNOME remote desktop"
    done 3< <(find /home /root -xdev -maxdepth 7 -path '*/.config/systemd/user/*' -name 'gnome-remote-desktop*.service' -type l -print0 2>/dev/null)
  fi
  pkill -f '/gnome-remote-desktop-daemon' >/dev/null 2>&1 && ext_change "remote" "gnome-remote-desktop-daemon" "stopped" "running screen-sharing server"
  pkill -x vino-server >/dev/null 2>&1 && ext_change "remote" "vino-server" "stopped" "running VNC screen-sharing server"
  command -v dconf >/dev/null 2>&1 || return 0
  ls /usr/share/glib-2.0/schemas 2>/dev/null | grep -Eq '^org[.]gnome[.](Vino|desktop[.]remote-desktop|settings-daemon[.]plugins[.]sharing)' || return 0
  ext_dconf_local_profile || return 0
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 0
  tmpl=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmp"; return 0; }
  {
    printf '[org/gnome/desktop/remote-desktop/rdp]\nenable=false\nview-only=true\n\n'
    printf '[org/gnome/desktop/remote-desktop/vnc]\nenable=false\nview-only=true\n\n'
    printf '[org/gnome/Vino]\nprompt-enabled=true\nrequire-encryption=true\nview-only=true\nnotify-on-connect=true\n\n'
    printf '[org/gnome/settings-daemon/plugins/sharing/vino-server]\nenabled-connections=@as []\n\n'
    printf '[org/gnome/settings-daemon/plugins/sharing/gnome-remote-desktop]\nenabled-connections=@as []\n'
    if [ "$keepfiles" -eq 0 ]; then
      printf '\n[org/gnome/settings-daemon/plugins/sharing/gnome-user-share-webdav]\nenabled-connections=@as []\n'
      printf '\n[org/gnome/settings-daemon/plugins/sharing/rygel]\nenabled-connections=@as []\n'
    fi
  } > "$tmp"
  {
    printf '/org/gnome/desktop/remote-desktop/rdp/enable\n/org/gnome/desktop/remote-desktop/vnc/enable\n'
    printf '/org/gnome/Vino/prompt-enabled\n/org/gnome/Vino/require-encryption\n'
    printf '/org/gnome/settings-daemon/plugins/sharing/vino-server/enabled-connections\n'
    printf '/org/gnome/settings-daemon/plugins/sharing/gnome-remote-desktop/enabled-connections\n'
    if [ "$keepfiles" -eq 0 ]; then
      printf '/org/gnome/settings-daemon/plugins/sharing/gnome-user-share-webdav/enabled-connections\n'
      printf '/org/gnome/settings-daemon/plugins/sharing/rygel/enabled-connections\n'
    fi
  } > "$tmpl"
  if cmp -s "$tmp" "$kf" && cmp -s "$tmpl" "$lk"; then
    rm -f "$tmp" "$tmpl"
    return 0
  fi
  cat "$tmp" > "$kf"
  cat "$tmpl" > "$lk"
  rm -f "$tmp" "$tmpl"
  chmod 644 "$kf" "$lk" 2>/dev/null
  chmod 755 /etc/dconf /etc/dconf/profile /etc/dconf/db /etc/dconf/db/local.d /etc/dconf/db/local.d/locks 2>/dev/null
  if (umask 022; dconf update) >/dev/null 2>&1; then
    find /etc/dconf/db -maxdepth 1 -type f -exec chmod 644 {} + 2>/dev/null
    ext_change "remote" "$kf" "screen sharing off and locked" "GNOME RDP/VNC, Vino$([ "$keepfiles" -eq 0 ] && printf ', media and personal file sharing')"
  else
    ext_fail "remote" "dconf update failed - sharing keyfile written but not compiled"
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 30: LibreOffice macro security (system-wide, locked) and per-user settings
# ---------------------------------------------------------------------
ext_office_macros() {
  local d f h tmp n=0
  local -a dirs=()
  for d in /usr/lib/libreoffice/share/registry /usr/lib64/libreoffice/share/registry /opt/libreoffice*/share/registry; do
    [ -d "$d" ] && [ -e "$d/main.xcd" ] && dirs+=("$d")
  done
  [ "${#dirs[@]}" -gt 0 ] || return 0
  echo -e "\n${CPX_CYAN}--- EXT: LibreOffice macro security ---${N}"
  for d in "${dirs[@]}"; do
    f="$d/cpx-macro-security.xcd"
    [ -f "$f" ] && continue
    cat > "$f" <<'CPXXCD'
<?xml version="1.0" encoding="UTF-8"?>
<oor:data xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:oor="http://openoffice.org/2001/registry">
<dependency file="main"/>
<oor:component-data oor:name="Common" oor:package="org.openoffice.Office">
<node oor:name="Security">
<node oor:name="Scripting">
<prop oor:name="MacroSecurityLevel" oor:finalized="true">
<value>3</value>
</prop>
</node>
</node>
</oor:component-data>
</oor:data>
CPXXCD
    chmod 644 "$f" 2>/dev/null
    ext_change "office" "$f" "macro security Very High (locked for every user)" "only macros from trusted locations may run"
  done
  if pgrep -x soffice.bin >/dev/null 2>&1; then
    ext_todo "office" "LibreOffice was open - its per-user macro setting was not checked (the locked system setting still applies)"
    return 0
  fi
  while IFS= read -r h <&4; do
    for f in "$h"/.config/libreoffice/*/user/registrymodifications.xcu; do
      [ -f "$f" ] || continue
      grep -Eq 'oor:name="MacroSecurityLevel"[^>]*><value>[012]</value>' "$f" || continue
      tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
      sed -E 's#(oor:name="MacroSecurityLevel"[^>]*><value>)[012](</value>)#\13\2#g' "$f" > "$tmp"
      if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
        ext_backup "$f"
        cat "$tmp" > "$f" && n=$((n + 1))
      fi
      rm -f "$tmp"
    done
  done 4< <(ext_homes)
  [ "$n" -gt 0 ] && ext_change "office" "$n LibreOffice profile(s)" "macro security raised to Very High" "registrymodifications.xcu"
  return 0
}

# ---------------------------------------------------------------------
# EXT 31: /etc/security/pwhistory.conf (pam 1.5+) mirrors the history rule
# ---------------------------------------------------------------------
ext_pwhistory_conf() {
  local f=/etc/security/pwhistory.conf want="${PASSWORD_HISTORY:-5}" cur
  [ -f "$f" ] || return 0
  [[ "$want" =~ ^[0-9]+$ ]] && [ "$want" -ge 5 ] || want=5
  cur=$(awk -F= 'tolower($1) ~ /^[ \t]*remember[ \t]*$/ { v = $2; gsub(/[ \t]/, "", v) } END { print v }' "$f" 2>/dev/null)
  if ! [[ "$cur" =~ ^[0-9]+$ ]] || [ "$cur" -lt "$want" ]; then
    ext_conf_set "$f" remember "$want" " = " && ext_change "pam" "$f" "remember = $want" "the last $want passwords cannot be reused (was ${cur:-unset})"
  fi
  if ! grep -Eq '^[[:space:]]*enforce_for_root([[:space:]]|$)' "$f"; then
    ext_backup "$f"
    ext_append_line "$f" "enforce_for_root" && ext_change "pam" "$f" "enforce_for_root" "root follows the password history rule too"
  fi
  return 0
}

# ---------------------------------------------------------------------
# Read-back checks for EXT 25-31 (called from sec_ext_health)
# ---------------------------------------------------------------------
ext_health_extra3() {
  local out f
  local -a roots=() left=()
  mapfile -t roots < <(ext_webroots)
  if [ "${#roots[@]}" -gt 0 ]; then
    while IFS= read -r -d '' f; do
      ext_pkg_owned "$f" || left+=("$f")
    done < <(find -H "${roots[@]}" -xdev -maxdepth 12 -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.inc' -o -iname '*.jsp' -o -iname '*.jspx' \) -size -2048k -print0 2>/dev/null | xargs -0 -r grep -lZEi -- "$CPX_RE_WEBSHELL" 2>/dev/null)
    if [ "${#left[@]}" -eq 0 ]; then ext_hc "No web shells in the web roots" PASS
    else ext_hc "No web shells in the web roots" FAIL "${left[*]:0:3}"; fi
  fi
  if command -v visudo >/dev/null 2>&1 && [ -f /etc/sudoers ] && [ -d /etc/sudoers.d ]; then
    if grep -Eq '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers[.]d/?[[:space:]]*$' /etc/sudoers; then ext_hc "sudo reads /etc/sudoers.d" PASS
    else ext_hc "sudo reads /etc/sudoers.d" FAIL "#includedir line missing"; fi
    out=$(grep -rhsE '^[[:space:]]*Defaults([^#]*[[:space:],])?(visiblepw|setenv|pwfeedback)([[:space:],]|$)' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n 2 | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "No visiblepw/setenv/pwfeedback sudo defaults" PASS
    else ext_hc "No visiblepw/setenv/pwfeedback sudo defaults" FAIL "$out"; fi
  fi
  out=""
  while IFS= read -r -d '' f; do
    ext_pkg_owned "$f" && continue
    grep -Eiq '^[[:space:]]*Result(Any|Inactive|Active)[[:space:]]*=[[:space:]]*yes' "$f" && grep -Eiq '^[[:space:]]*Identity[[:space:]]*=.*unix-(user|group):[*]' "$f" && out="$out $f"
  done < <(find /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority -xdev -type f -name '*.pkla' -print0 2>/dev/null)
  if [ -d /etc/polkit-1 ]; then
    if [ -z "$out" ]; then ext_hc "No polkit rule gives everyone password-free admin" PASS
    else ext_hc "No polkit rule gives everyone password-free admin" FAIL "$out"; fi
  fi
  if [ -f /etc/proftpd/proftpd.conf ] && command -v proftpd >/dev/null 2>&1; then
    if grep -Eiq '^[[:space:]]*DefaultRoot[[:space:]]+~' /etc/proftpd/proftpd.conf; then ext_hc "ProFTPD jails users to their home (DefaultRoot ~)" PASS
    else ext_hc "ProFTPD jails users to their home (DefaultRoot ~)" FAIL "/etc/proftpd/proftpd.conf"; fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 32: old copies of configuration files (made by this script or by an earlier run) go to the
# backup folder: they are not configuration and may still contain the original problem
# ---------------------------------------------------------------------
ext_backup_sweep() {
  local f dest n=0
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  while IFS= read -r -d '' f <&3; do
    case "$f" in /etc/ld.so.preload.*) continue ;; esac
    dest="$CPX_BACKUP_DIR/ext-oldcopies$f"
    mkdir -p "${dest%/*}" 2>/dev/null || continue
    [ -e "$dest" ] && dest="$dest.$RANDOM"
    mv -f -- "$f" "$dest" 2>/dev/null && n=$((n + 1))
  done 3< <(find /etc /var/spool/cron /home /root /usr/share/lightdm /lib/systemd/system /usr/lib/systemd/system -xdev -maxdepth 6 -type f \
            \( -name '*.cpbak' -o -name '*.cp-ultimate.bak' -o -name '*.cp-tr2.bak' -o -name '*.clean.tmp' \) -print0 2>/dev/null)
  chmod 700 "$CPX_BACKUP_DIR/ext-oldcopies" 2>/dev/null
  [ "$n" -gt 0 ] && log "[EXT] moved $n old configuration copies to $CPX_BACKUP_DIR/ext-oldcopies"
  return 0
}

# Second group names on the GID of a privileged group (e.g. 'helpers' with GID 0) hand out its rights.
ext_dup_gids() {
  local p pgid g gid members f tmp
  local priv="root sudo admin wheel shadow disk docker lxd adm kmem"
  for p in $priv; do
    pgid=$(getent group "$p" | cut -d: -f3)
    [[ "$pgid" =~ ^[0-9]+$ ]] || continue
    while IFS=: read -r g _ gid members <&3; do
      [ "$gid" = "$pgid" ] && [ "$g" != "$p" ] || continue
      if ext_word_in "$g" "$priv" || [[ ";${GROUP_SPECS:-}" == *";$g:"* ]] || [[ ";${GROUP_SPECS:-}" == *"; $g:"* ]]; then
        ext_todo "groups" "Groups $p and $g share GID $pgid - give $g its own GID"
        continue
      fi
      # Only the extra name goes; groupmod/groupdel could change the real group or root's primary group.
      for f in /etc/group /etc/gshadow; do
        [ -f "$f" ] || continue
        ext_backup "$f"
        tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
        awk -F: -v g="$g" '$1 != g' "$f" > "$tmp" && [ -s "$tmp" ] && cat "$tmp" > "$f"
        rm -f "$tmp"
      done
      ext_change "groups" "$g" "duplicate group name removed" "it had GID $pgid ($p); members: ${members:-none}"
    done 3< /etc/group
  done
  return 0
}

# ---------------------------------------------------------------------
# EXT 33: pam_faillock written straight into common-auth (used when pam-auth-update left it out)
# ---------------------------------------------------------------------
ext_faillock_complete() {
  grep -Eq '^[[:space:]]*auth[[:space:]].*pam_faillock[.]so[[:space:]]+preauth' "$1" && \
  grep -Eq '^[[:space:]]*auth[[:space:]].*pam_faillock[.]so[[:space:]]+authfail' "$1" && \
  grep -Eq '^[[:space:]]*(auth[[:space:]].*pam_faillock[.]so[[:space:]]+authsucc|account[[:space:]].*pam_faillock[.]so)' "$1"
}

# Prints FILE with the three pam_faillock lines around the standard Debian layout
# (modules / requisite pam_deny / required pam_permit) and every jump count recomputed.
# Exit 3: the layout is not the standard one, nothing usable was printed.
ext_faillock_rewrite() {
  awk '
    function isauth(s) { return s ~ /^[ \t]*-?auth[ \t]/ }
    function newpos(t,   j) {          # position of old auth line t (or of the next kept one)
      for (j = t; j <= m; j++) if (j in pos) return pos[j]
      return total + 1
    }
    function fixjumps(s, i,   out, k, num, t) {
      out = ""
      while (match(s, /=[0-9]+/)) {
        num = substr(s, RSTART + 1, RLENGTH - 1) + 0
        t = i + num + 1
        k = (num > 0) ? newpos(t) - pos[i] - 1 : 0
        out = out substr(s, 1, RSTART) k
        s = substr(s, RSTART + RLENGTH)
      }
      return out s
    }
    { L[NR] = $0 }
    /^[ \t]*@include/ || /^[ \t]*-?auth[ \t]+(include|substack)[ \t]/ || /\\$/ { odd = 1 }
    isauth($0) { m++; at[m] = NR; no[NR] = m }
    END {
      if (odd || m < 2) exit 3
      for (i = 1; i <= m; i++) {
        s = L[at[i]]
        if (s ~ /pam_faillock[.]so/) { drop[i] = 1; continue }
        if (!deny && s ~ /^[ \t]*auth[ \t]+sufficient[ \t]/) exit 3   # would skip the counter reset
        if (!deny && s ~ /pam_deny[.]so/ && s ~ /^[ \t]*auth[ \t]+(requisite|required)[ \t]/) deny = i
        else if (deny && !permit && s ~ /pam_permit[.]so/ && s ~ /^[ \t]*auth[ \t]+required[ \t]/) permit = i
      }
      if (!deny || !permit) exit 3
      n = 1                                       # 1 = preauth
      for (i = 1; i <= m; i++) {
        if (i in drop) continue
        if (i == deny) n++                        # authfail sits right before pam_deny
        pos[i] = ++n
        if (i == permit) n++                      # authsucc sits right after pam_permit
      }
      total = n
      first = 1
      for (r = 1; r <= NR; r++) {
        if (!(r in no)) { print L[r]; continue }
        i = no[r]
        if (i in drop) continue
        if (first) { print "auth\trequisite\t\t\tpam_faillock.so preauth"; first = 0 }
        if (i == deny) print "auth\t[default=die]\t\t\tpam_faillock.so authfail"
        s = L[r]
        if (match(s, /\[[^]]*\]/)) {
          b = RSTART; e = RSTART + RLENGTH          # fixjumps uses match() too
          s = substr(s, 1, b - 1) fixjumps(substr(s, b, e - b), i) substr(s, e)
        }
        print s
        if (i == permit) print "auth\trequired\t\t\tpam_faillock.so authsucc"
      }
    }' "$1"
}

ext_faillock_direct() {
  local fa="$1" tmp c=/etc/security/faillock.conf
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  if ! ext_faillock_rewrite "$fa" > "$tmp" || ! ext_faillock_complete "$tmp" || ! grep -Eq '^[[:space:]]*auth[[:space:]].*pam_deny[.]so' "$tmp"; then
    rm -f "$tmp"
    ext_todo "pam" "Account lockout is not configured and /etc/pam.d/common-auth has an unusual layout - add pam_faillock by hand"
    return 0
  fi
  ext_backup "$fa"
  cat "$tmp" > "$fa"
  rm -f "$tmp"
  [ -d /etc/security ] && [ ! -f "$c" ] && : > "$c"
  if [ -f "$c" ]; then
    ext_backup "$c"
    ext_conf_set "$c" deny "${FAILLOCK_DENY:-5}"
    ext_conf_set "$c" fail_interval "${FAILLOCK_INTERVAL:-900}"
    ext_conf_set "$c" unlock_time "${FAILLOCK_UNLOCK:-900}"
  fi
  ext_change "pam" "$fa" "account lockout enabled with pam_faillock" "deny=${FAILLOCK_DENY:-5} unlock_time=${FAILLOCK_UNLOCK:-900}s"
  return 0
}

# ---------------------------------------------------------------------
# EXT 34: access lists and limits (cron.allow, at.allow, core dumps, X server)
# ---------------------------------------------------------------------
ext_allow_user_bad() {
  local u="${1//[[:space:]]/}"
  case "$u" in ""|"#"*|root) return 1 ;; esac
  ext_is_authorized "$u" && return 1
  ext_known_service_account "$u" && return 1
  return 0
}

ext_limits_core_bad() {
  local re='^[[:space:]]*[^#[:space:]]+[[:space:]]+(soft|hard|-)[[:space:]]+core[[:space:]]+([^[:space:]#]+)'
  [[ "$1" =~ $re ]] && [ "${BASH_REMATCH[2]}" != "0" ]
}

ext_access_files() {
  local f
  for f in /etc/cron.allow /etc/at.allow; do
    [ -f "$f" ] && ext_filter_lines "$f" "accounts" ext_allow_user_bad
  done
  for f in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
    [ -f "$f" ] && ext_comment_lines "$f" "kernel" ext_limits_core_bad
  done
  f=/etc/X11/Xwrapper.config
  if [ -f "$f" ] && [ "${REQ_REMOTE_ACCESS:-no}" != "yes" ] && grep -Eq '^[[:space:]]*allowed_users[[:space:]]*=[[:space:]]*anybody' "$f"; then
    ext_kv "$f" allowed_users console "=" display
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 35: commands hidden in modprobe and display-manager settings
# ---------------------------------------------------------------------
CPX_BADCMDS=()

# True when any part of a command line (a; b && c) is malicious.
ext_any_cmd_malicious() {
  local rest="$1"
  ext_cmd_is_malicious "$rest" && return 0
  rest="${rest//&&/;}"
  rest="${rest//||/;}"
  while [[ "$rest" == *';'* ]]; do
    ext_cmd_is_malicious "${rest%%;*}" && return 0
    rest="${rest#*;}"
  done
  ext_cmd_is_malicious "$rest"
}

ext_quarantine_badcmds() {
  local c rest
  for c in "${CPX_BADCMDS[@]}"; do
    rest="${c//&&/;}"
    rest="${rest//||/;};"
    while [[ "$rest" == *';'* ]]; do
      [ -n "${rest%%;*}" ] && ext_quarantine_cmd_exe "${rest%%;*}" "$1"
      rest="${rest#*;}"
    done
  done
  CPX_BADCMDS=()
  return 0
}

ext_modprobe_line_bad() {
  local kw mod cmd
  read -r kw mod cmd <<< "$1"
  case "$kw" in install|remove) ;; *) return 1 ;; esac
  [ -n "$cmd" ] || return 1
  case "$cmd" in
    /home/*|/root/*) ;;
    *) ext_any_cmd_malicious "$cmd" || return 1 ;;
  esac
  CPX_BADCMDS+=("$cmd")
  return 0
}

ext_modprobe() {
  local f
  CPX_BADCMDS=()
  for f in /etc/modprobe.d/*.conf /etc/modprobe.conf /lib/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "kernel" ext_modprobe_line_bad
  done
  ext_quarantine_badcmds "command run when a kernel module loads"
}

ext_dm_line_bad() {
  local k v
  [[ "$1" == *=* ]] || return 1
  k="${1%%=*}"
  k="${k//[[:space:]]/}"
  v=$(trim_ws "${1#*=}")
  [ -n "$v" ] || return 1
  case "${k,,}" in
    greeter-setup-script|session-setup-script|session-cleanup-script|display-setup-script|display-stopped-script|greeter-wrapper|session-wrapper|guest-wrapper|xserver-command)
      ext_any_cmd_malicious "$v" || return 1
      CPX_BADCMDS+=("$v")
      return 0 ;;
  esac
  return 1
}

ext_gdm_line_bad() {
  local k v
  [[ "$1" == *=* ]] || return 1
  k="${1%%=*}"
  k="${k//[[:space:]]/}"
  v=$(trim_ws "${1#*=}")
  case "${k,,}" in
    automaticlogin|timedlogin) [ -n "$v" ] && return 0 ;;
    allowroot|allowremoteroot|allowremoteautologin) case "${v,,}" in true|yes|1) return 0 ;; esac ;;
  esac
  return 1
}

ext_display_hooks() {
  local f
  CPX_BADCMDS=()
  for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /etc/xdg/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "display" ext_dm_line_bad
  done
  for f in /etc/gdm3/custom.conf /etc/gdm3/daemon.conf /etc/gdm/custom.conf; do
    [ -f "$f" ] && ext_comment_lines "$f" "display" ext_gdm_line_bad
  done
  ext_quarantine_badcmds "command run by the login screen"
  ext_scan_script_dir "display" /etc/gdm3/Init /etc/gdm3/PostLogin /etc/gdm3/PreSession /etc/gdm3/PostSession
  return 0
}

# ---------------------------------------------------------------------
# EXT 36: Apache running as root, open Squid proxy, UFW rule files
# ---------------------------------------------------------------------
ext_apache_runuser() {
  local f
  local -a ed=()
  getent passwd www-data >/dev/null 2>&1 || return 0
  f=/etc/apache2/envvars
  if [ -f "$f" ] && grep -Eq "^[[:space:]]*(export[[:space:]]+)?APACHE_RUN_(USER|GROUP)=[\"']?(root|#0)[\"']?[[:space:]]*$" "$f"; then
    ext_backup "$f"
    sed -i -E "s/^([[:space:]]*(export[[:space:]]+)?APACHE_RUN_(USER|GROUP)=)[\"']?(root|#0)[\"']?[[:space:]]*$/\1www-data/" "$f"
    ext_change "apache" "$f" "web server no longer runs as root" "APACHE_RUN_USER/GROUP=www-data"
    ed+=("$f")
  fi
  f=/etc/apache2/apache2.conf
  if [ -f "$f" ] && grep -Eiq '^[[:space:]]*(User|Group)[[:space:]]+(root|#0)[[:space:]]*$' "$f"; then
    ext_backup "$f"
    sed -i -E 's/^([[:space:]]*(User|Group)[[:space:]]+)(root|#0)[[:space:]]*$/\1www-data/I' "$f"
    ext_change "apache" "$f" "web server no longer runs as root" "User/Group www-data"
    ed+=("$f")
  fi
  [ "${#ed[@]}" -gt 0 ] && ext_restart_or_restore apache2 "${ed[@]}"
  return 0
}

ext_squid() {
  local f tmp bin
  for f in /etc/squid/squid.conf /etc/squid3/squid.conf; do
    [ -f "$f" ] || continue
    grep -Eq '^[[:space:]]*http_access[[:space:]]+allow[[:space:]]+all([[:space:]]|$)' "$f" || continue
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    awk '
      { L[NR] = $0 }
      /^[ \t]*acl[ \t]+localnet[ \t]/ { net = 1 }
      /^[ \t]*http_access[ \t]+allow[ \t]+localhost([ \t]|$)/ { lo = 1 }
      /^[ \t]*http_access[ \t]+allow[ \t]+localnet([ \t]|$)/ { ln = 1 }
      /^[ \t]*http_access[ \t]+deny[ \t]+all([ \t]|$)/ { last = 1 }
      END {
        for (i = 1; i <= NR; i++) {
          if (L[i] ~ /^[ \t]*http_access[ \t]+allow[ \t]+all([ \t]|$)/) {
            print "# CPX-disabled: " L[i]
            if (!done) {
              if (!lo) print "http_access allow localhost"
              if (net && !ln) print "http_access allow localnet"
              if (!last) print "http_access deny all"
              done = 1
            }
            continue
          }
          print L[i]
        }
      }' "$f" > "$tmp"
    ext_backup "$f"
    cat "$tmp" > "$f"
    rm -f "$tmp"
    bin=$(command -v squid 2>/dev/null || command -v squid3 2>/dev/null)
    if [ -n "$bin" ] && ! "$bin" -k parse >/dev/null 2>&1; then
      ext_restore "$f"
      ext_fail "proxy" "Squid rejected the restricted $f; restored"
      ext_todo "proxy" "Squid allows every client (http_access allow all) - restrict it"
    else
      ext_change "proxy" "$f" "open proxy closed" "http_access allow all -> localhost and the defined local networks only"
      ext_restart_or_restore squid "$f"
    fi
  done
  return 0
}

# Rules in the UFW rule files that let everything (or a backdoor port) in without showing in 'ufw status'.
ext_ufw_rule_bad() {
  local l="$1" i proto="" port=""
  local re='^-[AI][[:space:]]+ufw6?-(before|after|user)-(input|forward)([[:space:]]+[0-9]+)?[[:space:]]+(.*)-j[[:space:]]+ACCEPT[[:space:]]*$'
  local -a w=()
  l="${l#"${l%%[![:space:]]*}"}"
  [[ "$l" =~ $re ]] || return 1
  read -ra w <<< "${BASH_REMATCH[4]}"
  for ((i = 0; i < ${#w[@]}; i++)); do
    case "${w[$i]}" in
      -p|--protocol) i=$((i + 1)); proto="${w[$i]:-}" ;;
      -s|-d|--source|--destination)
        i=$((i + 1))
        case "${w[$i]:-}" in 0.0.0.0/0|::/0|any) ;; *) return 1 ;; esac ;;
      -m) i=$((i + 1)); case "${w[$i]:-}" in tcp|udp) ;; *) return 1 ;; esac ;;
      --dport) i=$((i + 1)); port="${w[$i]:-}" ;;
      *) return 1 ;;
    esac
  done
  case "$proto" in ""|tcp|udp|all) ;; *) return 1 ;; esac
  if [ -n "$port" ]; then
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    ext_ufw_port_bad "$port" "${proto:-tcp}"
    return $?
  fi
  return 0
}

ext_ufw_rule_files() {
  local f
  local -a ed=()
  for f in /etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/after.rules /etc/ufw/after6.rules; do
    [ -f "$f" ] && ext_comment_lines "$f" "firewall" ext_ufw_rule_bad && ed+=("$f")
  done
  [ "${#ed[@]}" -gt 0 ] || return 0
  if ! ufw reload >/dev/null 2>&1; then
    for f in "${ed[@]}"; do ext_restore "$f"; done
    ufw reload >/dev/null 2>&1
    ext_fail "firewall" "ufw could not load the cleaned rule files; restored ${ed[*]}"
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 37: programs and scripts in temporary folders, hacking-tool downloads, password lists
# ---------------------------------------------------------------------
ext_temp_files() {
  local f b why self magic
  self=$(readlink -f -- "$0" 2>/dev/null)
  while IFS= read -r -d '' f <&3; do
    [ "$f" = "$self" ] && continue
    case "$f" in
      */systemd-private-*|*/snap-private-tmp/*|*/snap.*|*/.X*-unix/*|*/.X*-lock|*/.ICE-unix/*|*/.font-unix/*|*/vmware*|*/VMware*|*/VBox*|*/.mount_*|*/hsperfdata*) continue ;;
      */cpx.??????|*/cp-lf.??????|*/tmp.??????????|*/tmp.??????????/*|*/apt.conf*|*/apt-dpkg-install*|*/apt-key*|*/apt.sig*|*/apt.data*|*/dpkg.*) continue ;;
    esac
    b="${f##*/}"
    why=""
    magic=""
    IFS= read -r -n 4 magic < "$f" 2>/dev/null
    if ext_name_in "$b" "$CPX_TOOL_NAMES"; then why="hacking tool in a temporary folder"
    elif [ "$magic" = $'\x7fELF' ] && [ -n "$(find "$f" -perm /111 2>/dev/null)" ]; then why="program in a temporary folder"
    elif ext_file_has_backdoor "$f"; then why="backdoor script in a temporary folder"
    fi
    [ -n "$why" ] || continue
    if ext_may_destroy; then ext_quarantine "$f" "$why"; else ext_todo "persistence" "$f: $why"; fi
  done 3< <(find /tmp /var/tmp /dev/shm -xdev -maxdepth 5 -type f -size -65536k -print0 2>/dev/null)
  return 0
}

CPX_RE_TOOLARCHIVE='^(john|hydra|thc-hydra|nmap|zenmap|masscan|aircrack|hashcat|metasploit|sqlmap|nikto|ophcrack|wireshark|ettercap|bettercap|burp|burpsuite|cain|mimi[k]atz|responder|xmrig|netcat|ncat|l0phtcrack|maltego|beef|wpscan|gobuster|dirb|kismet|reaver|fcrackzip|rainbowcrack|slowloris|hping3?|crackmapexec|exploitdb|routersploit|tor-browser|torbrowser|minecraft|tlauncher)([-_. 0-9][-_. 0-9a-z]*)?[.](tar[.]gz|tgz|tar[.]xz|txz|tar[.]bz2|tbz2|tar|zip|7z|rar|deb|rpm|run|bin|appimage|exe|msi|jar)$'

ext_tool_required() {
  local w b="${1,,}"
  for w in ${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}; do
    [ "${#w}" -ge 3 ] && [[ "$b" == *"${w,,}"* ]] && return 0
  done
  return 1
}

ext_tool_archives() {
  local f b
  local -a dirs=()
  mapfile -t dirs < <(ext_homes)
  while IFS= read -r -d '' f <&3; do
    b="${f##*/}"
    [[ "${b,,}" =~ $CPX_RE_TOOLARCHIVE ]] || continue
    ext_tool_required "$b" && continue
    ext_pkg_owned "$f" && continue
    if ext_may_destroy; then ext_quarantine "$f" "downloaded hacking tool or game"
    else ext_todo "packages" "Downloaded hacking tool or game: $f"; fi
  done 3< <(find "${dirs[@]}" /opt /srv /usr/local /usr/games /usr/share /var/www -xdev -maxdepth 6 \( -path /usr/share/doc -o -path /usr/share/man -o -path /usr/share/icons -o -path /usr/share/locale \) -prune -o -type f \
            \( -iname '*.gz' -o -iname '*.tgz' -o -iname '*.xz' -o -iname '*.txz' -o -iname '*.bz2' -o -iname '*.tbz2' -o -iname '*.tar' -o -iname '*.zip' -o -iname '*.7z' \
               -o -iname '*.rar' -o -iname '*.deb' -o -iname '*.rpm' -o -iname '*.run' -o -iname '*.bin' -o -iname '*.appimage' -o -iname '*.exe' -o -iname '*.msi' -o -iname '*.jar' \) \
            ! -path '*/.cache/*' ! -path '*/snap/*' -print0 2>/dev/null)
  return 0
}

ext_secret_files() {
  local f b hits seen=" " old="$CPX_BACKUP_DIR/passwd"
  local -a dirs=()
  local re_hash='^[a-z_][a-z0-9_.-]*:[$](1|2[aby]?|5|6|y|7|gy)[$][^:]+:[0-9]*:'
  mapfile -t dirs < <(ext_homes)
  [ -r "$old" ] || old=/etc/passwd
  # Copies of the shadow file: anyone who can read them can crack the passwords offline.
  while IFS= read -r -d '' f <&3; do
    case "$f" in /etc/shadow|/etc/shadow-|/etc/gshadow|/etc/gshadow-|/root/cp-*|*/.cache/*|*/snap/*) continue ;; esac
    seen="$seen$f "
    if ext_may_destroy; then ext_quarantine "$f" "copy of the password hashes"; else ext_todo "accounts" "$f contains password hashes"; fi
  done 3< <(find "${dirs[@]}" /etc /opt /srv /var/www /usr/local /tmp /var/tmp -xdev -maxdepth 6 -type f -size -1024k -print0 2>/dev/null | xargs -0 -r grep -lZsE -- "$re_hash" 2>/dev/null)
  # Plain-text password lists: at least two lines that start with or contain a local account and more text.
  while IFS= read -r -d '' f <&3; do
    case "$f" in /root/cp-*|*/.cache/*|*/.config/*|*/.mozilla/*|*/.local/*|*/snap/*|*/node_modules/*) continue ;; esac
    case "$seen" in *" $f "*) continue ;; esac
    grep -Iq . -- "$f" 2>/dev/null || continue
    hits=$(awk '
      FNR == 1 { file++ }
      file <= 2 { split($0, a, ":"); if ((a[3] >= 1000 && a[3] < 65534) || a[1] == "root") n[tolower(a[1])] = 1; next }
      { m = split(tolower($0), w, /[ \t,;:|=]+/); for (i = 1; i < m; i++) if ((w[i] in n) && w[i + 1] != "") { c++; break } }
      END { print c + 0 }' /etc/passwd "$old" "$f" 2>/dev/null)
    ext_pkg_owned "$f" && continue
    b="${f##*/}"
    if ext_may_destroy && { [ "${hits:-0}" -ge 1 ] || [[ "${b,,}" == *passw* ]] || [[ "${b,,}" == *credential* ]]; }; then
      ext_quarantine "$f" "plain-text password list (${hits:-0} accounts)"
    else
      ext_todo "accounts" "$f may contain plain-text passwords - delete it if it does"
    fi
  done 3< <(find "${dirs[@]}" /opt /srv /var/www /usr/local/share /tmp /var/tmp -xdev -maxdepth 5 -type f -size +0 -size -128k \
            \( -iname '*passw*' -o -iname '*passwd*' -o -iname '*credential*' -o -iname '*logins*' -o -iname '*userlist*' \) \
            \( -iname '*.txt' -o -iname '*.csv' -o -iname '*.log' -o -iname '*.md' -o -iname '*.lst' -o -iname '*.list' -o -iname '*.bak' -o -iname '*.old' -o ! -name '*.*' \) -print0 2>/dev/null)
  return 0
}

# ---------------------------------------------------------------------
# EXT 38: APT - security/updates suites that were removed, packages excluded from updates
# ---------------------------------------------------------------------
# Prints "suite uri" for every enabled binary source.
ext_apt_active() {
  local f
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] || continue
    awk '$1 == "deb" { i = 2; if ($2 ~ /^\[/) { while (i <= NF && $i !~ /\]$/) i++; i++ } print $(i + 1), $i }' "$f"
  done
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    awk '
      function emit(   n, i, a, u) {
        if (on && ty ~ /(^|[ \t])deb([ \t]|$)/) {
          n = split(ur, u, /[ \t]+/)
          for (i = 1; i <= n; i++) if (u[i] != "") { ur = u[i]; break }
          n = split(su, a, /[ \t]+/)
          for (i = 1; i <= n; i++) if (a[i] != "") print a[i], ur
        }
        on = 1; ty = "deb"; su = ""; ur = ""
      }
      BEGIN { on = 1; ty = "deb" }
      /^[ \t]*$/ { emit(); next }
      /^#/ { next }
      { l = tolower($0) }
      l ~ /^enabled:/ { if (l ~ /(no|false|0)[ \t]*$/) on = 0; next }
      l ~ /^types:/ { ty = substr($0, 7); next }
      l ~ /^suites:/ { su = substr($0, 8); next }
      l ~ /^uris:/ { ur = substr($0, 6); next }
      END { emit() }' "$f"
  done
}

ext_apt_have() {
  # ext_apt_have SUITE "active list": an official archive (or mirror of it) serves SUITE.
  local s u part=""
  [[ "$1" == *-* ]] && part="-${1#*-}"
  while read -r s u; do
    case "$s" in "$1"|"stable$part"|"oldstable$part") ;; *) continue ;; esac
    ext_official_source "$u" "$1" && return 0
  done <<< "$2"
  return 1
}

# Remove the comment sign from official lines of SUITE; returns 0 when a line was re-enabled.
ext_apt_uncomment() {
  local want="$1" f tmp line lc url suite host n=0 i
  local -a w=()
  local re='^[[:space:]]*#[#[:space:]]*(CPX-disabled:[[:space:]]*)?(deb[[:space:]].*)$'
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    [ -f "$f" ] && [ ! -L "$f" ] && grep -Fq -- "$want" "$f" || continue
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    i=0
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      if [[ "$line" =~ $re ]] && [ -z "${BASH_REMATCH[1]}" ]; then
        lc="${BASH_REMATCH[2]}"
        read -ra w <<< "$(printf '%s' "$lc" | sed -E 's/^deb[[:space:]]+([[][^]]*[]][[:space:]]*)?//')"
        url="${w[0]:-}"; suite="${w[1]:-}"
        host=$(ext_url_host "$url")
        case "${host,,}" in
          *.ubuntu.com|*.debian.org)
            if [ "$suite" = "$want" ]; then
              case "${w[2]:-}" in main|restricted|universe|multiverse|contrib|non-free|non-free-firmware) line="$lc"; i=1; n=1 ;; esac
            fi ;;
        esac
      fi
      printf '%s\n' "$line" >> "$tmp"
    done 3< "$f"
    if [ "$i" -eq 1 ]; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      ext_change "apt" "$f" "re-enabled update source" "$want"
    fi
    rm -f "$tmp"
  done
  [ "$n" -gt 0 ] && return 0
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    awk -v want="$want" '
      function emit(   i, hit, off, ofi) {
        for (i = 1; i <= k; i++) {
          l = tolower(B[i])
          if (l ~ /^suites:/ && index(" " substr(l, 8) " ", " " want " ") > 0) hit = 1
          if (l ~ /^uris:.*(ubuntu[.]com|debian[.]org)/) ofi = 1
          if (l ~ /^enabled:[ \t]*(no|false|0)[ \t]*$/) off = i
        }
        for (i = 1; i <= k; i++) { if (hit && ofi && i == off) { done = 1; continue } print B[i] }
        k = 0
      }
      /^[ \t]*$/ { emit(); print; next }
      { B[++k] = $0 }
      END { emit(); exit !done }' "$f" > "$tmp" && {
        ext_backup "$f"
        cat "$tmp" > "$f"
        ext_change "apt" "$f" "re-enabled update source" "$want"
        n=1
      }
    rm -f "$tmp"
  done
  [ "$n" -gt 0 ]
}

ext_apt_suites() {
  local fam="" cn="" sfx want active uri comp key sig arch f=/etc/apt/sources.list.d/cpx-official.list added=""
  command -v apt-cache >/dev/null 2>&1 || return 0
  read -r fam cn <<< "$( . /etc/os-release >/dev/null 2>&1
    if [ -n "${UBUNTU_CODENAME:-}" ]; then echo "ubuntu $UBUNTU_CODENAME"
    elif [ "${ID:-}" = "ubuntu" ]; then echo "ubuntu ${VERSION_CODENAME:-}"
    elif [ -n "${DEBIAN_CODENAME:-}" ]; then echo "debian $DEBIAN_CODENAME"
    elif [ "${ID:-}" = "debian" ]; then echo "debian ${VERSION_CODENAME:-}"
    fi )"
  # Only releases whose suites are still on the normal archive servers.
  case "$fam $cn" in
    "ubuntu bionic"|"ubuntu focal"|"ubuntu jammy"|"ubuntu noble"|"ubuntu resolute"|"debian bullseye"|"debian bookworm"|"debian trixie") ;;
    *) return 0 ;;
  esac
  for sfx in "" -updates -security; do
    want="$cn$sfx"
    active=$(ext_apt_active)
    ext_apt_have "$want" "$active" && continue
    ext_apt_uncomment "$want" && { active=$(ext_apt_active); ext_apt_have "$want" "$active" && continue; }
    arch=$(dpkg --print-architecture 2>/dev/null)
    if [ "$fam" = "ubuntu" ]; then
      key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
      comp="main restricted universe multiverse"
      uri="http://archive.ubuntu.com/ubuntu"
      [ "$sfx" = "-security" ] && uri="http://security.ubuntu.com/ubuntu"
      case "$arch" in amd64|i386) ;; *) uri="http://ports.ubuntu.com/ubuntu-ports" ;; esac
    else
      key=/usr/share/keyrings/debian-archive-keyring.gpg
      comp="main contrib non-free"
      [ "$cn" != "bullseye" ] && comp="$comp non-free-firmware"
      uri="http://deb.debian.org/debian"
      [ "$sfx" = "-security" ] && uri="http://deb.debian.org/debian-security"
    fi
    sig=""
    [ -f "$key" ] && sig="[signed-by=$key] "
    [ -n "$added" ] || { ext_backup "$f"; printf '# Official update sources that were missing on this system (added by the CyberPatriot script)\n' > "$f" 2>/dev/null || return 0; }
    printf 'deb %s%s %s %s\n' "$sig" "$uri" "$want" "$comp" >> "$f"
    added="$added $want"
  done
  [ -n "$added" ] || return 0
  chmod 644 "$f"
  if apt-cache policy >/dev/null 2>&1; then
    ext_change "apt" "$f" "added missing update sources" "${added# }"
  else
    rm -f "$f"
    ext_restore "$f" || true
    ext_todo "apt" "The update sources${added} are missing - enable them in Software & Updates"
  fi
  return 0
}

ext_unattended_blacklist() {
  local f tmp
  for f in /etc/apt/apt.conf.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.dpkg-*|*.ucf-*|*~|*.save|*.bak|*.cpx*) continue ;; esac
    grep -q 'Unattended-Upgrade::Package-Blacklist' "$f" 2>/dev/null || continue
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    awk '
      function act(s) { sub(/^[ \t]+/, "", s); return (s != "" && substr(s, 1, 2) != "//" && substr(s, 1, 1) != "#") }
      !act($0) { print; next }
      /Unattended-Upgrade::Package-Blacklist::/ { print "// CPX-disabled: " $0; next }
      /Unattended-Upgrade::Package-Blacklist/ {
        l = $0
        if (l ~ /[{].*[}]/) { if (l ~ /[{].*".*[}]/) sub(/[{].*[}]/, "{ }", l) }
        else inb = 1
        print l
        next
      }
      inb && /[}]/ { inb = 0; if ($0 ~ /"/) print "};"; else print; next }
      inb && /"/ { print "// CPX-disabled: " $0; next }
      { print }' "$f" > "$tmp"
    if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      if command -v apt-config >/dev/null 2>&1 && ! apt-config dump >/dev/null 2>&1; then
        ext_restore "$f"
        ext_fail "apt" "$f was invalid after clearing the update blacklist; restored"
      else
        ext_change "apt" "$f" "update blacklist cleared" "listed packages never received automatic security updates"
      fi
    fi
    rm -f "$tmp"
  done
  return 0
}

# ---------------------------------------------------------------------
# EXT 39: logging that was switched off
# ---------------------------------------------------------------------
ext_journald_line_bad() {
  local lc="${1,,}" k v
  lc="${lc//[[:space:]]/}"
  case "$lc" in ""|"#"*|";"*|"["*) return 1 ;; esac
  k="${lc%%=*}"
  v="${lc#*=}"
  case "$k" in
    storage) case "$v" in none|volatile) return 0 ;; esac ;;
    maxlevelstore|maxlevelsyslog) case "$v" in emerg|alert|crit|err|0|1|2|3) return 0 ;; esac ;;
    forwardtosyslog) case "$v" in no|false|0|off) command -v rsyslogd >/dev/null 2>&1 && return 0 ;; esac ;;
  esac
  return 1
}

ext_logging() {
  local f t u h created="" ed_ok
  local -a files=() ed=()
  echo -e "\n${CPX_CYAN}--- EXT: system logs ---${N}"
  for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
    [ -f "$f" ] && ext_comment_lines "$f" "logging" ext_journald_line_bad
  done

  # Log files replaced by links to /dev/null (or into a temporary folder).
  for f in /var/log/auth.log /var/log/syslog /var/log/messages /var/log/kern.log /var/log/ufw.log /var/log/dpkg.log /var/log/sudo.log /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/audit/audit.log; do
    [ -L "$f" ] || continue
    t=$(readlink -f -- "$f" 2>/dev/null)
    case "$t" in /dev/null|/tmp/*|/var/tmp/*|/dev/shm/*|"") ;; *) continue ;; esac
    rm -f -- "$f"
    : > "$f"
    case "$f" in
      */wtmp|*/lastlog) chown root:utmp "$f" 2>/dev/null; chmod 664 "$f" ;;
      */btmp) chown root:utmp "$f" 2>/dev/null; chmod 660 "$f" ;;
      */audit.log|*/sudo.log) chown root:root "$f" 2>/dev/null; chmod 600 "$f" ;;
      *) if getent passwd syslog >/dev/null 2>&1; then chown syslog:adm "$f" 2>/dev/null; else chown root:adm "$f" 2>/dev/null; fi; chmod 640 "$f" ;;
    esac
    ext_change "logging" "$f" "real log file restored" "it was a link to ${t:-nowhere}"
    ed_ok="restart"
  done
  while IFS= read -r h <&3; do
    for f in "$h/.bash_history" "$h/.zsh_history"; do
      [ -L "$f" ] && [ "$(readlink -f -- "$f" 2>/dev/null)" = "/dev/null" ] || continue
      u=$(stat -c %U:%G -- "$h" 2>/dev/null)
      rm -f -- "$f"
      : > "$f"
      chmod 600 "$f"
      [ -n "$u" ] && chown "$u" "$f" 2>/dev/null
      ext_change "logging" "$f" "command history restored" "it was a link to /dev/null"
    done
  done 3< <(ext_homes)

  command -v rsyslogd >/dev/null 2>&1 && [ -f /etc/rsyslog.conf ] || return 0
  files=(/etc/rsyslog.conf)
  for f in /etc/rsyslog.d/*.conf; do [ -f "$f" ] && files+=("$f"); done
  for f in "${files[@]}"; do
    grep -Eq '^[[:space:]]*[$]FileCreateMode[[:space:]]+0?[0-7]{2}[1-7][[:space:]]*$' "$f" || continue
    ext_backup "$f"
    sed -i -E 's/^([[:space:]]*[$]FileCreateMode[[:space:]]+)0?[0-7]{2}[1-7][[:space:]]*$/\10640/' "$f"
    ext_change "logging" "$f" "new log files are not world-readable" "\$FileCreateMode 0640"
    ed+=("$f")
  done
  if ! grep -hEq '^[^#]*/var/log/(auth[.]log|secure)' "${files[@]}" 2>/dev/null; then
    for f in "${files[@]}"; do
      grep -Eq '^[[:space:]]*#+[[:space:]]*(auth|authpriv)[^[:space:]]*[[:space:]]+-?/var/log/auth[.]log' "$f" || continue
      ext_backup "$f"
      sed -i -E 's/^[[:space:]]*#+[[:space:]]*((auth|authpriv)[^[:space:]]*[[:space:]]+-?\/var\/log\/auth[.]log.*)$/\1/' "$f"
      ext_change "logging" "$f" "login log re-enabled" "auth,authpriv.* -> /var/log/auth.log"
      ed+=("$f")
      created="yes"
      break
    done
    if [ -z "$created" ] && [ -d /etc/rsyslog.d ]; then
      created=/etc/rsyslog.d/40-cpx-auth.conf
      printf '# Logins, sudo and other authentication messages (added by the CyberPatriot script)\nauth,authpriv.*\t\t\t/var/log/auth.log\n' > "$created"
      chmod 644 "$created"
      ext_change "logging" "$created" "created" "no rule wrote /var/log/auth.log"
      ed+=("$created")
    fi
  fi
  if [ "${#ed[@]}" -gt 0 ]; then
    if ! rsyslogd -N1 >/dev/null 2>&1; then
      for f in "${ed[@]}"; do [ "$f" = "/etc/rsyslog.d/40-cpx-auth.conf" ] && rm -f "$f"; ext_restore "$f"; done
      ext_fail "logging" "rsyslogd rejected the edited configuration; restored"
      return 0
    fi
    ed_ok="restart"
  fi
  [ "${ed_ok:-}" = "restart" ] && systemctl restart rsyslog >/dev/null 2>&1
  return 0
}

# ---------------------------------------------------------------------
# EXT 40: client settings that switch off certificate or host-key checks
# ---------------------------------------------------------------------
ext_client_line_bad() {
  local low="${1,,}"
  low="${low//[[:space:]]/}"
  case "$low" in ""|"#"*|";"*) return 1 ;; esac
  case "$2" in
    *wgetrc) case "${low//_/}" in checkcertificate=off|checkcertificate=no|checkcertificate=0|checkcertificate=false) return 0 ;; esac ;;
    *curlrc) case "$low" in insecure|-k|--insecure|insecure=true) return 0 ;; esac ;;
    *) case "$low" in sslverify=false|sslverify=0|sslverify=no|sslverify=off) return 0 ;; esac ;;
  esac
  return 1
}

ext_sshc_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" k v
  local re_kv='^([A-Za-z0-9]+)[[:space:]]*=[[:space:]]*(.*)$' re_weak='(arcfour|3des|blowfish|cast128|-cbc|hmac-md5|group1-sha1|ssh-dss|none)'
  case "$lc" in ""|"#"*) return 1 ;; esac
  if [[ "$lc" =~ $re_kv ]]; then k="${BASH_REMATCH[1]}"; v="${BASH_REMATCH[2]}"; else read -r k v <<< "$lc"; fi
  v="${v%"${v##*[![:space:]]}"}"
  case "${k,,}" in
    stricthostkeychecking) case "${v,,}" in no|off) return 0 ;; esac ;;
    userknownhostsfile|globalknownhostsfile) [[ "$v" == *"/dev/null"* ]] && return 0 ;;
    forwardagent) [ "${v,,}" = "yes" ] && return 0 ;;
    protocol) [[ "$v" == *1* ]] && return 0 ;;
    proxycommand|localcommand) ext_any_cmd_malicious "$v" && return 0 ;;
    ciphers|macs|kexalgorithms) [[ "${v,,}" =~ $re_weak ]] && return 0 ;;
  esac
  return 1
}

ext_client_settings() {
  local f h
  local -a homes=() files=(/etc/wgetrc /etc/gitconfig)
  mapfile -t homes < <(ext_homes)
  for h in "${homes[@]}"; do files+=("$h/.wgetrc" "$h/.curlrc" "$h/.gitconfig" "$h/.config/git/config"); done
  for f in "${files[@]}"; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "clients" ext_client_line_bad
  done
  files=(/etc/ssh/ssh_config)
  for f in /etc/ssh/ssh_config.d/*.conf; do files+=("$f"); done
  for h in "${homes[@]}"; do files+=("$h/.ssh/config"); done
  for f in "${files[@]}"; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "ssh-client" ext_sshc_line_bad
  done
  f=/etc/ssl/openssl.cnf
  if [ -f "$f" ] && command -v openssl >/dev/null 2>&1 && \
     grep -Eiq '^[[:space:]]*MinProtocol[[:space:]]*=[[:space:]]*(None|SSLv3|TLSv1|TLSv1[.][01])[[:space:]]*$|^[^#]*@SECLEVEL=[01]([^0-9]|$)' "$f"; then
    ext_backup "$f"
    sed -i -E 's/^([[:space:]]*MinProtocol[[:space:]]*=[[:space:]]*)(None|SSLv3|TLSv1|TLSv1[.][01])[[:space:]]*$/\1TLSv1.2/I; s/^([^#]*@SECLEVEL=)[01]([^0-9]|$)/\12\2/I' "$f"
    if openssl ciphers >/dev/null 2>&1; then
      ext_change "clients" "$f" "old TLS versions and weak keys refused" "MinProtocol TLSv1.2, SECLEVEL 2"
    else
      ext_restore "$f"
      ext_fail "clients" "OpenSSL rejected the edited $f; restored"
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# Read-back checks for EXT 32-40 (called from sec_ext_health)
# ---------------------------------------------------------------------
ext_health_extra4() {
  local out f line
  out=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/group | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "Only the root group has GID 0" PASS; else ext_hc "Only the root group has GID 0" FAIL "$out"; fi
  out=$(find /etc /var/spool/cron -xdev -maxdepth 6 -type f \( -name '*.cpbak' -o -name '*.cp-ultimate.bak' \) ! -name 'ld.so.preload.*' 2>/dev/null | head -n 3 | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "No old configuration copies left in /etc" PASS; else ext_hc "No old configuration copies left in /etc" FAIL "$out"; fi
  if [ -d /etc/ufw ] && [ "${FIREWALL_REQUIRED:-yes}" != "no" ]; then
    out=""
    for f in /etc/ufw/before.rules /etc/ufw/before6.rules /etc/ufw/after.rules /etc/ufw/after6.rules; do
      [ -f "$f" ] || continue
      while IFS= read -r line <&3 || [ -n "$line" ]; do ext_ufw_rule_bad "$line" && out="$out $f"; done 3< "$f"
    done
    if [ -z "$out" ]; then ext_hc "UFW rule files contain no allow-everything rule" PASS; else ext_hc "UFW rule files contain no allow-everything rule" FAIL "$out"; fi
  fi
  if command -v rsyslogd >/dev/null 2>&1 && [ -f /etc/rsyslog.conf ]; then
    if grep -hEq '^[^#]*/var/log/(auth[.]log|secure)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null; then ext_hc "Logins are written to auth.log" PASS
    else ext_hc "Logins are written to auth.log" FAIL "no rsyslog rule"; fi
  fi
  if command -v apt-cache >/dev/null 2>&1; then
    out=$(ext_apt_active | awk '$1 ~ /-security$|\/updates$/' | head -n 1)
    if [ -n "$out" ]; then ext_hc "Security updates have a package source" PASS
    else ext_hc "Security updates have a package source" FAIL "no *-security suite is enabled"; fi
  fi
  if command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ]; then
    out=""
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
      [ -f "$f" ] || continue
      while IFS= read -r line <&3 || [ -n "$line" ]; do ext_sshd_line_bad "$line" && out="$out [${line:0:60}]"; done 3< "$f"
    done
    if [ -z "$out" ]; then ext_hc "No unsafe sshd directives remain" PASS; else ext_hc "No unsafe sshd directives remain" FAIL "${out# }"; fi
  fi
  return 0
}

# ---------------------------------------------------------------------
# EXT 41: options that override sshd_config from the start command
# ---------------------------------------------------------------------
# Exit 0 when sshd command-line arguments undo the hardening (-o Key=Value, other port, other config file).
ext_sshd_args_bad() {
  local s="$1" o i n
  local -a ws=()
  s="${s//\"/ }"; s="${s//\'/ }"
  read -ra ws <<< "$s"
  n=${#ws[@]}
  for ((i = 0; i < n; i++)); do
    o=""
    case "${ws[i]}" in
      -o) o="${ws[i + 1]:-}"; [[ "$o" == *=* ]] || o="$o ${ws[i + 2]:-}" ;;
      -o?*) o="${ws[i]#-o}" ;;
      -p) [ -n "${ws[i + 1]:-}" ] && ext_sshd_port_bad "${ws[i + 1]}" && return 0 ;;
      -p[0-9]*) ext_sshd_port_bad "${ws[i]#-p}" && return 0 ;;
      -f) [ -n "${ws[i + 1]:-}" ] && [ "${ws[i + 1]}" != /etc/ssh/sshd_config ] && return 0 ;;
    esac
    [ -n "$o" ] && ext_sshd_line_bad "$o" && return 0
  done
  return 1
}

ext_sshd_start_line() {
  local re='^[[:space:]]*(export[[:space:]]+)?(ExecStart|SSHD_OPTS|Environment)[[:space:]]*='
  [[ "$1" =~ $re ]] || return 1
  case "${BASH_REMATCH[2]}" in Environment) [[ "$1" == *SSHD_OPTS* ]] || return 1 ;; esac
  return 0
}

ext_sshd_start_line_bad() {
  local v
  ext_sshd_start_line "$1" || return 1
  v="${1#*=}"
  case "$1" in *Environment*) v="${v#*SSHD_OPTS=}" ;; esac
  ext_sshd_args_bad "$v"
}

ext_ssh_listen_line() { [[ "$1" =~ ^[[:space:]]*Listen(Stream|Datagram)[[:space:]]*= ]]; }

ext_ssh_listen_bad() {
  local v
  ext_ssh_listen_line "$1" || return 1
  v="${1#*=}"; v="${v//[[:space:]]/}"; v="${v##*:}"
  [[ "$v" =~ ^[0-9]+$ ]] || return 1
  ext_sshd_port_bad "$v"
}

# ext_file_any_line FILE PRED: exit 0 when at least one line matches.
ext_file_any_line() {
  local line
  while IFS= read -r line <&3 || [ -n "$line" ]; do "$2" "$line" "$1" && return 0; done 3< "$1"
  return 1
}

ext_ssh_start_options() {
  local f u base was reload=0 sock=0
  local -a edited=()
  command -v sshd >/dev/null 2>&1 || return 0
  f=/etc/default/ssh
  [ -f "$f" ] && ext_comment_lines "$f" "ssh" ext_sshd_start_line_bad && edited+=("$f")
  # A drop-in clears ExecStart first, so every start line of that file goes, not only the unsafe one.
  for f in /etc/systemd/system/ssh.service.d/*.conf /etc/systemd/system/sshd.service.d/*.conf /etc/systemd/system/ssh@.service.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_file_any_line "$f" ext_sshd_start_line_bad || continue
    ext_comment_lines "$f" "ssh" ext_sshd_start_line && { edited+=("$f"); reload=1; }
  done
  for f in /etc/systemd/system/ssh.socket.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_file_any_line "$f" ext_ssh_listen_bad || continue
    ext_comment_lines "$f" "ssh" ext_ssh_listen_line && { edited+=("$f"); reload=1; sock=1; }
  done
  # A full copy of the unit in /etc hides the packaged one.
  for u in ssh sshd; do
    f="/etc/systemd/system/$u.service"
    [ -f "$f" ] && [ ! -L "$f" ] && ext_file_any_line "$f" ext_sshd_start_line_bad || continue
    base=""
    for base in /usr/lib/systemd/system/ssh.service /lib/systemd/system/ssh.service ""; do [ -n "$base" ] && [ -f "$base" ] && break; done
    if [ -z "$base" ] || ! ext_may_destroy; then
      ext_todo "ssh" "$f starts sshd with options that override sshd_config - remove them"
      continue
    fi
    was="no"
    systemctl is-enabled --quiet "$u" 2>/dev/null && was="yes"
    ext_backup "$f"
    ext_quarantine "$f" "sshd unit whose start options override sshd_config" || continue
    edited+=("$f"); reload=1
    systemctl daemon-reload >/dev/null 2>&1
    [ "$was" = "yes" ] && { systemctl reenable ssh >/dev/null 2>&1 || systemctl enable ssh >/dev/null 2>&1; }
  done
  [ "${#edited[@]}" -gt 0 ] || return 0
  [ "$reload" -eq 1 ] && systemctl daemon-reload >/dev/null 2>&1
  if [ "$sock" -eq 1 ] && systemctl is-active --quiet ssh.socket 2>/dev/null; then systemctl restart ssh.socket >/dev/null 2>&1; fi
  ext_restart_or_restore ssh "${edited[@]}" || systemctl daemon-reload >/dev/null 2>&1
  return 0
}

# ---------------------------------------------------------------------
# EXT 42: hooks run by logrotate, dpkg and the mail aliases; groups given to every new account
# ---------------------------------------------------------------------
CPX_LR_IN=0
ext_logrotate_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in
    prerotate*|postrotate*|firstaction*|lastaction*|preremove*) CPX_LR_IN=1; return 1 ;;
    endscript*) CPX_LR_IN=0; return 1 ;;
    compresscmd[[:space:]]*|uncompresscmd[[:space:]]*) ext_cmd_is_malicious "${lc#*[[:space:]]}"; return $? ;;
    include[[:space:]]*) [[ "$lc" =~ $CPX_RE_TMPHOME ]]; return $? ;;
  esac
  [ "$CPX_LR_IN" -eq 1 ] || return 1
  ext_line_is_malicious "$1"
}

ext_dpkg_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  local re='^(--)?(pre-invoke|post-invoke|status-logger)[[:space:]=]+(.*)$'
  [[ "$lc" =~ $re ]] || return 1
  lc="${BASH_REMATCH[3]}"; lc="${lc#[\"\']}"; lc="${lc%[\"\']}"
  ext_any_cmd_malicious "$lc"
}

ext_alias_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" v
  case "$lc" in ""|"#"*) return 1 ;; esac
  [[ "$lc" == *:* ]] || return 1
  v="${lc#*:}"
  [[ "$v" == *uudecode* ]] && return 0
  if [[ "$v" == *:include:* ]] && [[ "$v" =~ $CPX_RE_TMPHOME ]]; then return 0; fi
  [[ "$v" == *'|'* ]] || return 1
  v="${v#*|}"; v="${v%%\"*}"
  ext_any_cmd_malicious "$v"
}

ext_persist_misc_hooks() {
  local f
  for f in /etc/logrotate.conf /etc/logrotate.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    CPX_LR_IN=0
    ext_comment_lines "$f" "persistence" ext_logrotate_line_bad
  done
  for f in /etc/dpkg/dpkg.cfg /etc/dpkg/dpkg.cfg.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "persistence" ext_dpkg_line_bad
  done
  f=/etc/aliases
  if [ -f "$f" ] && ext_comment_lines "$f" "mail" ext_alias_line_bad && command -v newaliases >/dev/null 2>&1; then newaliases >/dev/null 2>&1; fi
  ext_scan_script_dir "persistence" /etc/bash_completion.d /etc/NetworkManager/dispatcher.d/no-wait.d /etc/networkd-dispatcher/*.d \
    /etc/kernel/preinst.d /etc/kernel/postinst.d /etc/kernel/prerm.d /etc/kernel/postrm.d /etc/kernel/install.d \
    /etc/initramfs/post-update.d /etc/initramfs-tools/hooks /etc/initramfs-tools/scripts/* /etc/grub.d
  return 0
}

CPX_NEWUSER_BAD_GROUPS="root wheel sudo admin adm shadow disk kmem docker lxd libvirt staff"
ext_new_user_defaults() {
  local f v g kept="" drop="" gid
  f=/etc/adduser.conf
  if [ -f "$f" ]; then
    v=$(sed -nE 's/^[[:space:]]*EXTRA_GROUPS[[:space:]]*=[[:space:]]*//p' "$f" 2>/dev/null | tail -n 1 | tr -d "\"'")
    for g in ${v//,/ }; do
      if ext_word_in "$g" "$CPX_NEWUSER_BAD_GROUPS"; then drop="$drop $g"; else kept="$kept${kept:+ }$g"; fi
    done
    if [ -n "$drop" ]; then
      ext_conf_set "$f" EXTRA_GROUPS "\"${kept:-users}\"" "=" && ext_change "accounts" "$f" "removed privileged default groups" "every new account was put in:$drop"
    fi
    v=$(sed -nE 's/^[[:space:]]*SKEL[[:space:]]*=[[:space:]]*//p' "$f" 2>/dev/null | tail -n 1 | tr -d "\"' ")
    if [ -n "$v" ] && [[ "$v/" =~ $CPX_RE_TMPHOME ]]; then
      ext_conf_set "$f" SKEL /etc/skel "=" && ext_change "accounts" "$f" "SKEL=/etc/skel" "new accounts were filled from $v"
    fi
  fi
  command -v useradd >/dev/null 2>&1 || return 0
  gid=$(useradd -D 2>/dev/null | sed -n 's/^GROUP=//p')
  if [[ "$gid" =~ ^[0-9]+$ ]]; then
    g=$(getent group "$gid" | cut -d: -f1)
    if [ "$gid" = 0 ] || { [ -n "$g" ] && ext_word_in "$g" "$CPX_NEWUSER_BAD_GROUPS"; }; then
      ext_backup /etc/default/useradd
      useradd -D -g 100 >/dev/null 2>&1 && ext_change "accounts" "/etc/default/useradd" "GROUP=100" "new accounts started in the group ${g:-$gid}"
    fi
  fi
  v=$(useradd -D 2>/dev/null | sed -n 's/^SKEL=//p')
  if [ -n "$v" ] && [[ "$v/" =~ $CPX_RE_TMPHOME ]]; then
    ext_conf_set /etc/default/useradd SKEL /etc/skel "=" && ext_change "accounts" "/etc/default/useradd" "SKEL=/etc/skel" "new accounts were filled from $v"
  fi
  return 0
}

# Private keys that other users can read, and SSH keys for a root login that is not allowed.
ext_private_keys() {
  local f
  local -a dirs=()
  mapfile -t dirs < <(ext_homes)
  while IFS= read -r -d '' f <&3; do
    ext_protected_path "$f" && continue
    ext_tighten 600 "$f"
  done 3< <(find "${dirs[@]}" -xdev -maxdepth 5 -type f -perm /077 -size -64k \( -name 'id_*' -o -iname '*.pem' -o -iname '*.key' -o -iname '*.ppk' -o -iname '*private*' \) ! -name '*.pub' -print0 2>/dev/null | xargs -0 -r grep -lZsE -- '(PRIVATE KEY-----|PuTTY-User-Key-File)' 2>/dev/null)
  if [ "${SSH_ROOT_LOGIN_POLICY:-no}" = "no" ]; then
    for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2; do
      [ -f "$f" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$f" || continue
      if ext_may_destroy; then ext_quarantine "$f" "SSH keys for root, but root may not log in over SSH"
      else ext_todo "ssh" "$f holds SSH keys for root"; fi
    done
  fi
  return 0
}

# Exit 0 for "account host = (root) systemctl start|stop|restart|reload UNIT" of an account that runs a service.
ext_sudo_fixed_service_rule() {
  local ents="$1" cmds="$2" c e
  local re='^(/usr)?/bin/systemctl[[:space:]]+(start|stop|restart|reload)[[:space:]]+[A-Za-z0-9@_.-]+$'
  local -a list=()
  IFS=',' read -ra list <<< "$ents"
  [ "${#list[@]}" -gt 0 ] || return 1
  for e in "${list[@]}"; do ext_known_service_account "$e" || ext_runs_service "$e" || return 1; done
  [[ "$cmds" == "("*")"* ]] && cmds="${cmds#*)}"
  cmds="${cmds//NOPASSWD:/}"; cmds="${cmds//PASSWD:/}"
  IFS=',' read -ra list <<< "$cmds"
  [ "${#list[@]}" -gt 0 ] || return 1
  for c in "${list[@]}"; do
    c="${c#"${c%%[![:space:]]*}"}"; c="${c%"${c##*[![:space:]]}"}"
    [[ "$c" =~ $re ]] || return 1
  done
  return 0
}

# Exit 0 when SUITE is also served by an enabled official source, so the look-alike mirror URL is not needed.
ext_apt_replaceable() {
  local s u
  ext_official_host "$(ext_url_host "$1")" && return 1
  while read -r s u <&4; do
    [ "$s" = "$2" ] && ext_official_host "$(ext_url_host "$u")" && return 0
  done 4< <(ext_apt_active)
  return 1
}

# ---------------------------------------------------------------------
# EXT 43: database, DNS, printing, mail and file servers - settings made unsafe on purpose
# ---------------------------------------------------------------------
ext_mysql_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" k v
  case "$lc" in ""|"#"*|";"*|"["*|"!"*) return 1 ;; esac
  lc="${lc,,}"
  if [[ "$lc" == *=* ]]; then k="${lc%%=*}"; v="${lc#*=}"; else k="$lc"; v="1"; fi
  k="${k//[[:space:]]/}"; k="${k//-/_}"; k="${k#loose_}"
  v="${v%%#*}"; v="${v//[[:space:]\"\']/}"
  case "$k" in
    skip_grant_tables|old_passwords|allow_suspicious_udfs|local_infile|log_raw) case "$v" in 0|off|false|no) return 1 ;; esac; return 0 ;;
    secure_auth|safe_user_create) case "$v" in 0|off|false|no) return 0 ;; esac ;;
    secure_file_priv) [ -z "$v" ] || [ "$v" = / ] && return 0 ;;
    init_file|plugin_load|plugin_load_add) [[ "$v" =~ $CPX_RE_TMPHOME ]] && return 0 ;;
  esac
  return 1
}

ext_mysql_config() {
  local f u unit="" d=/var/lib/mysql
  local -a edited=()
  [ -d /etc/mysql ] || [ -f /etc/my.cnf ] || return 0
  while IFS= read -r -d '' f <&4; do
    ext_comment_lines "$f" "mysql" ext_mysql_line_bad && edited+=("$f")
    if id mysql >/dev/null 2>&1 && grep -Eiq '^[[:space:]]*user[[:space:]]*=[[:space:]]*root[[:space:]]*$' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*user[[:space:]]*=[[:space:]]*)root[[:space:]]*$/\1mysql/I' "$f"
      ext_change "mysql" "$f" "user = mysql" "the database server ran as root"
      [ -d "$d" ] && [ ! -L "$d" ] && find "$d" -xdev -user root -exec chown mysql:mysql -- {} + 2>/dev/null
      edited+=("$f")
    fi
    if ! ext_port_readme_allowed 3306 tcp && grep -Eiq '^[[:space:]]*(mysqlx[-_])?bind[-_]address[[:space:]]*=[[:space:]]*(0[.]0[.]0[.]0|[*]|::)[[:space:]]*$' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*(mysqlx[-_])?bind[-_]address[[:space:]]*=[[:space:]]*)(0[.]0[.]0[.]0|[*]|::)[[:space:]]*$/\1127.0.0.1/I' "$f"
      ext_change "mysql" "$f" "bind-address = 127.0.0.1" "the database is only used on this machine"
      edited+=("$f")
    fi
  done 4< <(find /etc/mysql /etc/my.cnf -xdev -type f -name '*.cnf' ! -name debian.cnf -print0 2>/dev/null)
  [ "${#edited[@]}" -gt 0 ] || return 0
  for u in mysql mariadb mysqld; do ext_unit_exists "$u" && { unit="$u"; break; }; done
  [ -n "$unit" ] && ext_restart_or_restore "$unit" "${edited[@]}"
  return 0
}

ext_bind_unsafe() {
  local f n
  local -a edited=()
  command -v named-checkconf >/dev/null 2>&1 || return 0
  for f in /etc/bind/named.conf /etc/bind/named.conf.options /etc/bind/named.conf.local /etc/bind/named.conf.default-zones; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    n=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 0
    sed -E '/^[[:space:]]*(#|\/\/)/!{
      s/(allow-transfer|allow-update|allow-update-forwarding)([[:space:]]*[{])[[:space:]]*"?any"?[[:space:]]*;[[:space:]]*[}]/\1\2 none; }/g
      s/(allow-recursion|allow-query-cache)([[:space:]]*[{])[[:space:]]*"?any"?[[:space:]]*;[[:space:]]*[}]/\1\2 localhost; localnets; }/g
      s/^([[:space:]]*version[[:space:]]+)"[^"]*"/\1"none"/

    }' "$f" > "$n"
    if [ -s "$n" ] && ! cmp -s "$n" "$f"; then
      ext_backup "$f"
      cat "$n" > "$f"
      edited+=("$f")
      ext_change "dns" "$f" "open DNS settings closed" "zone transfers / updates / recursion for everyone, version string"
    fi
    rm -f "$n"
  done
  [ "${#edited[@]}" -gt 0 ] || return 0
  if named-checkconf >/dev/null 2>&1; then systemctl reload named >/dev/null 2>&1 || systemctl reload bind9 >/dev/null 2>&1 || true
  else
    for f in "${edited[@]}"; do ext_restore "$f"; done
    ext_fail "dns" "named-checkconf rejected the edited files; restored ${edited[*]}"
  fi
  return 0
}

ext_cups() {
  local f=/etc/cups/cupsd.conf tmp share="no"
  [ -f "$f" ] || return 0
  ext_port_readme_allowed 631 tcp && share="yes"
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 0
  awk -v share="$share" '
    function flush() { if (inadm && !auth) print "  AuthType Default\n  Require user @SYSTEM"; inadm = 0; auth = 0 }
    { low = tolower($0); sub(/^[ \t]+/, "", low) }
    low ~ /^<location/ { inadm = (low ~ /\/admin/); auth = 0 }
    low ~ /^<\/location/ { flush() }
    low ~ /^authtype[ \t]+none/ { print "  AuthType Default"; auth = 1; next }
    low ~ /^(authtype|require)[ \t]/ { auth = 1 }
    low ~ /^defaultauthtype[ \t]+none/ { print "DefaultAuthType Basic"; next }
    low ~ /^loglevel[ \t]+none/ { print "LogLevel warn"; next }
    low ~ /^listen[ \t]+(localhost|127[.]0[.]0[.]1):631[ \t]*$/ { if (done) next; done = 1 }
    share != "yes" && low ~ /^(listen|port)[ \t]/ && low !~ /(localhost|127[.]0[.]0[.]1|\/)/ { if (!done) print "Listen localhost:631"; done = 1; next }
    share != "yes" && low ~ /^browsing[ \t]+(on|yes)/ { print "Browsing Off"; next }
    share != "yes" && low ~ /^allow[ \t]+(from[ \t]+)?(all|@local)/ { print "  Allow localhost"; next }
    { print }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    if command -v cupsd >/dev/null 2>&1 && ! cupsd -t >/dev/null 2>&1; then
      ext_restore "$f"
      ext_fail "printing" "cupsd rejected the edited cupsd.conf; restored"
    else
      ext_change "printing" "$f" "print server closed" "administration needs a login$([ "$share" = yes ] || printf ', only this machine may connect')"
      ext_restart_or_restore cups "$f"
    fi
  fi
  rm -f "$tmp"
  return 0
}

ext_dovecot_tls() {
  local f=/etc/dovecot/conf.d/10-ssl.conf a=/etc/dovecot/conf.d/10-auth.conf c k ver ch=0
  command -v doveconf >/dev/null 2>&1 || return 0
  if [ -f "$f" ] && grep -Eiq '^[[:space:]]*ssl[[:space:]]*=[[:space:]]*no[[:space:]]*$' "$f"; then
    c=$(sed -nE 's/^[[:space:]]*ssl_(server_)?cert(_file)?[[:space:]]*=[[:space:]]*<?[[:space:]]*//p' "$f" | tail -n 1)
    k=$(sed -nE 's/^[[:space:]]*ssl_(server_)?key(_file)?[[:space:]]*=[[:space:]]*<?[[:space:]]*//p' "$f" | tail -n 1)
    if [ -n "$c" ] && [ -n "$k" ] && [ -f "$c" ] && [ -f "$k" ]; then
      ext_kv "$f" ssl yes " = " mail && ch=1
    elif ext_may_destroy && ext_self_cert; then
      case "$(doveconf -n 2>/dev/null | head -n 1)" in
        *" 2.4"*|*" 2.5"*|*" 3."*) ext_kv "$f" ssl_server_cert_file "$CPX_CERT" " = " mail; ext_kv "$f" ssl_server_key_file "$CPX_KEY" " = " mail ;;
        *) ext_kv "$f" ssl_cert "<$CPX_CERT" " = " mail; ext_kv "$f" ssl_key "<$CPX_KEY" " = " mail ;;
      esac
      ext_kv "$f" ssl yes " = " mail && ch=1
    else
      [ "${REQ_MAIL:-no}" != "yes" ] || ext_todo "mail" "Dovecot has TLS switched off (ssl = no in $f) and no certificate is configured"
    fi
  fi
  ver=$(doveconf -n 2>/dev/null | head -n 1)
  if [ -f "$a" ]; then
    case "$ver" in
      *" 2.4"*|*" 2.5"*|*" 3."*) grep -Eiq '^[[:space:]]*auth_allow_cleartext[[:space:]]*=[[:space:]]*yes' "$a" && ext_kv "$a" auth_allow_cleartext no " = " mail && ch=1 ;;
      *) grep -Eiq '^[[:space:]]*disable_plaintext_auth[[:space:]]*=[[:space:]]*no' "$a" && ext_kv "$a" disable_plaintext_auth yes " = " mail && ch=1 ;;
    esac
  fi
  if [ "$ch" -eq 1 ]; then
    if doveconf -n >/dev/null 2>&1; then ext_restart_or_restore dovecot "$f" "$a"
    else ext_restore "$f"; ext_restore "$a"; ext_fail "mail" "doveconf rejected the change; restored"; fi
  fi
  return 0
}

ext_postgres_conf() {
  local f d c k ch
  for f in /etc/postgresql/*/*/postgresql.conf; do
    [ -f "$f" ] || continue
    ch=0
    if grep -Eq "^[[:space:]]*listen_addresses[[:space:]]*=[[:space:]]*'?([*]|0[.]0[.]0[.]0|::)" "$f"; then
      if ext_port_readme_allowed 5432 tcp; then ext_todo "postgresql" "$f listens on every address - limit listen_addresses to the README hosts"
      else ext_kv "$f" listen_addresses "'localhost'" " = " postgresql && ch=1; fi
    fi
    for d in log_connections log_disconnections; do
      grep -Eiq "^[[:space:]]*$d[[:space:]]*=[[:space:]]*'?(on|true|yes|1|all)" "$f" || { ext_kv "$f" "$d" on " = " postgresql && ch=1; }
    done
    if grep -Eiq "^[[:space:]]*ssl[[:space:]]*=[[:space:]]*'?(off|false|no)" "$f"; then
      c=$(sed -nE "s/^[[:space:]]*ssl_cert_file[[:space:]]*=[[:space:]]*'([^']*)'.*/\1/p" "$f" | tail -n 1)
      k=$(sed -nE "s/^[[:space:]]*ssl_key_file[[:space:]]*=[[:space:]]*'([^']*)'.*/\1/p" "$f" | tail -n 1)
      [ -n "$c" ] && [ -n "$k" ] && [ -f "$c" ] && [ -f "$k" ] && ext_kv "$f" ssl on " = " postgresql && ch=1
    fi
    [ "$ch" -eq 1 ] || continue
    d="${f#/etc/postgresql/}"; d="${d%/postgresql.conf}"; d="postgresql@${d/\//-}"
    systemctl is-active --quiet "$d" 2>/dev/null || continue
    systemctl restart "$d" >/dev/null 2>&1
    sleep 2
    if ! systemctl is-active --quiet "$d" 2>/dev/null; then
      ext_restore "$f"
      systemctl restart "$d" >/dev/null 2>&1
      ext_fail "postgresql" "$d did not start after hardening; restored $f"
    fi
  done
  return 0
}

ext_nginx_user() {
  local f=/etc/nginx/nginx.conf
  [ -f "$f" ] && command -v nginx >/dev/null 2>&1 && id www-data >/dev/null 2>&1 || return 0
  grep -Eq '^[[:space:]]*user[[:space:]]+root([[:space:]]|;)' "$f" || return 0
  ext_backup "$f"
  sed -i -E 's/^([[:space:]]*user[[:space:]]+)root([[:space:]]+[^;]*)?;/\1www-data;/' "$f"
  if nginx -t >/dev/null 2>&1; then
    ext_change "nginx" "$f" "user www-data" "the web server ran as root"
    ext_restart_or_restore nginx "$f"
  else
    ext_restore "$f"
    ext_fail "nginx" "nginx -t failed after changing the user; restored"
  fi
  return 0
}

ext_rsyncd() {
  local f=/etc/rsyncd.conf m p ch=0
  [ -f "$f" ] || return 0
  if inlist rsync "${KEEP_SERVICES:-}" || inlist rsyncd "${KEEP_SERVICES:-}"; then
    if ext_may_destroy && grep -Eiq '^[[:space:]]*read only[[:space:]]*=[[:space:]]*(no|false)' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*read only[[:space:]]*=[[:space:]]*)(no|false)[[:space:]]*$/\1yes/I' "$f"
      ext_change "rsync" "$f" "shares set to read only" "everyone could write to them"
      systemctl is-active --quiet rsync 2>/dev/null && systemctl restart rsync >/dev/null 2>&1
    fi
    grep -Eiq '^[[:space:]]*read only[[:space:]]*=[[:space:]]*(no|false)' "$f" && ext_todo "rsync" "/etc/rsyncd.conf has shares that anyone may write to - set 'read only = yes' unless the README needs it"
    return 0
  fi
  while IFS=$'\t' read -r m p <&4; do
    ext_ini_set "$f" "$m" "read only" yes rsync && ch=1
    ext_ini_set "$f" "$m" "list" no rsync && ch=1
    case "${p%/}" in ""|/etc|/etc/*|/root|/root/*|/home|/var|/usr|/boot) ext_ini_set "$f" "$m" "hosts allow" 127.0.0.1 rsync && ch=1 ;; esac
  done 4< <(awk '
    function out() { if (s != "" && s != "global") print s "\t" p }
    /^[ \t]*[#;]/ { next }
    /^[ \t]*\[/ { out(); s = $0; sub(/^[ \t]*\[/, "", s); sub(/\].*$/, "", s); p = "-"; next }
    tolower($0) ~ /^[ \t]*path[ \t]*=/ { p = $0; sub(/^[^=]*=[ \t]*/, "", p); sub(/[ \t]+$/, "", p) }
    END { out() }' "$f")
  [ "$ch" -eq 1 ] && ext_restart_or_restore rsync "$f"
  return 0
}

ext_server_configs() {
  ext_mysql_config
  ext_bind_unsafe
  ext_cups
  ext_dovecot_tls
  ext_postgres_conf
  ext_nginx_user
  ext_rsyncd
  return 0
}

ext_health_extra5() {
  local out f
  if command -v sshd >/dev/null 2>&1; then
    out=""
    for f in /etc/default/ssh /etc/systemd/system/ssh.service.d/*.conf /etc/systemd/system/sshd.service.d/*.conf /etc/systemd/system/ssh.service; do
      [ -f "$f" ] && ext_file_any_line "$f" ext_sshd_start_line_bad && out="$out $f"
    done
    if [ -z "$out" ]; then ext_hc "sshd is not started with overriding options" PASS; else ext_hc "sshd is not started with overriding options" FAIL "$out"; fi
  fi
  if [ -f /etc/adduser.conf ]; then
    out=""
    for f in $(sed -nE 's/^[[:space:]]*EXTRA_GROUPS[[:space:]]*=[[:space:]]*//p' /etc/adduser.conf | tail -n 1 | tr -d "\"',"); do ext_word_in "$f" "$CPX_NEWUSER_BAD_GROUPS" && out="$out $f"; done
    if [ -z "$out" ]; then ext_hc "New accounts get no privileged groups" PASS; else ext_hc "New accounts get no privileged groups" FAIL "$out"; fi
  fi
  if [ -d /etc/mysql ]; then
    out=""
    while IFS= read -r -d '' f <&4; do ext_file_any_line "$f" ext_mysql_line_bad && out="$out $f"; done 4< <(find /etc/mysql -xdev -type f -name '*.cnf' -print0 2>/dev/null)
    if [ -z "$out" ]; then ext_hc "No unsafe MySQL/MariaDB options remain" PASS; else ext_hc "No unsafe MySQL/MariaDB options remain" FAIL "$out"; fi
  fi
  return 0
}


# ===================== CPX6: more servers, display access, swapped programs, web apps =====================
CPX6_RAN="no"
CPX_NOTES="$CPX_DIR/info-notes.txt"

# ext_note AREA MESSAGE: worth knowing, but nothing to decide. Goes to info-notes.txt, not to the checklist.
ext_note() {
  local area="$1" msg="$2"
  grep -qxF -- "[$area] $msg" "$CPX_NOTES" 2>/dev/null && return 0
  echo "[$area] $msg" >> "$CPX_NOTES" 2>/dev/null || true
  { echo "$(date +%T) [NOTE] [$area] $msg" >> "$LOG"; } 2>/dev/null || true
  return 0
}

# ext_unexpire USER MAXDAYS: a password older than the new limit would be expired at once (and locked 30 days
# later), which can shut the README users and the operator out of login and sudo. Start its age today instead.
ext_unexpire() {
  local u="$1" maxd="$2" last today
  command -v chage >/dev/null 2>&1 || return 1
  [[ "$maxd" =~ ^[0-9]+$ ]] || return 1
  last=$(getent shadow "$u" 2>/dev/null | cut -d: -f3)
  # 0 means "must change at next login", which the README may have asked for
  [[ "$last" =~ ^[0-9]+$ ]] && [ "$last" -gt 0 ] || return 1
  today=$(( $(date +%s) / 86400 ))
  [ $((last + maxd)) -le "$today" ] || return 1
  chage -d "$today" "$u" >/dev/null 2>&1 || return 1
  ext_change "accounts" "$u" "password age starts today" "it was $((today - last)) days old and would have expired at once"
}

ext_shell_syntax_ok() {
  local chk="bash"
  case "$1" in /etc/profile|/etc/profile.d/*|*/.profile|*/.xprofile|*/.xsessionrc|*/.xsession|*/.xinitrc) chk="sh" ;; *zsh*|*/.zprofile|*/.zlogin) chk="zsh" ;; esac
  command -v "$chk" >/dev/null 2>&1 || return 0
  "$chk" -n "$1" >/dev/null 2>&1
}

# ext_shell_comment FILE AREA PREDICATE: like ext_comment_lines, but leaves ':' behind so that an "if" with a
# single line in it stays valid. A file that no longer parses afterwards gets its previous content back.
ext_shell_comment() {
  local f="$1" area="$2" pred="$3" line lc ind tmp prev ok="no" n=0
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  case "$f" in
    /etc/environment|*/environment.d/*|/etc/default/*|*.fish|*csh*|*/.tcshrc|*.desktop) ext_comment_lines "$f" "$area" "$pred"; return $? ;;
  esac
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  prev=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmp"; return 1; }
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    lc="${line#"${line%%[![:space:]]*}"}"
    case "$lc" in ": # CPX-disabled"*|"#"*) printf '%s\n' "$line" >> "$tmp"; continue ;; esac
    if "$pred" "$line" "$f"; then
      ind="${line%"$lc"}"
      printf '%s: # CPX-disabled: %s\n' "$ind" "$lc" >> "$tmp"
      n=$((n + 1))
      continue
    fi
    printf '%s\n' "$line" >> "$tmp"
  done 3< "$f"
  if [ "$n" -eq 0 ]; then rm -f "$tmp" "$prev"; return 1; fi
  cat "$f" > "$prev"
  ext_shell_syntax_ok "$f" && ok="yes"
  ext_backup "$f"
  command -v chattr >/dev/null 2>&1 && chattr -ia -- "$f" 2>/dev/null
  cat "$tmp" > "$f"
  if [ "$ok" = "yes" ] && ! ext_shell_syntax_ok "$f"; then
    cat "$prev" > "$f"
    rm -f "$tmp" "$prev"
    ext_todo "$area" "Suspicious lines inside a larger block of $f - remove them by hand"
    return 1
  fi
  rm -f "$tmp" "$prev"
  ext_change "$area" "$f" "disabled $n line(s)" "search for CPX-disabled in the file"
  return 0
}

# ext6_sed FILE AREA WHAT CHECK SED-ARGS...: sed edit that is logged, backed up and undone when CHECK FILE fails.
ext6_sed() {
  local f="$1" area="$2" what="$3" chk="$4" tmp prev
  shift 4
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  if ! sed -E "$@" "$f" > "$tmp" 2>/dev/null || [ ! -s "$tmp" ] || cmp -s "$tmp" "$f"; then rm -f "$tmp"; return 1; fi
  prev=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmp"; return 1; }
  cat "$f" > "$prev"
  ext_backup "$f"
  cat "$tmp" > "$f"
  if [ -n "$chk" ] && ! "$chk" "$f"; then
    cat "$prev" > "$f"
    rm -f "$tmp" "$prev"
    ext_fail "$area" "$f did not pass its syntax check after '$what'; restored"
    return 1
  fi
  rm -f "$tmp" "$prev"
  ext_change "$area" "$f" "$what"
  return 0
}

ext6_php_ok() { command -v php >/dev/null 2>&1 || return 0; php -l "$1" >/dev/null 2>&1; }

# ext6_wanted WORD...: true when the README software/service list names one of the words.
ext6_wanted() {
  local a w
  for a in "$@"; do
    for w in ${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}; do
      w="${w,,}"
      [ "${#w}" -ge 3 ] || continue
      [[ "$w" == *"$a"* || "$a" == *"$w"* ]] && return 0
    done
  done
  return 1
}

# --- helpers used by the CPX2-CPX5 steps -------------------------------------------------------------------
ext6_rogue_pam_module() {
  local f="$1"
  ext_may_destroy || return 1
  ext_protected_path "$f" && return 0
  # A module that a PAM file still names stays: removing it could stop every login.
  grep -RqsF -- "${f##*/}" /etc/pam.d 2>/dev/null && return 1
  ext_quarantine "$f" "PAM module that no package installed"
}

ext6_rogue_nss_lib() {
  local f="$1" n line new w
  ext_may_destroy || return 1
  ext_protected_path "$f" && return 0
  n="${f##*/}"; n="${n#libnss_}"; n="${n%%.so*}"; n="${n%%-[0-9]*}"
  [ -n "$n" ] || return 1
  case "$n" in files|compat|dns|db|hesiod|nis|nisplus|systemd|resolve|myhostname|mymachines|mdns*|sss|ldap|winbind|wins|extrausers|libvirt*) return 1 ;; esac
  if grep -Eq "^[[:space:]]*[a-z_]+:.*[[:space:]]$n([[:space:]]|\$)" /etc/nsswitch.conf 2>/dev/null; then
    new=""
    while IFS= read -r line <&5 || [ -n "$line" ]; do
      case "$line" in
        [a-z]*:*)
          if [[ " $line " == *[[:space:]]"$n"[[:space:]]* ]]; then
            w=$(printf '%s' "$line" | sed -E "s/[[:space:]]+$n([[:space:]]+[[][^]]*[]])?([[:space:]]|\$)/\\2/g")
            case "${w#*:}" in *[a-z]*) line="$w" ;; *) line="${w%%:*}: files" ;; esac
          fi ;;
      esac
      new="$new$line"$'\n'
    done 5< /etc/nsswitch.conf
    ext_backup /etc/nsswitch.conf
    printf '%s' "$new" > /etc/nsswitch.conf
    if ! getent passwd root >/dev/null 2>&1; then
      ext_restore /etc/nsswitch.conf
      ext_fail "integrity6" "Account lookups failed without '$n' in /etc/nsswitch.conf; restored"
      return 1
    fi
    ext_change "integrity6" "/etc/nsswitch.conf" "removed name source '$n'" "its library belongs to no package"
  fi
  ext_quarantine "$f" "name-lookup library that no package installed"
}

ext6_nat_bad() { [[ "$1" == "-A "* ]] && [[ "$1" =~ (REDIRECT|DNAT) ]] && [[ ! "$1" =~ (DOCKER|CNI|LIBVIRT|KUBE|LXC|lxdbr|virbr|docker0|br-) ]]; }

# Port redirects in the NAT table send connections to another program or computer. Returns 0 when none are left.
ext6_nat_redirects() {
  local nm="$1" rule f
  ext_may_destroy || return 1
  [ "${REQ_VPN:-no}" = "yes" ] || [ "${REQ_PROXY:-no}" = "yes" ] || ext6_wanted docker kubernetes k3s libvirt router gateway nat && return 1
  while IFS= read -r rule <&5; do
    ext6_nat_bad "$rule" || continue
    # xargs understands the quotes iptables prints around comments
    printf '%s\n' "-D ${rule#-A }" | xargs "$nm" -t nat 2>/dev/null && ext_change "firewall6" "$nm nat" "removed port redirect" "$rule"
  done 5< <("$nm" -t nat -S 2>/dev/null)
  for f in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/ufw/before.rules /etc/ufw/before6.rules; do
    [ -f "$f" ] && ext_comment_lines "$f" "firewall6" ext6_nat_bad
  done
  ! "$nm" -t nat -S 2>/dev/null | grep -E 'REDIRECT|DNAT|MASQUERADE' | grep -qvE 'DOCKER|CNI|LIBVIRT|KUBE'
}

ext6_web_uses_cgi() {
  local mod="$1" d
  if [ "$mod" != "include" ] && [ -n "$(ls -A /usr/lib/cgi-bin 2>/dev/null | head -n 1)" ]; then
    [ "${REQ_WEB:-no}" = "yes" ] || [ "${REQ_APACHE:-no}" = "yes" ] && return 0
  fi
  while IFS= read -r d <&5; do
    if [ "$mod" = "include" ]; then find -H "$d" -xdev -maxdepth 8 -type f -name '*.shtml' 2>/dev/null | head -n 1 | grep -q . && return 0
    else find -H "$d" -xdev -maxdepth 8 -type f \( -name '*.cgi' -o -path '*/cgi-bin/*' \) 2>/dev/null | head -n 1 | grep -q . && return 0; fi
  done 5< <(ext_webroots)
  return 1
}

# A web config file with passwords: only its owner and the web server group may read it.
ext6_web_conf() {
  local f="$1" grp own
  own=$(stat -c %U -- "$f" 2>/dev/null)
  grp=$(stat -c %G -- "$f" 2>/dev/null)
  if [ "$own" != "www-data" ] && [ "$grp" != "www-data" ]; then
    getent group www-data >/dev/null 2>&1 || return 0
    chgrp www-data -- "$f" 2>/dev/null || return 0
    chmod g+r -- "$f" 2>/dev/null
  fi
  ext_tighten 640 "$f"
}

# Returns 0 when a secret inside a web folder was dealt with.
ext6_web_secret() {
  local f="$1" b="${1##*/}"
  case "${b,,}" in
    config.php|settings.py|database.yml|application.properties) ext6_web_conf "$f"; return 0 ;;
    .env)
      ext6_web_conf "$f"
      # The Apache part already refuses to send .env files
      [ -e /etc/apache2/conf-enabled/cpx-hardening.conf ] && ! systemctl is-active --quiet nginx 2>/dev/null && return 0
      return 1 ;;
    adminer*.php|id_rsa|*.kdbx|*.pfx)
      ext_may_destroy && ! ext_tool_required "$b" && ext_quarantine "$f" "database admin tool or private key inside the web site" && return 0
      return 1 ;;
  esac
  ext6_web_conf "$f"
  return 1
}

# ext6_sshd_drop_line REGEX: comment out matching sshd lines; undone when sshd no longer accepts the file.
CPX6_RE=""
ext6_re_line() { [[ "$1" =~ ^[[:space:]]*$CPX6_RE([[:space:]]|$) ]]; }
ext6_sshd_drop_line() {
  local f prev
  CPX6_RE="$1"
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [ -f "$f" ] || continue
    prev=$(cat "$f")
    ext_comment_lines "$f" "ssh6" ext6_re_line || continue
    sshd -t >/dev/null 2>&1 && continue
    printf '%s\n' "$prev" > "$f"
    ext_fail "ssh6" "sshd rejected the change to $f; restored"
  done
  return 0
}

# Run the source-list repair again and report whether an unverified source is still switched on.
ext6_apt_untrust() {
  local f
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do ext_sources_fix_list "$f"; done
  for f in /etc/apt/sources.list.d/*.sources; do ext_sources_fix_deb822 "$f"; done
  ! grep -RhsE '^[[:space:]]*deb(-src)?[[:space:]]+[[][^]]*trusted=yes' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null | grep -q .
}

ext6_rsyslog_listen_bad() {
  local low="${1,,}"
  low="${low#"${low%%[![:space:]]*}"}"
  case "$low" in
    'module('*imtcp*')'*|'module('*imudp*')'*|'module('*imrelp*')'*|'input('*imtcp*')'*|'input('*imudp*')'*|'input('*imrelp*')'*) return 0 ;;
    '$modload'*imtcp*|'$modload'*imudp*|'$modload'*imrelp*|'$inputtcpserverrun'*|'$udpserverrun'*|'$udpserveraddress'*|'$inputrelpserverrun'*|'$inputtcpmaxsessions'*) return 0 ;;
  esac
  return 1
}

ext6_rsyslog_network() {
  local f ch=0 line ok="no"
  local -a files=() prev=()
  [ -f /etc/rsyslog.conf ] || return 0
  if ! ext6_wanted syslog rsyslog logserver && ! ext_port_readme_allowed 514 udp && ! ext_port_readme_allowed 514 tcp; then
    command -v rsyslogd >/dev/null 2>&1 && rsyslogd -N1 >/dev/null 2>&1 && ok="yes"
    for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      line=$(cat "$f")
      if ext_comment_lines "$f" "logging6" ext6_rsyslog_listen_bad; then ch=1; files+=("$f"); prev+=("$line"); fi
    done
    if [ "$ch" -eq 1 ]; then
      if [ "$ok" = "yes" ] && ! rsyslogd -N1 >/dev/null 2>&1; then
        for ch in "${!files[@]}"; do printf '%s\n' "${prev[$ch]}" > "${files[$ch]}"; done
        ext_todo "logging6" "rsyslog accepts log messages from the network - switch the imtcp/imudp lines off by hand (${files[*]})"
      else
        systemctl try-restart rsyslog >/dev/null 2>&1 || true
      fi
    fi
  fi
  line=$(grep -RhsE '^[[:space:]]*[^#$[:space:]][^#]*[[:space:]]@@?[][A-Za-z0-9.:-]+' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null | head -n 3 | tr '\n' ' ')
  [ -n "$line" ] && ext_todo "logging6" "Logs are sent to another computer - remove the line unless the README asks for it: ${line:0:200}"
  return 0
}

ext6_sudo_default_bad() {
  local low="${1,,}"
  low="${low#"${low%%[![:space:]]*}"}"
  [[ "$low" == defaults* ]] || return 1
  [[ "$low" =~ (!tty_tickets|timestamp_type[[:space:]]*=[[:space:]]*\"?(global|ppid)|lecture[[:space:]]*=[[:space:]]*\"?never|!lecture|!requiretty|!log_|!mail_|!pam_session|!always_set_home|closefrom_override|!closefrom) ]]
}

ext6_sudo_defaults() {
  local f="$1" prev
  [ -f "$f" ] && [ ! -L "$f" ] || return 0
  prev=$(cat "$f")
  ext_comment_lines "$f" "sudo6" ext6_sudo_default_bad || return 0
  visudo -cf "$f" >/dev/null 2>&1 && return 0
  printf '%s\n' "$prev" > "$f"
  ext_fail "sudo6" "visudo rejected the change to $f; restored"
}

# --- CPX6-1: programs behind /etc/alternatives, sudo plugins, binfmt handlers --------------------------------
ext6_sudoconf_bad() {
  local kw a b p
  read -r kw a b _ <<< "$1"
  case "$kw" in
    Plugin) p="$b" ;;
    Path) p="$b" ;;
    Set) [ "$a" = "disable_coredump" ] && [ "$b" = "false" ]; return $? ;;
    *) return 1 ;;
  esac
  [ -n "$p" ] || return 1
  if [[ "$p" != /* ]]; then
    for a in /usr/libexec/sudo /usr/lib/sudo; do [ -f "$a/$p" ] && { p="$a/$p"; break; }; done
    [[ "$p" == /* ]] || return 1
  fi
  [ -e "$p" ] || return 1
  ! ext_pkg_owned "$p" && ! ext_pkg_owned "$(readlink -f -- "$p" 2>/dev/null)"
}

ext6_swapped_programs() {
  echo -e "\n${CPX_CYAN}--- CPX6: swapped programs, sudo plugins, file-type handlers ---${N}"
  local f n t r prev
  for f in /etc/alternatives/*; do
    [ -L "$f" ] || continue
    n="${f##*/}"
    t=$(readlink -- "$f" 2>/dev/null)
    r=$(readlink -f -- "$f" 2>/dev/null)
    case "$t|$r" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*|/run/user/*|*'|/tmp/'*|*'|/var/tmp/'*|*'|/dev/shm/'*|*'|/home/'*|*'|/root/'*|*'|/run/user/'*) ;;
      *) [ -f "$r" ] && ! ext_pkg_owned "$r" && ext_file_has_backdoor "$r" || continue ;;
    esac
    ext_tool_required "$t" && continue
    if ext_may_destroy; then
      update-alternatives --remove "$n" "$t" >/dev/null 2>&1
      update-alternatives --auto "$n" >/dev/null 2>&1
      if [ "$(readlink -- "$f" 2>/dev/null)" != "$t" ]; then
        ext_change "integrity6" "$n" "program link reset" "it pointed to $t"
        [ -f "$r" ] && ext_file_has_backdoor "$r" && ext_quarantine "$r" "program that replaced '$n'"
        continue
      fi
    fi
    ext_todo "integrity6" "The command '$n' runs $t - choose the right program: sudo update-alternatives --config $n"
  done
  f=/etc/sudo.conf
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    prev=$(cat "$f")
    if ext_comment_lines "$f" "sudo6" ext6_sudoconf_bad && ! sudo -V >/dev/null 2>&1; then
      printf '%s\n' "$prev" > "$f"
      ext_fail "sudo6" "sudo did not start with the changed $f; restored"
    fi
    ext_tighten 644 "$f" root:root
  fi
  t=0
  for f in /etc/binfmt.d/*.conf /usr/local/lib/binfmt.d/*.conf /run/binfmt.d/*.conf; do
    [ -f "$f" ] && ! ext_pkg_owned "$f" || continue
    ext_tool_required "${f##*/}" && continue
    if ext_may_destroy; then ext_quarantine "$f" "rule that starts a program for a file type (from no package)" && t=1
    else ext_todo "persistence6" "Rule that starts a program for a file type: $f"; fi
  done
  [ "$t" -eq 1 ] && systemctl restart systemd-binfmt.service >/dev/null 2>&1
  return 0
}

# --- CPX6-2: who may use the screen; accounts hidden from the login screen ------------------------------------
ext6_xhost_bad() {
  local low="${1,,}"
  low="${low#"${low%%[![:space:]]*}"}"
  case "$low" in ""|"#"*) return 1 ;; esac
  [[ "$low" =~ (^|[^a-z0-9_])xhost[[:space:]]+[+] ]] && [[ ! "$low" =~ xhost[[:space:]]+[+]?si:localuser: ]]
}

ext6_dm_tcp_bad() {
  local low="${1,,}"
  low="${low//[[:space:]]/}"
  case "$low" in
    "#"*) return 1 ;;
    xserver-allow-tcp=true|disallowtcp=false|xserver-command=*-listentcp*) return 0 ;;
  esac
  [[ "${1,,}" =~ ^[[:space:]]*xserver-command[[:space:]]*=.*[[:space:]]-ac([[:space:]]|$) ]]
}

ext6_screen_access() {
  echo -e "\n${CPX_CYAN}--- CPX6: screen access and hidden accounts ---${N}"
  local f h u uid sh line
  for f in /etc/X[0-9]*.hosts; do
    [ -f "$f" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$f" || continue
    if ext_may_destroy; then ext_quarantine "$f" "lets other computers use this screen"; else ext_todo "display6" "$f lets other computers use this screen"; fi
  done
  for f in /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf /etc/gdm3/custom.conf /etc/gdm3/daemon.conf; do
    [ -f "$f" ] && ext_comment_lines "$f" "display6" ext6_dm_tcp_bad
  done
  for f in /etc/X11/Xsession /etc/X11/Xsession.d/* /etc/X11/xinit/xinitrc /etc/X11/xinit/xinitrc.d/* /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc; do
    ext_shell_comment "$f" "display6" ext6_xhost_bad
  done
  while IFS= read -r h <&4; do
    for f in "$h/.xprofile" "$h/.xsessionrc" "$h/.xsession" "$h/.xinitrc" "$h/.profile" "$h/.bashrc" "$h/.bash_profile"; do
      ext_shell_comment "$f" "display6" ext6_xhost_bad
    done
    for f in "$h"/.config/autostart/*.desktop; do
      [ -f "$f" ] || continue
      line=$(grep -m 1 '^[[:space:]]*Exec=' "$f" 2>/dev/null)
      ext6_xhost_bad "${line#*=}" && ext_may_destroy && ext_quarantine "$f" "opens the screen to every user at login"
    done
  done 4< <(ext_homes)
  if ext_may_destroy && [ -n "${SUDO_USER:-}" ] && command -v xhost >/dev/null 2>&1; then
    timeout 5 runuser -u "$SUDO_USER" -- env DISPLAY="${DISPLAY:-:0}" xhost - >/dev/null 2>&1 || true
  fi
  for f in /var/lib/AccountsService/users/*; do
    [ -f "$f" ] || continue
    u="${f##*/}"
    IFS=: read -r _ _ uid _ _ _ sh <<< "$(getent passwd "$u" 2>/dev/null)"
    [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] && ext_is_login_shell "$sh" || continue
    grep -Eiq '^[[:space:]]*SystemAccount[[:space:]]*=[[:space:]]*true' "$f" || continue
    ext_ini_set "$f" User SystemAccount false display6
    ext_is_authorized "$u" || ext_todo "accounts6" "The account '$u' was hidden from the login screen - check that the README allows it"
  done
  return 0
}

# --- CPX6-3: servers that are hardly ever part of a README ----------------------------------------------------
# words the README may use | ports | units | packages to remove
CPX6_SERVERS='irc ircd|6660 6667 6697|unrealircd.service inspircd.service ngircd.service ircd-hybrid.service charybdis.service solanum.service znc.service|unrealircd inspircd ngircd ircd-hybrid ircd-irc2 charybdis solanum znc
jabber xmpp prosody ejabberd|5222 5269|prosody.service ejabberd.service|prosody ejabberd
icecast shoutcast streaming|8000|icecast2.service|icecast2
music mpd|6600|mpd.service mpd.socket shairport-sync.service|mpd shairport-sync
mumble murmur|64738|mumble-server.service|mumble-server
teamspeak ts3|9987 30033|teamspeak.service teamspeak3.service ts3server.service|
minecraft bedrock paper spigot|25565 19132|minecraft.service minecraft-server.service minecraftd.service spigot.service paper.service bedrock.service|minecraft-server
gameserver factorio valheim terraria csgo steamcmd|27015 7777 34197|factorio.service valheim.service terraria.service csgo.service gameserver.service|steamcmd bzflag-server freeciv-server minetest-server xonotic-server openarena-server assaultcube-server wesnoth-server
asterisk voip sip freeswitch kamailio|5060 5061|asterisk.service freeswitch.service kamailio.service|asterisk
distcc|3632|distcc.service distccd.service|distcc
netdata|19999|netdata.service|netdata
ntop|3000|ntopng.service ntop.service|ntopng ntop
mqtt mosquitto|1883 8883|mosquitto.service|mosquitto
dlna minidlna media|8200|minidlna.service gerbera.service|minidlna gerbera
radius|1812 1813|freeradius.service|
turn stun coturn|3478 5349|coturn.service|coturn
git-daemon gitdaemon|9418|git-daemon.service|git-daemon-run git-daemon-sysvinit
rwho rusers|513|rwhod.service rusersd.service rstatd.service|rwhod rwho rusersd rstatd
rinetd redir|0|rinetd.service redir.service sslh.service|rinetd redir
webcam motion camera|8081|motion.service zoneminder.service|motion
iscsi tgt|3260|tgt.service iscsitarget.service|tgt
autofs automount|0|autofs.service|autofs
scanner sane|6566|saned.socket saned.service|
x2go|0|x2goserver.service x2gocleansessions.service|
jupyter notebook code-server|8888 8080|jupyter.service jupyterhub.service jupyter-notebook.service jupyter-lab.service code-server.service|
haproxy balancer varnish|0|haproxy.service varnish.service|
nagios nrpe zabbix munin monitoring|5666 10050 4949|nagios-nrpe-server.service nrpe.service zabbix-agent.service zabbix-agent2.service munin-node.service|
couchdb neo4j etcd consul vault|5984 7474 2379 8500 8200|couchdb.service neo4j.service etcd.service consul.service vault.service nomad.service|
gopher finger daytime|70 79 13|pygopherd.service gophernicus.socket|pygopherd gophernicus
tinc softether|655|tinc.service softether-vpnserver.service|tinc'

ext6_rare_servers() {
  echo -e "\n${CPX_CYAN}--- CPX6: chat, media, game, VoIP and monitoring servers ---${N}"
  local words ports units pkgs p keep
  local -A inst=()
  while IFS= read -r p <&3; do [ -n "$p" ] && inst[$p]=1; done 3< <(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 2>/dev/null | awk '$2 ~ /^ii/ {print $1}')
  while IFS='|' read -r words ports units pkgs <&5; do
    [ -n "$words" ] || continue
    # shellcheck disable=SC2086
    ext6_wanted $words && continue
    keep="no"
    for p in $ports; do { ext_port_readme_allowed "$p" tcp || ext_port_readme_allowed "$p" udp; } && keep="yes"; done
    case "$words" in haproxy*|jupyter*) [ "${REQ_WEB:-no}" = "yes" ] && keep="yes" ;; tinc*|turn*) [ "${REQ_VPN:-no}" = "yes" ] && keep="yes" ;; esac
    if [ "$keep" = "yes" ]; then ext_note "services6" "Kept because the README opens its port: $words"; continue; fi
    for p in $units; do ext_svc_off "$p" "server the README does not mention (${words%% *})"; done
    for p in $pkgs; do
      [ -n "${inst[$p]+x}" ] || continue
      if ext_may_destroy; then ext_purge_pkg "$p"; else ext_todo "packages6" "Server software the README does not mention: $p"; fi
    done
  done 5<<< "$CPX6_SERVERS"
  return 0
}

# --- CPX6-4: settings of web applications ----------------------------------------------------------------------
ext6_web_apps() {
  local f d
  local -a roots=()
  mapfile -t roots < <(ext_webroots)
  [ -d /etc/phpmyadmin ] && roots+=(/etc/phpmyadmin)
  [ "${#roots[@]}" -gt 0 ] || return 0
  echo -e "\n${CPX_CYAN}--- CPX6: phpMyAdmin, Joomla, Drupal, Nextcloud, Laravel ---${N}"
  while IFS= read -r -d '' f <&3; do
    d="${f%/*}"
    case "${f##*/}" in
      config.inc.php)
        grep -q "cfg\[" "$f" || continue
        ext6_sed "$f" "web6" "phpMyAdmin refuses empty passwords" ext6_php_ok "s/^([^#]*\[['\"]AllowNoPassword['\"]\][[:space:]]*=[[:space:]]*)(true|TRUE|1)/\1false/"
        ext6_sed "$f" "web6" "phpMyAdmin asks for a login" ext6_php_ok "s/^([^#]*\[['\"]auth_type['\"]\][[:space:]]*=[[:space:]]*)['\"]config['\"]/\1'cookie'/"
        ext6_web_conf "$f"
        [ -d "$d/setup" ] && ! ext_pkg_owned "$d/setup" && ext_may_destroy && ext_quarantine "$d/setup" "phpMyAdmin setup pages" ;;
      configuration.php)
        grep -q 'class JConfig' "$f" || continue
        ext6_sed "$f" "web6" "Joomla debug output off" ext6_php_ok -e "s/^([[:space:]]*(public|var)[[:space:]]+[$]debug[[:space:]]*=[[:space:]]*)['\"]?(1|true)['\"]?;/\1'0';/" \
          -e "s/^([[:space:]]*(public|var)[[:space:]]+[$]error_reporting[[:space:]]*=[[:space:]]*)['\"](maximum|development|simple|-1)['\"];/\1'none';/"
        ext6_web_conf "$f"
        [ -d "$d/installation" ] && ext_may_destroy && ext_quarantine "$d/installation" "leftover Joomla installer (anyone could set the site up again)" ;;
      settings.php)
        case "$f" in */sites/*) ;; *) continue ;; esac
        ext6_sed "$f" "web6" "Drupal update page needs an admin" ext6_php_ok "s/^([^#*]*update_free_access['\"]?[]]?[[:space:]]*=[[:space:]]*)(TRUE|true)/\1FALSE/"
        ext6_web_conf "$f" ;;
      config.php)
        grep -q '[$]CONFIG' "$f" || continue
        ext6_sed "$f" "web6" "Nextcloud/ownCloud debug mode off" ext6_php_ok "s/^([[:space:]]*['\"]debug['\"][[:space:]]*=>[[:space:]]*)true/\1false/"
        ext6_web_conf "$f" ;;
      .env)
        ext6_sed "$f" "web6" "application debug mode off" "" "s/^([[:space:]]*APP_DEBUG[[:space:]]*=[[:space:]]*)(true|1|TRUE|True)[[:space:]]*$/\1false/"
        ext6_web_conf "$f" ;;
    esac
  done 3< <(find -H "${roots[@]}" -xdev -maxdepth 7 -type f \( -name config.inc.php -o -name configuration.php -o -name settings.php -o -name config.php -o -name .env \) -print0 2>/dev/null)
  return 0
}

# --- CPX6-5: containers with full control over the computer ----------------------------------------------------
ext6_containers() {
  command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null || return 0
  echo -e "\n${CPX_CYAN}--- CPX6: containers with full control over the computer ---${N}"
  local id name priv pid binds why
  while IFS='|' read -r id name priv pid binds <&3; do
    [ -n "$id" ] || continue
    why=""
    [ "$priv" = "true" ] && why="runs privileged"
    [ "$pid" = "host" ] && why="${why:+$why, }sees all processes of the computer"
    case " $binds " in *[[:space:][]/:*|*"/var/run/docker.sock"*|*"/run/docker.sock"*|*[[:space:][]/etc:*|*[[:space:][]/root:*) why="${why:+$why, }can write to the computer's own files" ;; esac
    [ -n "$why" ] || continue
    if ext_may_destroy && ! ext6_wanted docker container "${name#/}"; then
      docker update --restart=no "$id" >/dev/null 2>&1
      docker stop -t 5 "$id" >/dev/null 2>&1 && { ext_change "docker6" "container ${name#/}" "stopped" "$why"; continue; }
    fi
    ext_todo "docker6" "Container '${name#/}' $why - remove it unless the README needs it: sudo docker rm -f ${name#/}"
  done 3< <(timeout 20 docker ps -q 2>/dev/null | xargs -r timeout 30 docker inspect -f '{{.Id}}|{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{.HostConfig.Binds}}' 2>/dev/null)
  return 0
}

# --- CPX6-6: small settings -------------------------------------------------------------------------------------
ext6_chrony_bad() {
  local kw
  read -r kw _ <<< "${1,,}"
  case "$kw" in allow|cmdallow|bindcmdaddress) return 0 ;; esac
  return 1
}

ext6_small_settings() {
  echo -e "\n${CPX_CYAN}--- CPX6: APT signatures, SSH key exchange groups, time server, PHP-FPM ---${N}"
  local f tmp svc ch
  f=/etc/apt/apt.conf.d/zz-cpx-secure
  if [ -d /etc/apt/apt.conf.d ] && [ ! -f "$f" ]; then
    {
      echo '// CyberPatriot: only signed package lists and packages'
      echo 'APT::Get::AllowUnauthenticated "false";'
      echo 'Acquire::AllowInsecureRepositories "false";'
      echo 'Acquire::AllowWeakRepositories "false";'
      echo 'Acquire::AllowDowngradeToInsecureRepositories "false";'
    } > "$f"
    chmod 644 "$f"
    if command -v apt-config >/dev/null 2>&1 && ! apt-config dump >/dev/null 2>&1; then rm -f "$f"; ext_fail "apt6" "APT rejected $f; removed"
    else ext_change "apt6" "$f" "created" "unsigned package sources are refused"; fi
  fi
  f=/etc/ssh/moduli
  if [ -f "$f" ] && awk '$5 ~ /^[0-9]+$/ && $5 < 3071 { bad = 1 } $5 ~ /^[0-9]+$/ && $5 >= 3071 { good = 1 } END { exit !(bad && good) }' "$f"; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null)
    if [ -n "$tmp" ] && awk '$5 !~ /^[0-9]+$/ || $5 >= 3071' "$f" > "$tmp" && [ -s "$tmp" ]; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      ext_change "ssh6" "$f" "removed short key-exchange groups" "shorter than 3072 bits"
    fi
    rm -f "$tmp"
  fi
  if ! ext6_wanted ntp chrony timeserver && ! ext_port_readme_allowed 123 udp; then
    for f in /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf; do
      [ -f "$f" ] && ext_comment_lines "$f" "ntp6" ext6_chrony_bad && systemctl try-restart chrony >/dev/null 2>&1
    done
  fi
  for f in /etc/php/*/fpm/pool.d/*.conf; do
    [ -f "$f" ] || continue
    ch=0
    ext6_sed "$f" "php6" "PHP no longer runs as root" "" 's/^([[:space:]]*(user|group)[[:space:]]*=[[:space:]]*)root[[:space:]]*$/\1www-data/' && ch=1
    ext6_sed "$f" "php6" "PHP-FPM listens on this computer only" "" 's/^([[:space:]]*listen[[:space:]]*=[[:space:]]*)((0[.]0[.]0[.]0|[*]|[[]::[]]):)?([0-9]+)[[:space:]]*$/\1127.0.0.1:\4/' && ch=1
    ext6_sed "$f" "php6" "only .php files run as PHP" "" 's/^([[:space:]]*security[.]limit_extensions[[:space:]]*=).*$/\1 .php .phar/' && ch=1
    [ "$ch" -eq 1 ] || continue
    svc="php$(printf '%s' "$f" | cut -d/ -f4)-fpm"
    systemctl is-active --quiet "$svc" 2>/dev/null || continue
    if ! systemctl restart "$svc" >/dev/null 2>&1; then
      ext_restore "$f"
      systemctl restart "$svc" >/dev/null 2>&1
      ext_fail "php6" "$svc did not start with the changed $f; restored"
    fi
  done
  return 0
}

sec_ext6_aggressive() {
  local step
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  [ "${CPX_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${Y}=== Extension Pack v6 (CPX6): more servers, screen access, swapped programs, web apps ===${N}"
  for step in ext6_swapped_programs ext6_screen_access ext6_rare_servers ext6_web_apps ext6_containers ext6_small_settings; do
    "$step" || ext_fail "$step" "CPX6 step reported an error"
  done
  CPX6_RAN="yes"
  log "[CPX6] finished (totals: $CPX_CHANGES changes, $CPX_TODOS to check, $CPX_FAILS failures)"
  return 0
}

sec_ext6_health() {
  local out="" u last maxd today f p="$CPX_HC_PASS" q="$CPX_HC_FAIL"
  [ "${CPX6_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== Extension Pack v6 (CPX6) read-back verification ===${N}"
  today=$(( $(date +%s) / 86400 ))
  while IFS=: read -r u _ last _ maxd _ <&3; do
    [[ "$last" =~ ^[0-9]+$ ]] && [[ "$maxd" =~ ^[0-9]+$ ]] && [ "$last" -gt 0 ] || continue
    [ $((last + maxd)) -lt "$today" ] && ext_is_authorized "$u" && out="$out $u"
  done 3< <(getent shadow 2>/dev/null)
  if [ -z "$out" ]; then ext_hc "No README account has an expired password" PASS; else ext_hc "No README account has an expired password" FAIL "$out"; fi
  if command -v apt-config >/dev/null 2>&1; then
    out=$(apt-config dump 2>/dev/null | grep -Ei '(AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|AllowWeakRepositories)[[:space:]]+"(true|1|yes)"' | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "APT accepts signed packages only" PASS; else ext_hc "APT accepts signed packages only" FAIL "$out"; fi
  fi
  out=""
  for f in /etc/alternatives/*; do
    case "$(readlink -f -- "$f" 2>/dev/null)" in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*) out="$out ${f##*/}" ;; esac
  done
  if [ -z "$out" ]; then ext_hc "No system command points into a temporary or home folder" PASS; else ext_hc "No system command points into a temporary or home folder" FAIL "$out"; fi
  out=$(grep -lsEi '^[[:space:]]*(xserver-allow-tcp[[:space:]]*=[[:space:]]*true|DisallowTCP[[:space:]]*=[[:space:]]*false)' /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf /etc/gdm3/*.conf 2>/dev/null | tr '\n' ' ')
  if [ -z "$out" ]; then ext_hc "The screen accepts no network connections" PASS; else ext_hc "The screen accepts no network connections" FAIL "$out"; fi
  if command -v rsyslogd >/dev/null 2>&1 && [ -f /etc/rsyslog.conf ]; then
    if rsyslogd -N1 >/dev/null 2>&1; then ext_hc "rsyslog settings are valid" PASS; else ext_hc "rsyslog settings are valid" FAIL "run rsyslogd -N1"; fi
  fi
  if command -v apache2ctl >/dev/null 2>&1 && [ -f /etc/apache2/apache2.conf ]; then
    if apache2ctl configtest >/dev/null 2>&1; then ext_hc "Apache settings are valid" PASS; else ext_hc "Apache settings are valid" FAIL "run apache2ctl configtest"; fi
  fi
  if command -v nginx >/dev/null 2>&1 && [ -f /etc/nginx/nginx.conf ]; then
    if nginx -t >/dev/null 2>&1; then ext_hc "Nginx settings are valid" PASS; else ext_hc "Nginx settings are valid" FAIL "run nginx -t"; fi
  fi
  echo "  CPX6 Verification: $((CPX_HC_PASS - p)) passed, $((CPX_HC_FAIL - q)) failed"
  [ -s "$CPX_NOTES" ] && echo "  Other things worth knowing: $CPX_NOTES"
  log "[CPX6] verification: $((CPX_HC_PASS - p)) passed, $((CPX_HC_FAIL - q)) failed"
  return 0
}

# =====================================================================
# EXTENSION PACK V7 (CPX7): VM safety net + more servers, web apps and persistence tricks
# =====================================================================
CPX7_REPORT="$CPX_DIR/safety.txt"
CPX7_OK=0; CPX7_FIXED=0; CPX7_BAD=0
CPX7_READY="no"; CPX7_RAN="no"; CPX7_SUDO_OK="no"; CPX7_VISUDO_OK="no"; CPX7_LOGIN_OK="no"; CPX7_ROUTE="no"; CPX7_DNS="no"
CPX7_FSTAB_OK="no"; CPX7_TARGET=""; CPX7_KERNELS=0; CPX7_NEED=" "; CPX7_STOPPING="no"
CPX7_SAFE_PATHS="/etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/security /etc/login.defs /etc/nsswitch.conf
  /etc/fstab /etc/crypttab /etc/default/grub /etc/default/grub.d /boot/grub/grub.cfg /etc/modprobe.d /etc/modules /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.cache
  /etc/profile /etc/bash.bashrc /etc/environment /etc/hosts /etc/hostname /etc/resolv.conf /etc/netplan /etc/network/interfaces /etc/NetworkManager /etc/systemd/network
  /etc/lightdm /etc/gdm3 /etc/sddm.conf /etc/sddm.conf.d /etc/X11/default-display-manager /etc/dbus-1 /etc/polkit-1"
CPX7_UNITS="systemd-logind.service dbus.service dbus-broker.service polkit.service systemd-udevd.service systemd-journald.service accounts-daemon.service udisks2.service
  lightdm.service gdm3.service gdm.service sddm.service NetworkManager.service systemd-networkd.service networking.service systemd-resolved.service wpa_supplicant.service
  open-vm-tools.service vmtoolsd.service vboxadd.service vboxadd-service.service virtualbox-guest-utils.service vboxservice.service qemu-guest-agent.service
  spice-vdagentd.service spice-vdagentd.socket hv-kvp-daemon.service walinuxagent.service prltoolsd.service xe-daemon.service"
CPX7_SUID="/usr/bin/sudo /usr/bin/su /bin/su /usr/bin/passwd /usr/sbin/unix_chkpwd /sbin/unix_chkpwd /usr/lib/dbus-1.0/dbus-daemon-launch-helper
  /usr/lib/policykit-1/polkit-agent-helper-1 /usr/libexec/polkit-agent-helper-1 /usr/lib/polkit-1/polkit-agent-helper-1 /usr/lib/xorg/Xorg.wrap"

# --- CPX7-0: before the first change ---------------------------------------------------------------------------
ext7_ok()  { CPX7_OK=$((CPX7_OK + 1)); printf 'OK\t%s\n' "$1" >> "$CPX7_REPORT" 2>/dev/null; return 0; }
ext7_fix() { CPX7_FIXED=$((CPX7_FIXED + 1)); printf 'REPAIRED\t%s\n' "$1" >> "$CPX7_REPORT" 2>/dev/null; ext_change "vm-safety" "$1" "repaired" "${2:-}"; return 0; }
ext7_bad() { CPX7_BAD=$((CPX7_BAD + 1)); printf 'CHECK\t%s\n' "$1" >> "$CPX7_REPORT" 2>/dev/null; ext_todo "vm-safety" "$1"; return 0; }

# Free kilobytes on the disk that holds $1; empty when unknown.
ext7_free_k() { df -Pk "$1" 2>/dev/null | awk 'NR == 2 && $4 ~ /^[0-9]+$/ {print $4}'; }

ext7_has_route() { ip route show default 2>/dev/null | grep -q .; }
ext7_dns_works() {
  local h
  for h in deb.debian.org archive.ubuntu.com packages.linuxmint.com; do timeout 4 getent ahosts "$h" >/dev/null 2>&1 && return 0; done
  return 1
}

ext7_unit_states() {
  local u
  # shellcheck disable=SC2086
  for u in $CPX7_UNITS $(systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei '^(ccs|cyberpatriot)' | tr '\n' ' '); do
    ext_unit_exists "$u" || continue
    printf '%s %s %s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null | head -n 1)" "$(systemctl is-active "$u" 2>/dev/null | head -n 1)"
  done
}

# Would a normal login of $1 be let in? (runs the account and session rules, needs no password)
ext7_login_ok() {
  [ -n "$1" ] || return 0
  command -v su >/dev/null 2>&1 || return 0
  timeout 15 su -s /bin/sh "$1" -c 'exit 0' >/dev/null 2>&1 < /dev/null
}

ext7_login_user() { if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then printf '%s\n' "$SUDO_USER"; else echo root; fi; }

ext7_need_space() {
  local k i
  k=$(ext7_free_k /)
  [ -n "$k" ] || return 0
  if [ "$k" -lt 524288 ]; then
    warn "Only $((k / 1024)) MB free on the system disk - clearing downloaded package files first"
    command apt-get clean >/dev/null 2>&1
    k=$(ext7_free_k /); k="${k:-0}"
    if [ "$k" -lt 204800 ]; then
      journalctl --vacuum-size=100M >/dev/null 2>&1
      k=$(ext7_free_k /); k="${k:-0}"
    fi
  fi
  i=$(df -Pi / 2>/dev/null | awk 'NR == 2 && $2 > 0 && $4 ~ /^[0-9]+$/ {print $4}')
  if [ "$k" -lt 61440 ] || { [ -n "$i" ] && [ "$i" -lt 500 ]; }; then
    err "The system disk is full ($((k / 1024)) MB free). Editing login and boot files now could leave the VM unable to start."
    echo "Nothing was changed. Look for big files with:  sudo du -xh / | sort -h | tail -n 20" >&2
    echo "Delete one you do not need, then run this script again." >&2
    exit 1
  fi
  return 0
}

ext7_preflight() {
  local p t="/etc/.cpx-write-test.$$" m s="$CPX_BACKUP_DIR/boot-safe"
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  [ "$CPX7_READY" = "yes" ] && return 0
  echo -e "\n${CPX_CYAN}--- VM safety: disk, login, boot and network state before the first change ---${N}"
  if ! { : > "$t"; } 2>/dev/null; then
    err "The system disk cannot be written to (often a disk error). Restart the VM or go back to a snapshot, then run this script again."
    exit 1
  fi
  rm -f "$t"
  ext7_need_space
  m=$(awk '/^(MemAvailable|SwapFree):/ {s += $2} END {print s + 0}' /proc/meminfo 2>/dev/null)
  [[ "$m" =~ ^[0-9]+$ ]] && [ "$m" -gt 0 ] && [ "$m" -lt 409600 ] && warn "Little free memory ($((m / 1024)) MB) - close the browser and other programs while this runs"
  mkdir -p "$s" 2>/dev/null && chmod 700 "$s" 2>/dev/null
  for p in $CPX7_SAFE_PATHS; do
    { [ -e "$p" ] || [ -L "$p" ]; } || continue
    mkdir -p "$s${p%/*}" 2>/dev/null
    cp -a -- "$p" "$s$p" 2>/dev/null
  done
  : > "$CPX7_REPORT" 2>/dev/null
  CPX7_TARGET=$(systemctl get-default 2>/dev/null | head -n 1)
  ext7_unit_states > "$s/units.txt" 2>/dev/null
  for p in $CPX7_SUID; do [ -f "$p" ] && [ ! -L "$p" ] && stat -c '%a %U:%G %n' -- "$p" 2>/dev/null; done > "$s/suid.txt" 2>/dev/null
  CPX7_KERNELS=$(ext7_kernels | grep -c .)
  visudo -c >/dev/null 2>&1 && CPX7_VISUDO_OK="yes"
  sudo -n true >/dev/null 2>&1 < /dev/null && CPX7_SUDO_OK="yes"
  ext7_login_ok "$(ext7_login_user)" && CPX7_LOGIN_OK="yes"
  command -v findmnt >/dev/null 2>&1 && findmnt --verify >/dev/null 2>&1 && CPX7_FSTAB_OK="yes"
  ext7_has_route && CPX7_ROUTE="yes"
  ext7_dns_works && CPX7_DNS="yes"
  CPX7_READY="yes"
  # A closed terminal window no longer stops the script half way; Ctrl+C leaves the VM in a good state.
  trap '' HUP
  trap ext7_on_stop INT TERM
  log "[CPX7] copies of the login and boot files are in $s"
  return 0
}

ext7_on_stop() {
  trap '' INT TERM
  [ "$CPX7_STOPPING" = "yes" ] && return 0
  CPX7_STOPPING="yes"
  echo
  warn "Stopped early. Checking that the VM can still start, log in and go online (a few seconds)..."
  ext7_safety_check
  echo "Not everything was fixed yet - run the script again to finish."
  exit 130
}

# --- CPX7-1: after the last change ------------------------------------------------------------------------------
# Puts one file or folder back to the copy made before the first change.
ext7_put_back() {
  local f="$1" s="$CPX_BACKUP_DIR/boot-safe$1"
  { [ -e "$s" ] || [ -L "$s" ]; } || return 1
  command -v chattr >/dev/null 2>&1 && [ -f "$f" ] && chattr -ia -- "$f" 2>/dev/null
  if [ -d "$s" ] && [ ! -L "$s" ]; then mkdir -p "$f" && cp -a -- "$s/." "$f/" 2>/dev/null
  else rm -f -- "$f" 2>/dev/null; cp -a -- "$s" "$f" 2>/dev/null; fi
}

# success=N in a PAM stack may not land on a line that always refuses.
ext7_pam_jumps_ok() {
  awk '
    /^[ \t]*(#|$)/ { next }
    /^[ \t]*@include/ || /^[ \t]*-?(auth|account|password|session)[ \t]+(include|substack)[ \t]/ { mixed = 1; next }
    {
      l = $0; sub(/#.*/, "", l); sub(/^[ \t]*-?/, "", l)
      t = l; sub(/[ \t].*$/, "", t)
      sub(/^[^ \t]+[ \t]+/, "", l)
      if (substr(l, 1, 1) == "[") { c = l; sub(/\].*$/, "]", c); sub(/^\[[^]]*\][ \t]*/, "", l) }
      else { c = l; sub(/[ \t].*$/, "", c); sub(/^[^ \t]+[ \t]+/, "", l) }
      n[t]++; ctl[t, n[t]] = c; mod[t, n[t]] = l
    }
    END {
      if (mixed) exit 0
      for (t in n) for (i = 1; i <= n[t]; i++) if (match(ctl[t, i], /success=[0-9]+/)) {
        k = substr(ctl[t, i], RSTART + 8, RLENGTH - 8) + 0
        if (k > n[t] - i) exit 1
        j = i + k + 1
        if (j <= n[t] && (mod[t, j] ~ /pam_deny[.]so/ || mod[t, j] ~ /pam_faillock[.]so.*authfail/)) exit 1
      }
      exit 0
    }' "$1"
}

# Prints what is wrong with a PAM file (status 0 = something is wrong).
ext7_pam_bad() {
  local f="$1" d="${1%/*}" line prev="" ctl mod
  local re='^(-?)(auth|account|password|session)[[:space:]]+(\[[^]]*\]|[^[:space:]]+)[[:space:]]+([^[:space:]]+)'
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    line="$prev$line"; prev=""
    if [[ "$line" == *'\' ]]; then prev="${line%\\} "; continue; fi
    line="${line%%#*}"; line="${line#"${line%%[![:space:]]*}"}"
    [ -n "$line" ] || continue
    if [[ "$line" =~ ^@include[[:space:]]+([^[:space:]]+) ]]; then
      [ -f "$d/${BASH_REMATCH[1]}" ] || { echo "includes the missing file ${BASH_REMATCH[1]}"; return 0; }
      continue
    fi
    [[ "$line" =~ $re ]] || continue
    ctl="${BASH_REMATCH[3]}"; mod="${BASH_REMATCH[4]}"
    case "$ctl" in
      include|substack) [ -f "$d/$mod" ] || [ -f "$mod" ] || { echo "includes the missing file $mod"; return 0; }; continue ;;
      optional) continue ;;
    esac
    [ -n "${BASH_REMATCH[1]}" ] || [[ "${BASH_REMATCH[3]}" == *module_unknown=ignore* ]] && continue
    if [[ "$mod" == /* ]]; then [ -f "$mod" ] || { echo "needs the missing module $mod"; return 0; }
    else ext_pam_module_path "$mod" >/dev/null || { echo "needs the missing module $mod"; return 0; }; fi
  done 3< "$f"
  ext7_pam_jumps_ok "$f" || { echo "a correct password would be refused"; return 0; }
  return 1
}

ext7_check_pam() {
  local f why s="$CPX_BACKUP_DIR/boot-safe" n=0 u
  for f in /etc/pam.d/*; do
    [ -f "$f" ] || continue
    case "$f" in *.dpkg-*|*.ucf-*|*~|*.cpbak|*.bak) continue ;; esac
    n=$((n + 1))
    why=$(ext7_pam_bad "$f") || continue
    if [ -f "$s$f" ] && ! cmp -s "$s$f" "$f" && ! ext7_pam_bad "$s$f" >/dev/null && ext7_put_back "$f"; then ext7_fix "$f put back to the earlier version" "$why"
    else ext7_bad "$f $why - logging in with that service may fail"; fi
  done
  u=$(ext7_login_user)
  if [ "$CPX7_LOGIN_OK" = "yes" ] && ! ext7_login_ok "$u"; then
    ext7_put_back /etc/pam.d; ext7_put_back /etc/security
    if ext7_login_ok "$u"; then ext7_fix "login rules (PAM) put back to the earlier version" "$u could no longer log in"
    else
      ext7_put_back /etc/nsswitch.conf; ext7_put_back /etc/login.defs
      if ext7_login_ok "$u"; then ext7_fix "/etc/nsswitch.conf put back" "$u could no longer log in"
      else ext7_bad "A test login of $u fails - keep this window open and test 'su - $u' before you restart"; fi
    fi
  else ext7_ok "login rules: $n PAM files checked, test login of $u works"; fi
}

ext7_check_sudo() {
  local f
  command -v visudo >/dev/null 2>&1 || return 0
  if ! visudo -c >/dev/null 2>&1; then
    if [ "$CPX7_VISUDO_OK" = "yes" ] && ext7_put_back /etc/sudoers && ext7_put_back /etc/sudoers.d && visudo -c >/dev/null 2>&1; then
      ext7_fix "sudo settings put back to the earlier version" "visudo reported an error"
    else ext7_bad "visudo -c reports an error in the sudo settings"; fi
  fi
  if [ "$CPX7_SUDO_OK" = "yes" ] && ! sudo -n true >/dev/null 2>&1 < /dev/null; then
    f=/etc/sudoers
    if ! grep -Eq '^[[:space:]]*root[[:space:]]+ALL=' "$f"; then
      printf 'root ALL=(ALL:ALL) ALL\n' >> "$f"
      visudo -c >/dev/null 2>&1 || ext7_put_back "$f"
    fi
    if sudo -n true >/dev/null 2>&1 < /dev/null; then ext7_fix "sudo works again"; else ext7_bad "sudo no longer works - keep this window open and check /etc/sudoers and /etc/pam.d/sudo"; fi
  else ext7_ok "sudo settings are valid"; fi
}

# usable = has a password, not locked, not expired, has a shell
ext7_can_login() {
  local h e sh today
  h=$(getent shadow "$1" 2>/dev/null | cut -d: -f2); e=$(getent shadow "$1" 2>/dev/null | cut -d: -f8)
  sh=$(getent passwd "$1" 2>/dev/null | cut -d: -f7)
  today=$(( $(date +%s) / 86400 ))
  case "$h" in ''|'!'*|'*'*) return 1 ;; esac
  case "$sh" in */nologin|*/false) return 1 ;; esac
  [[ "$e" =~ ^[0-9]+$ ]] && [ "$e" -le "$today" ] && return 1
  return 0
}

ext7_check_admin() {
  local u op="" h found=""
  [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && getent passwd "$SUDO_USER" >/dev/null 2>&1 && op="$SUDO_USER"
  for u in $(getent group sudo admin wheel 2>/dev/null | cut -d: -f4 | tr ',' ' '); do ext7_can_login "$u" && found="$found $u"; done
  if [ -n "$op" ]; then
    h=$(getent shadow "$op" 2>/dev/null | cut -d: -f2)
    if ! ext7_can_login "$op" && ext7_shadow_was_usable "$op"; then
      case "$h" in '!'[!\*!]*) usermod -U "$op" >/dev/null 2>&1 ;; esac
      usermod -e '' "$op" >/dev/null 2>&1
      ext7_can_login "$op" && ext7_fix "account $op unlocked" "it is the account you are using"
    fi
  fi
  if [ -n "$found" ]; then ext7_ok "administrators who can log in:$found"
  elif [ -n "$op" ] && ext7_can_login "$op" && getent group sudo >/dev/null 2>&1 && usermod -aG sudo "$op" >/dev/null 2>&1; then
    ext7_fix "$op is an administrator again" "no administrator was left"
  elif ext7_can_login root; then ext7_ok "root can log in"
  else ext7_bad "No administrator can log in with a password - before you close this window run: sudo passwd ${op:-NAME}"; fi
}
ext7_shadow_was_usable() {
  local h
  h=$(awk -F: -v u="$1" '$1 == u {print $2}' "$CPX_BACKUP_DIR/boot-safe/etc/shadow" 2>/dev/null)
  case "$h" in ''|'!'*|'*'*) return 1 ;; esac
  return 0
}

ext7_check_files() {
  local f bad="" p need m o cur
  awk -F: '$1 == "root" && $3 == 0 {ok = 1} END {exit !ok}' /etc/passwd 2>/dev/null || { ext7_put_back /etc/passwd && ext7_fix "/etc/passwd put back" "root was missing"; bad=1; }
  grep -q '^root:' /etc/shadow 2>/dev/null || { ext7_put_back /etc/shadow && ext7_fix "/etc/shadow put back" "root was missing"; bad=1; }
  grep -q '^root:' /etc/group 2>/dev/null || { ext7_put_back /etc/group && ext7_fix "/etc/group put back" "root was missing"; bad=1; }
  if [ -f /etc/nsswitch.conf ] && ! { grep -Eq '^[[:space:]]*passwd:.*(files|compat)' /etc/nsswitch.conf && grep -Eq '^[[:space:]]*shadow:.*(files|compat)' /etc/nsswitch.conf; }; then
    ext7_put_back /etc/nsswitch.conf && ext7_fix "/etc/nsswitch.conf put back" "local accounts were not looked up"; bad=1
  fi
  [ -x /bin/sh ] || { [ -x /bin/dash ] && ln -sf dash /bin/sh && ext7_fix "/bin/sh"; bad=1; }
  # programs and users must be able to read these; anything tighter breaks logins, the desktop or name lookups
  while read -r p need <&3; do
    [ -e "$p" ] || continue
    cur=$(stat -L -c %a -- "$p" 2>/dev/null); [[ "$cur" =~ ^[0-7]+$ ]] || continue
    [ $(( 8#$cur & 8#$need )) -eq $(( 8#$need )) ] && continue
    m=$(printf '%o' $(( 8#$cur | 8#$need )))
    chmod "$m" "$p" 2>/dev/null && ext7_fix "$p permissions" "$cur -> $m"; bad=1
  done 3<<'CPX7MODES'
/ 555
/etc 555
/usr 555
/usr/bin 555
/usr/sbin 555
/usr/lib 555
/usr/share 555
/var 555
/var/lib 555
/home 111
/run 555
/dev 555
/tmp 1777
/var/tmp 1777
/dev/shm 1777
/dev/null 666
/dev/zero 666
/dev/full 666
/dev/random 444
/dev/urandom 444
/dev/tty 666
/etc/passwd 444
/etc/group 444
/etc/nsswitch.conf 444
/etc/hosts 444
/etc/resolv.conf 444
/etc/login.defs 444
/etc/profile 444
/etc/bash.bashrc 444
/etc/environment 444
/etc/shells 444
/etc/machine-id 444
/etc/localtime 444
/etc/fstab 444
/etc/ld.so.cache 444
/etc/ld.so.conf 444
/etc/pam.d 555
/etc/security 555
/etc/default 555
/etc/X11 555
/etc/ssl/certs 555
/usr/bin/sudo 111
CPX7MODES
  for p in / /etc /usr /var /bin /sbin; do
    [ -d "$p" ] || continue
    o=$(stat -L -c %u -- "$p" 2>/dev/null)
    [ -z "$o" ] || [ "$o" = 0 ] || { chown root:root "$p" 2>/dev/null && ext7_fix "$p belongs to root again"; bad=1; }
  done
  if [ -e /dev/null ] && [ ! -c /dev/null ]; then rm -f /dev/null; mknod -m 666 /dev/null c 1 3 2>/dev/null && ext7_fix "/dev/null was an ordinary file"; bad=1; fi
  while read -r m o f <&3; do
    [ -f "$f" ] || continue
    cur=$(stat -c '%a %U:%G' -- "$f" 2>/dev/null)
    [ "$cur" = "$m $o" ] && continue
    # only bring back what login needs: the owner and a lost set-user/set-group bit
    [ $(( 8#$m & 8#6000 )) -ne 0 ] && [[ "$o" == root:* ]] || continue
    m=$(printf '%o' $(( 8#$m & ~8#022 )))
    [ $(( 8#${cur%% *} & 8#6000 )) -eq $(( 8#$m & 8#6000 )) ] && [ "${cur#* }" = "$o" ] && continue
    chown "$o" -- "$f" 2>/dev/null; chmod "$m" -- "$f" 2>/dev/null && ext7_fix "$f" "$cur -> $m $o"; bad=1
  done 3< "$CPX_BACKUP_DIR/boot-safe/suid.txt"
  [ -n "$bad" ] || ext7_ok "account files, folder permissions and login programs"
}

ext7_check_homes() {
  local u uid gid h f own m bad=""
  while IFS=: read -r u _ uid gid _ h _ <&3; do
    [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || continue
    case "$h" in /home/?*) ;; *) continue ;; esac
    [ -d "$h" ] && [ ! -L "$h" ] || continue
    ext_is_authorized "$u" || ext_is_operator "$u" || continue
    own=$(stat -c %u -- "$h" 2>/dev/null); m=$(stat -c %a -- "$h" 2>/dev/null)
    [ "$own" = "$uid" ] || { chown "$uid:$gid" -- "$h" 2>/dev/null && ext7_fix "$h belongs to $u again" "the desktop would not start"; bad=1; }
    [[ "$m" =~ ^[0-7]+$ ]] && [ $(( 8#$m & 8#700 )) -ne $(( 8#700 )) ] && { chmod u+rwx -- "$h" 2>/dev/null && ext7_fix "$h permissions" "$u could not use the folder"; bad=1; }
    for f in .Xauthority .ICEauthority .profile .bashrc .config .cache .local .dbus .gnupg .ssh; do
      [ -e "$h/$f" ] && [ ! -L "$h/$f" ] || continue
      [ "$(stat -c %u -- "$h/$f" 2>/dev/null)" = "$uid" ] && continue
      chown "$uid:$gid" -- "$h/$f" 2>/dev/null && ext7_fix "$h/$f belongs to $u again"; bad=1
    done
  done 3< /etc/passwd
  [ -n "$bad" ] || ext7_ok "home folders belong to their users"
}

ext7_kernels() {
  local k v
  for k in /boot/vmlinuz-*; do
    [ -f "$k" ] || continue
    v="${k#/boot/vmlinuz-}"
    case "$v" in *.old|*.dpkg-*|*.signed|*.unsigned|*rescue*) continue ;; esac
    printf '%s\n' "$v"
  done
}

ext7_check_boot() {
  local v n=0 k bad="" g=/boot/grub/grub.cfg s="$CPX_BACKUP_DIR/boot-safe"
  while IFS= read -r v <&3; do
    n=$((n + 1))
    [ -s "/boot/initrd.img-$v" ] && continue
    command -v update-initramfs >/dev/null 2>&1 && [ -d "/lib/modules/$v" ] || continue
    k=$(ext7_free_k /boot)
    bad=1
    if [ "${k:-0}" -gt 122880 ] && update-initramfs -c -k "$v" >/dev/null 2>&1 && [ -s "/boot/initrd.img-$v" ]; then ext7_fix "/boot/initrd.img-$v" "the start-up image of this kernel was missing"
    else ext7_bad "Kernel $v has no start-up image - run: sudo update-initramfs -c -k $v"; fi
  done 3< <(ext7_kernels)
  [ "$n" -eq 0 ] && [ "$CPX7_KERNELS" -gt 0 ] && { ext7_bad "No Linux kernel is left in /boot - do not restart. Run: sudo apt-get install --reinstall linux-image-$(uname -r)"; bad=1; }
  if [ -f /etc/default/grub ] && ! bash -n /etc/default/grub 2>/dev/null; then
    ext7_put_back /etc/default/grub && ext7_fix "/etc/default/grub put back" "it had a syntax error"; bad=1
  fi
  if [ -s "$s$g" ] && ! ext7_grub_ok "$g"; then
    bad=1
    command -v update-grub >/dev/null 2>&1 && update-grub >/dev/null 2>&1
    if ext7_grub_ok "$g"; then ext7_fix "$g" "start menu written again"
    elif ext7_put_back "$g" && ext7_grub_ok "$g"; then ext7_fix "$g put back to the earlier version"
    else ext7_bad "$g looks damaged - run: sudo update-grub"; fi
  fi
  [ -n "$bad" ] || ext7_ok "boot files ($n kernels)"
}
ext7_grub_ok() {
  [ -s "$1" ] && grep -Eq '^[[:space:]]*(linux|linux16|linuxefi|configfile|blscfg)([[:space:]]|$)' "$1" || return 1
  command -v grub-script-check >/dev/null 2>&1 || return 0
  grub-script-check "$1" >/dev/null 2>&1
}

ext7_check_fstab() {
  local s="$CPX_BACKUP_DIR/boot-safe/etc/fstab" f=/etc/fstab
  [ -f "$f" ] || { [ -f "$s" ] && ext7_put_back "$f" && ext7_fix "$f put back" "it was missing"; return 0; }
  if [ -f "$s" ] && ! cmp -s "$s" "$f"; then
    if { awk '$1 !~ /^#/ && $2 == "/" {ok = 1} END {exit !ok}' "$s" && ! awk '$1 !~ /^#/ && $2 == "/" {ok = 1} END {exit !ok}' "$f"; } ||
       { [ "$CPX7_FSTAB_OK" = "yes" ] && ! findmnt --verify >/dev/null 2>&1; }; then
      ext7_put_back "$f" && ext7_fix "$f put back to the earlier version" "the VM might not have started"
      return 0
    fi
  fi
  ext7_ok "disk list (/etc/fstab)"
}

ext7_check_units() {
  local u en act now bad="" t
  while read -r u en act <&3; do
    [ -n "$u" ] || continue
    now=$(systemctl is-enabled "$u" 2>/dev/null | head -n 1)
    if [ "$en" != "$now" ]; then
      case "$en:$now" in
        enabled*:masked*|enabled*:disabled|static:masked*|indirect:masked*|alias:masked*|generated:masked*|disabled:masked*)
          systemctl unmask "$u" >/dev/null 2>&1
          case "$en" in enabled*) systemctl enable "$u" >/dev/null 2>&1 ;; esac
          ext7_fix "$u starts with the VM again" "was $en, had become $now"; bad=1 ;;
      esac
    fi
    if [ "$act" = "active" ] && ! systemctl is-active --quiet "$u" 2>/dev/null; then
      systemctl start "$u" >/dev/null 2>&1; sleep 1; bad=1
      if systemctl is-active --quiet "$u" 2>/dev/null; then ext7_fix "$u is running again"; else ext7_bad "$u was running before and does not start any more - see: systemctl status $u"; fi
    fi
  done 3< "$CPX_BACKUP_DIR/boot-safe/units.txt"
  t=$(systemctl get-default 2>/dev/null | head -n 1)
  if [ "$CPX7_TARGET" = "graphical.target" ] && [ "$t" != "$CPX7_TARGET" ]; then
    systemctl set-default graphical.target >/dev/null 2>&1 && ext7_fix "the VM starts to the desktop again" "was $t"; bad=1
  fi
  [ -n "$bad" ] || ext7_ok "login screen, network and VM tool services"
}

# "blacklist x" / "install x /bin/false" for a driver this VM starts from
ext7_modprobe_bad() {
  local m
  [[ "$1" =~ ^[[:space:]]*(blacklist|install)[[:space:]]+([A-Za-z0-9_-]+) ]] || return 1
  m="${BASH_REMATCH[2]//-/_}"
  if [ "${BASH_REMATCH[1]}" = install ]; then [[ "$1" =~ /(true|false)[[:space:]]*$ ]] || return 1; fi
  case "$CPX7_NEED" in *" $m "*) return 0 ;; esac
  return 1
}
ext7_check_drivers() {
  local d src fs m f bad=""
  CPX7_NEED=" "
  for d in / /boot /boot/efi /usr /var /home; do
    read -r src fs <<< "$(findmnt -nro SOURCE,FSTYPE "$d" 2>/dev/null | head -n 1)"
    [ -n "$src" ] || continue
    [ -n "$fs" ] && CPX7_NEED="$CPX7_NEED${fs//-/_} "
    [ "$fs" = vfat ] && CPX7_NEED="${CPX7_NEED}fat nls_cp437 nls_iso8859_1 nls_ascii nls_utf8 "
    lsblk -nso TRAN "${src%%[*}" 2>/dev/null | grep -q usb && CPX7_NEED="${CPX7_NEED}usb_storage uas "
  done
  grep -Eq ' /snap/[^ ]+ squashfs ' /proc/mounts 2>/dev/null && CPX7_NEED="${CPX7_NEED}squashfs loop "
  for d in /sys/class/net/*/device/driver/module; do
    [ -e "$d" ] || continue
    m=$(readlink -f -- "$d" 2>/dev/null); m="${m##*/}"
    [ -n "$m" ] && CPX7_NEED="$CPX7_NEED${m//-/_} "
  done
  for f in /etc/modprobe.d/*.conf; do
    [ -f "$f" ] && ext_comment_lines "$f" "vm-safety" ext7_modprobe_bad && { ext7_fix "$f" "it blocked a driver this VM needs"; bad=1; }
  done
  [ -n "$bad" ] || ext7_ok "no driver this VM needs is blocked"
}

ext7_check_network() {
  local u i=0 bad=""
  if [ "$CPX7_ROUTE" = "yes" ] && ! ext7_has_route; then
    bad=1
    for u in NetworkManager systemd-networkd networking; do
      grep -q "^$u.service .* active" "$CPX_BACKUP_DIR/boot-safe/units.txt" 2>/dev/null && systemctl restart "$u" >/dev/null 2>&1
    done
    while ! ext7_has_route && [ "$i" -lt 15 ]; do sleep 1; i=$((i + 1)); done
    if ext7_has_route; then ext7_fix "network connection is back"; else ext7_bad "The network connection is gone - scoring needs it. Run: sudo systemctl restart NetworkManager"; fi
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status verbose 2>/dev/null | grep -Eq '(deny|reject) [(]outgoing[)]'; then
    ufw default allow outgoing >/dev/null 2>&1 && ext7_fix "firewall lets the VM reach the scoring server" "outgoing traffic was blocked"; bad=1
  fi
  if [ "$CPX7_DNS" = "yes" ] && ! ext7_dns_works; then
    bad=1
    [ -s /etc/resolv.conf ] || ext7_put_back /etc/resolv.conf
    systemctl is-active --quiet systemd-resolved 2>/dev/null && systemctl restart systemd-resolved >/dev/null 2>&1
    sleep 1
    if ! ext7_dns_works; then ext7_put_back /etc/resolv.conf; ext7_put_back /etc/nsswitch.conf; sleep 1; fi
    if ext7_dns_works; then ext7_fix "internet names can be looked up again"; else ext7_bad "Internet names cannot be looked up any more (DNS) - check /etc/resolv.conf"; fi
  fi
  [ -n "$bad" ] || ext7_ok "network connection"
}

ext7_check_packages() {
  command -v dpkg >/dev/null 2>&1 || return 0
  if ! dpkg --audit 2>/dev/null | grep -q .; then ext7_ok "no half-installed packages"; return 0; fi
  if ext_apt_busy; then ext7_bad "Another package job is still running - wait for it before you restart the VM"; return 0; fi
  DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold --configure -a >> "${LOG:-/dev/null}" 2>&1
  if dpkg --audit 2>/dev/null | grep -q .; then ext7_bad "Some packages are only half installed - run: sudo dpkg --configure -a && sudo apt-get -f install"
  else ext7_fix "half-installed packages finished"; fi
}

ext7_safety_check() {
  local step
  [ "$CPX7_READY" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== VM safety check: can it still start, log in and go online? ===${N}"
  CPX7_OK=0; CPX7_FIXED=0; CPX7_BAD=0
  printf 'VM safety check %s\n' "$(date '+%F %T' 2>/dev/null)" >> "$CPX7_REPORT" 2>/dev/null
  for step in ext7_check_packages ext7_check_files ext7_check_pam ext7_check_sudo ext7_check_admin ext7_check_homes ext7_check_boot ext7_check_fstab ext7_check_drivers ext7_check_units ext7_check_network; do
    "$step"
  done
  if [ "$CPX7_BAD" -eq 0 ]; then ext_hc "VM safety check ($CPX7_OK areas fine, $CPX7_FIXED repaired)" PASS "$CPX7_REPORT"
  else ext_hc "VM safety check" FAIL "$CPX7_BAD need a look BEFORE you restart the VM: $CPX7_REPORT"; fi
  return 0
}

# --- CPX7-2: start-up tricks that open a root shell without a password -----------------------------------------
ext7_sulogin_bad() { [[ "$1" =~ SYSTEMD_SULOGIN_FORCE[[:space:]]*=[[:space:]]*\"?(1|yes|true) ]]; }
ext7_rescue_shell() {
  local u f d
  for u in rescue emergency console-getty; do
    f="/etc/systemd/system/$u.service"
    if [ -f "$f" ] && [ ! -L "$f" ] && ext_may_destroy; then ext_quarantine "$f" "replaces the protected $u start-up mode"; fi
    d="/etc/systemd/system/$u.service.d"
    for f in "$d"/*.conf; do
      [ -f "$f" ] || continue
      if grep -E '^[[:space:]]*(Environment=.*SYSTEMD_SULOGIN_FORCE|ExecStart(Pre)?=.*/(ba|da|z)?sh([[:space:]"]|$))' "$f" | grep -qv sulogin; then
        if ext_may_destroy; then ext_quarantine "$f" "recovery mode gives a root shell without a password"; else ext_todo "boot7" "$f gives a root shell without a password in recovery mode"; fi
      fi
    done
  done
  for f in /etc/systemd/system.conf /etc/systemd/system.conf.d/*.conf /etc/environment; do
    [ -f "$f" ] && ext_comment_lines "$f" "boot7" ext7_sulogin_bad
  done
  f=/etc/default/grub
  if grep -qs 'SYSTEMD_SULOGIN_FORCE' "$f" && ext6_sed "$f" "boot7" "recovery mode asks for a password" "" 's/[[:space:]]*systemd[.]setenv=SYSTEMD_SULOGIN_FORCE=[a-z0-9]*//g' && command -v update-grub >/dev/null 2>&1; then
    update-grub >/dev/null 2>&1 || { ext_restore "$f"; update-grub >/dev/null 2>&1; }
  fi
  # a console that logs somebody in by itself
  for f in /etc/systemd/system/getty@*.service.d/*.conf /etc/systemd/system/serial-getty@*.service.d/*.conf; do
    [ -f "$f" ] || continue
    grep -Eq '^[[:space:]]*ExecStart=.*(--autologin|[[:space:]]-a)[[:space:]=]+[A-Za-z_]' "$f" && ext_may_destroy && ext_quarantine "$f" "logs somebody in on the console without a password"
  done
  systemctl daemon-reload >/dev/null 2>&1
  return 0
}

# --- CPX7-3: lines hidden in the personal settings of editors, git, gdb, tmux, Python ---------------------------
ext7_dot_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ''|'"'*|'#'*|';'*) return 1 ;; esac
  # the command part of: autocmd ... !cmd / run-shell "cmd" / alias = !cmd / pager = cmd / python os.system("cmd")
  ext_line_is_malicious "$lc" && return 0
  [[ "$lc" == *'!'* ]] && ext_line_is_malicious "${lc#*!}" && return 0
  [[ "$lc" =~ ^[A-Za-z.]+[[:space:]]*=[[:space:]]*(.+)$ ]] && ext_line_is_malicious "${BASH_REMATCH[1]}" && return 0
  [[ "$lc" =~ ^(shell|run-shell|exec|screen)[[:space:]]+(.+)$ ]] && ext_line_is_malicious "${BASH_REMATCH[2]}"
}
ext7_dot_files() {
  local h f
  while IFS= read -r h <&4; do
    for f in "$h/.vimrc" "$h/.vim/vimrc" "$h/.config/nvim/init.vim" "$h/.gdbinit" "$h/.config/gdb/gdbinit" "$h/.gitconfig" "$h/.config/git/config" "$h/.tmux.conf" "$h/.screenrc" "$h/.pythonrc" "$h/.pythonrc.py" "$h/.pystartup" "$h/.nanorc" "$h/.lessfilter" "$h/.Rprofile" "$h/.irbrc"; do
      ext7_dot_clean "$f"
    done
    f="$h/.ssh/rc"
    [ -f "$f" ] && ext_file_has_backdoor "$f" && ext_may_destroy && ext_quarantine "$f" "runs at every SSH login"
  done 4< <(ext_homes)
  for f in /etc/vim/vimrc /etc/vim/vimrc.local /etc/gdb/gdbinit /etc/gitconfig /etc/tmux.conf /etc/screenrc /etc/nanorc; do ext7_dot_clean "$f"; done
  # git hooks run whenever somebody commits or pulls
  while IFS= read -r -d '' f <&4; do
    case "$f" in *.sample) continue ;; esac
    ext_file_has_backdoor "$f" || continue
    if ext_may_destroy; then ext_quarantine "$f" "git hook with a backdoor"; else ext_todo "persist7" "Git hook looks like a backdoor: $f"; fi
  done 4< <(timeout 60 find /home /root /opt /srv /var/www -xdev -maxdepth 7 -type f -path '*git/hooks/*' -print0 2>/dev/null)
  return 0
}
ext7_dot_clean() {
  local f="$1" c="#" line tmp n=0
  [ -f "$f" ] && [ ! -L "$f" ] && grep -Iq . -- "$f" 2>/dev/null || return 0
  case "${f##*/}" in .vimrc|vimrc*|init.vim) c='"' ;; esac
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 0
  while IFS= read -r line <&3 || [ -n "$line" ]; do
    if ext7_dot_bad "$line"; then printf '%s CPX-disabled: %s\n' "$c" "$line" >> "$tmp"; n=$((n + 1)); else printf '%s\n' "$line" >> "$tmp"; fi
  done 3< "$f"
  if [ "$n" -gt 0 ]; then
    ext_backup "$f"
    cat "$tmp" > "$f"
    ext_change "persist7" "$f" "switched off $n hidden command(s)" "ran whenever the program was opened"
  fi
  rm -f "$tmp"
  return 0
}

# PAM lines that hand the login to a script (pam_script, pam_python) and process managers used as a hiding place
ext7_pam_script_bad() {
  local a
  [[ "$1" =~ ^[[:space:]]*# ]] && return 1
  [[ "$1" =~ pam_(python|script)[0-9]*[.]so([[:space:]]+(.*))?$ ]] || return 1
  for a in ${BASH_REMATCH[3]}; do case "$a" in dir=/*) a="${a#dir=}" ;; /*) ;; *) continue ;; esac; ext_pkg_owned "$a" && return 1; done
  return 0
}
ext7_hidden_programs() {
  local f line cmd
  for f in /etc/pam.d/*; do [ -f "$f" ] && ext_comment_lines "$f" "pam7" ext7_pam_script_bad; done
  for f in /etc/supervisor/conf.d/*.conf /etc/supervisor/supervisord.conf /etc/monit/conf.d/* /etc/monit/monitrc /etc/monit/conf-enabled/* /var/spool/incron/* /etc/incron.d/*; do
    [ -f "$f" ] && grep -Iq . -- "$f" 2>/dev/null || continue
    while IFS= read -r line <&3 || [ -n "$line" ]; do
      case "$f" in
        */supervisor/*) [[ "$line" =~ ^[[:space:]]*command[[:space:]]*=[[:space:]]*(.+)$ ]] || continue; cmd="${BASH_REMATCH[1]}" ;;
        */monit/*) [[ "$line" =~ (exec|start[[:space:]]+program|stop[[:space:]]+program)[[:space:]]*=?[[:space:]]*\"([^\"]+)\" ]] || continue; cmd="${BASH_REMATCH[2]}" ;;
        *) read -r _ _ cmd <<< "$line" ;;
      esac
      ext_line_is_malicious "$cmd" || continue
      if ext_may_destroy; then ext_quarantine "$f" "starts: ${cmd:0:120}"; else ext_todo "persist7" "$f starts a suspicious program: ${cmd:0:120}"; fi
      case "$f" in */supervisor/*) supervisorctl reread >/dev/null 2>&1; supervisorctl update >/dev/null 2>&1 ;; */monit/*) monit reload >/dev/null 2>&1 ;; esac
      break
    done 3< "$f"
  done
  ext6_wanted incron || ext_svc_off incron.service "runs commands when files change; the README does not mention it"
  f=/etc/supervisor/supervisord.conf
  if [ -f "$f" ] && grep -Eq '^[[:space:]]*port[[:space:]]*=[[:space:]]*([*]|0[.]0[.]0[.]0)?:[0-9]+' "$f" && ! ext6_wanted supervisor; then
    ext6_sed "$f" "services7" "control page only on this computer" "" 's/^([[:space:]]*port[[:space:]]*=[[:space:]]*)([*]|0[.]0[.]0[.]0)?:([0-9]+)/\1127.0.0.1:\3/' && ext_restart_or_restore supervisor "$f"
  fi
  f=/etc/monit/monitrc
  if [ -f "$f" ] && grep -Eq '^[[:space:]]*allow[[:space:]]+admin:monit' "$f"; then ext_todo "services7" "Monit still uses its standard password (admin:monit) in $f"; fi
  return 0
}

# --- CPX7-4: servers the README needs, set up more tightly ------------------------------------------------------
ext7_xml_ok() {
  if command -v xmllint >/dev/null 2>&1; then xmllint --noout "$1" >/dev/null 2>&1
  # python3-minimal has no xml module: then nothing can check the file, and the edit counts as good
  elif python3 -I -c 'import xml.dom.minidom' >/dev/null 2>&1; then python3 -I -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1])' "$1" >/dev/null 2>&1
  else return 0; fi
}
# Tomcat accounts with a standard password or the same password as the name
ext7_tomcat_line() {
  awk '
    function attr(s, k,   r) { r = s; if (!match(r, "[ \t]" k "[ \t]*=[ \t]*\"[^\"]*\"")) return ""; r = substr(r, RSTART, RLENGTH); sub(/^[^"]*"/, "", r); sub(/"$/, "", r); return r }
    { line = $0; was = incom
      if (index(line, "<!--")) incom = 1
      if (incom && index(line, "-->")) incom = 0
      if (!was && !index(line, "<!--") && line ~ /<user[ \t]/ && line ~ /\/>[ \t\r]*$/) {
        u = tolower(attr(line, "username")); if (u == "") u = tolower(attr(line, "name"))
        p = tolower(attr(line, "password")); r = tolower(attr(line, "roles"))
        if (p == "" || p == u || p ~ /^(tomcat|admin|manager|role1|both|s3cret|secret|password|changeit|changethis|root|test|123456|12345678|must-be-changed)$/) {
          gsub(/[^a-z0-9_.]/, "", u); print "  <!-- CPX-disabled: account " u " had a standard password -->"; next
        }
      }
      print
    }' "$1"
}
ext7_tomcat() {
  local f tmp d svc
  for f in /etc/tomcat*/tomcat-users.xml /opt/tomcat*/conf/tomcat-users.xml /opt/apache-tomcat*/conf/tomcat-users.xml /usr/share/tomcat*/conf/tomcat-users.xml; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    d="${f%/*}"; svc=""
    case "$d" in /etc/tomcat*) svc="${d##*/}" ;; *) svc="tomcat" ;; esac
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
    if ext7_tomcat_line "$f" > "$tmp" && [ -s "$tmp" ] && ! cmp -s "$tmp" "$f" && ext7_xml_ok "$tmp"; then
      ext_backup "$f"; cat "$tmp" > "$f"
      ext_change "tomcat7" "$f" "standard accounts removed" "tomcat/tomcat, admin/admin and similar"
      ext_restart_or_restore "$svc" "$f"
    fi
    rm -f "$tmp"
    ext_tighten 640 "$f"
    case "$d" in /etc/tomcat*) ext6_sed "$d/server.xml" "tomcat7" "remote shutdown port off" ext7_xml_ok 's/(<Server[[:space:]]+port=")8005(")/\1-1\2/' && ext_restart_or_restore "$svc" "$d/server.xml" ;; esac
    if [ -f "$d/web.xml" ]; then
      ext6_sed "$d/web.xml" "tomcat7" "folder listings off" ext7_xml_ok '/<param-name>listings<\/param-name>/{n;s/>[[:space:]]*true[[:space:]]*</>false</}' && ext_restart_or_restore "$svc" "$d/web.xml"
    fi
  done
  return 0
}

ext7_xrdp() {
  local f=/etc/xrdp/xrdp.ini s=/etc/xrdp/sesman.ini k ch=0
  command -v xrdp >/dev/null 2>&1 && [ -f "$f" ] || return 0
  ext_ini_set "$f" Globals crypt_level high xrdp7 && ch=1
  ext_ini_set "$f" Globals ssl_protocols "TLSv1.2, TLSv1.3" xrdp7 && ch=1
  k=$(sed -nE 's/^[[:space:]]*key_file[[:space:]]*=[[:space:]]*(.+)$/\1/p' "$f" | head -n 1); [ -n "$k" ] || k=/etc/xrdp/key.pem
  # encrypted connections need a key that the xrdp account can read
  if id xrdp >/dev/null 2>&1 && getent group ssl-cert >/dev/null 2>&1 && ! id -nG xrdp 2>/dev/null | grep -qw ssl-cert; then
    case "$(readlink -f -- "$k" 2>/dev/null)" in /etc/ssl/private/*) usermod -aG ssl-cert xrdp >/dev/null 2>&1 && ch=1 ;; esac
  fi
  if grep -Eq '^[[:space:]]*security_layer[[:space:]]*=[[:space:]]*rdp' "$f"; then ext_ini_set "$f" Globals security_layer negotiate xrdp7 && ch=1; fi
  if [ -s "$k" ] && id xrdp >/dev/null 2>&1 && runuser -u xrdp -- test -r "$k" 2>/dev/null; then ext_ini_set "$f" Globals security_layer tls xrdp7 && ch=1; fi
  if [ -f "$s" ]; then
    ext_ini_set "$s" Security AllowRootLogin false xrdp7 && ch=1
    ext_ini_set "$s" Security MaxLoginRetry 4 xrdp7 && ch=1
  fi
  [ "$ch" -eq 1 ] && { ext_restart_or_restore xrdp-sesman "$s"; ext_restart_or_restore xrdp "$f"; }
  return 0
}

ext7_cockpit() {
  local f=/etc/cockpit/cockpit.conf ch=0
  ext_unit_exists cockpit.socket || return 0
  [ "${REQ_COCKPIT:-no}" = "yes" ] || return 0
  mkdir -p /etc/cockpit
  [ -f "$f" ] || { : > "$f"; chmod 644 "$f"; }
  ext_ini_set "$f" WebService AllowUnencrypted false cockpit7 && ch=1
  ext_ini_set "$f" WebService LoginTo false cockpit7 && ch=1
  ext_ini_set "$f" Session IdleTimeout 15 cockpit7 && ch=1
  [ -f /etc/issue.net ] && ext_ini_set "$f" Session Banner /etc/issue.net cockpit7 && ch=1
  [ "$ch" -eq 1 ] && systemctl try-restart cockpit.service >/dev/null 2>&1
  return 0
}

# Restarts Docker and starts the containers that ran before; puts the settings back when it fails.
# $1 = new (the files did not exist before) or old, then the changed files
ext7_docker_restart() {
  local new="$1" f ids id
  shift
  ids=$(timeout 20 docker ps -q 2>/dev/null)
  if ! { systemctl restart docker >/dev/null 2>&1 && sleep 2 && systemctl is-active --quiet docker 2>/dev/null; }; then
    for f in "$@"; do if [ "$new" = "new" ]; then rm -f -- "$f"; else ext_restore "$f"; fi; done
    systemctl reset-failed docker >/dev/null 2>&1
    systemctl restart docker >/dev/null 2>&1
    ext_fail "docker" "Docker did not start with the changed $*; put back"
    for id in $ids; do timeout 60 docker start "$id" >/dev/null 2>&1; done
    return 1
  fi
  for id in $ids; do timeout 60 docker start "$id" >/dev/null 2>&1; done
  return 0
}
ext7_docker_defaults() {
  local f=/etc/docker/daemon.json
  command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null || return 0
  [ -e "$f" ] && return 0
  timeout 10 docker info 2>/dev/null | grep -Eq '^[[:space:]]*Swarm: active' && return 0
  mkdir -p /etc/docker
  printf '{\n  "no-new-privileges": true,\n  "icc": false,\n  "live-restore": true,\n  "userland-proxy": false,\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "10m", "max-file": "3" }\n}\n' > "$f"
  chmod 644 "$f"
  ext7_docker_restart new "$f" && ext_change "docker7" "$f" "created" "safe defaults: containers cannot gain rights or reach each other"
  return 0
}

ext7_ldap() {
  local cur
  command -v slapd >/dev/null 2>&1 && systemctl is-active --quiet slapd 2>/dev/null && command -v ldapmodify >/dev/null 2>&1 || return 0
  cur=$(timeout 10 ldapsearch -Q -LLL -Y EXTERNAL -H ldapi:/// -b cn=config -s base olcDisallows 2>/dev/null) || return 0
  case "$cur" in *bind_anon*) return 0 ;; esac
  if printf 'dn: cn=config\nchangetype: modify\nadd: olcDisallows\nolcDisallows: bind_anon\n' | timeout 10 ldapmodify -Q -Y EXTERNAL -H ldapi:/// >/dev/null 2>&1; then
    ext_change "ldap7" "slapd" "anonymous logins refused" "olcDisallows: bind_anon"
  fi
  return 0
}

ext7_mail() {
  local c k f=/etc/dovecot/conf.d/10-ssl.conf ver ch=0
  if [ "${REQ_MAIL:-no}" = "yes" ] && command -v postconf >/dev/null 2>&1 && [ -f /etc/postfix/main.cf ]; then
    c=$(postconf -h smtpd_tls_cert_file 2>/dev/null); k=$(postconf -h smtpd_tls_key_file 2>/dev/null)
    if [ -s "$c" ] && [ -s "$k" ]; then
      ext_backup /etc/postfix/main.cf
      case "$(postconf -h smtpd_tls_security_level 2>/dev/null)" in ''|none) postconf -e 'smtpd_tls_security_level = may' && ch=1 ;; esac
      [ "$(postconf -h smtpd_tls_auth_only 2>/dev/null)" = "yes" ] || { postconf -e 'smtpd_tls_auth_only = yes' && ch=1; }
      case "$(postconf -h smtpd_tls_mandatory_protocols 2>/dev/null)" in *'!TLSv1.1'*|*'>=TLSv1.2'*) ;; *) postconf -e 'smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1' && ch=1 ;; esac
      case "$(postconf -h smtpd_tls_protocols 2>/dev/null)" in *'!TLSv1.1'*|*'>=TLSv1.2'*) ;; *) postconf -e 'smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1' && ch=1 ;; esac
    fi
    case "$(postconf -h smtp_tls_security_level 2>/dev/null)" in '') ext_backup /etc/postfix/main.cf; postconf -e 'smtp_tls_security_level = may' && ch=1 ;; esac
    if [ "$ch" -eq 1 ]; then
      if postfix check >/dev/null 2>&1; then ext_change "mail7" "postfix" "encrypted connections, old TLS versions off"; ext_restart_or_restore postfix /etc/postfix/main.cf
      else ext_restore /etc/postfix/main.cf; ext_fail "mail7" "postfix check failed; restored"; fi
    fi
  fi
  if command -v doveconf >/dev/null 2>&1 && [ -f "$f" ]; then
    ver=$(doveconf -n 2>/dev/null | head -n 1)
    [[ "$ver" =~ [[:space:]](2[.]3|2[.][4-9]|[3-9][.]) ]] || return 0
    case "$(doveconf -h ssl_min_protocol 2>/dev/null)" in TLSv1.2|TLSv1.3) return 0 ;; esac
    if ext_kv "$f" ssl_min_protocol TLSv1.2 " = " mail7; then
      if doveconf -n >/dev/null 2>&1; then ext_restart_or_restore dovecot "$f"; else ext_restore "$f"; ext_fail "mail7" "doveconf rejected the change; restored $f"; fi
    fi
  fi
  return 0
}

ext7_mysql() { timeout 20 mysql -N -B --connect-timeout=5 -e "$1" 2>/dev/null < /dev/null; }
ext7_databases() {
  local f v db t pre
  for f in /etc/postgresql/*/*/postgresql.conf; do
    [ -f "$f" ] || continue
    v="${f#/etc/postgresql/}"; v="${v%%/*}"; v="${v%%.*}"
    [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -ge 10 ] || continue
    if [ "$v" -lt 14 ] || grep -Eiq "^[[:space:]]*password_encryption[[:space:]]*=[[:space:]]*'?(md5|on)" "$f"; then
      ext_kv "$f" password_encryption "'scram-sha-256'" " = " postgresql7 && systemctl reload "postgresql@$(printf '%s' "${f#/etc/postgresql/}" | cut -d/ -f1,2 | tr / -)" >/dev/null 2>&1
    fi
  done
  # options handed to the database server from outside its settings files
  if systemctl show-environment 2>/dev/null | grep -Eq '^MYSQLD_OPTS=.*skip.grant'; then
    systemctl unset-environment MYSQLD_OPTS && ext_change "mysql7" "MYSQLD_OPTS" "removed" "the database accepted every login"
    for f in mysql mariadb; do systemctl is-active --quiet "$f" 2>/dev/null && systemctl restart "$f" >/dev/null 2>&1; done
  fi
  for f in /etc/systemd/system/mysql.service.d/*.conf /etc/systemd/system/mysqld.service.d/*.conf /etc/systemd/system/mariadb.service.d/*.conf /etc/systemd/system/mysql.service /etc/systemd/system/mariadb.service; do
    [ -f "$f" ] && [ ! -L "$f" ] && grep -Eiq 'skip.grant.tables|--user=root' "$f" || continue
    ext_may_destroy && ext_quarantine "$f" "the database accepted every login" && systemctl daemon-reload >/dev/null 2>&1 && systemctl restart "$(printf '%s' "$f" | grep -oE 'mysqld?|mariadb' | head -n 1)" >/dev/null 2>&1
  done
  # WordPress settings kept in the database: nobody signs up alone, new accounts get no rights
  command -v mysql >/dev/null 2>&1 && ext7_mysql 'SELECT 1' | grep -q 1 || return 0
  while IFS=$'\t' read -r db t <&3; do
    [[ "$db" =~ ^[A-Za-z0-9_-]+$ ]] && [[ "$t" =~ ^[A-Za-z0-9_-]+$ ]] || continue
    pre=$(ext7_mysql "SELECT COUNT(*) FROM \`$db\`.\`$t\` WHERE (option_name='users_can_register' AND option_value='1') OR (option_name='default_role' AND option_value IN ('administrator','editor','author'))")
    [[ "$pre" =~ ^[1-9] ]] || continue
    if ext_may_destroy; then
      ext7_mysql "UPDATE \`$db\`.\`$t\` SET option_value='0' WHERE option_name='users_can_register'; UPDATE \`$db\`.\`$t\` SET option_value='subscriber' WHERE option_name='default_role' AND option_value IN ('administrator','editor','author')"
      ext_change "wordpress7" "$db.$t" "open sign-up off, new accounts are subscribers"
    else ext_todo "wordpress7" "WordPress ($db) lets anybody sign up or gives new accounts too many rights"; fi
  done 3< <(ext7_mysql "SELECT table_schema, table_name FROM information_schema.columns WHERE column_name='option_name' AND table_name LIKE '%options'")
  return 0
}

# --- CPX7-5: more web applications ------------------------------------------------------------------------------
# Adds one PHP line at the end of a settings file (before a closing tag) unless the setting is already there.
ext7_php_add() {
  local f="$1" re="$2" line="$3" what="$4" tmp
  grep -Eq "$re" "$f" && return 1
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk -v ins="$line" '{ a[NR] = $0 } END { n = NR; while (n > 0 && a[n] ~ /^[ \t\r]*$/) n--; c = (n > 0 && a[n] ~ /^[ \t]*[?]>[ \t\r]*$/); for (i = 1; i <= n - c; i++) print a[i]; print ins; if (c) print a[n] }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ext6_php_ok "$tmp"; then
    ext_backup "$f"; cat "$tmp" > "$f"; rm -f "$tmp"
    ext_change "web7" "$f" "$what"
    return 0
  fi
  rm -f "$tmp"; return 1
}
ext7_web_apps() {
  local f d ch
  local -a roots=()
  mapfile -t roots < <(ext_webroots)
  for d in /etc/mediawiki /var/lib/mediawiki /usr/share/moodle /etc/moodle /etc/roundcube /etc/phpbb /etc/phpbb3; do [ -d "$d" ] && roots+=("$d"); done
  if [ "${#roots[@]}" -gt 0 ]; then
    while IFS= read -r -d '' f <&5; do
      d="${f%/*}"
      case "${f##*/}" in
        LocalSettings.php)
          grep -q 'wgSitename\|wgDBname' "$f" || continue
          ext6_sed "$f" "web7" "MediaWiki error details off" ext6_php_ok 's/^([[:space:]]*[$](wgShowExceptionDetails|wgShowDBErrorBacktrace|wgShowSQLErrors|wgDebugToolbar|wgDebugComments)[[:space:]]*=[[:space:]]*)(true|TRUE|1)/\1false/'
          ext6_sed "$f" "web7" "MediaWiki: visitors get no rights" ext6_php_ok "s/^([[:space:]]*[$]wgGroupPermissions[[]['\"][*]['\"][]][[]['\"](createaccount|edit|createpage|upload|delete|userrights|editinterface)['\"][]][[:space:]]*=[[:space:]]*)(true|TRUE|1)/\1false/"
          ext7_php_add "$f" "wgGroupPermissions[[]['\"][*]['\"][]][[]['\"]createaccount" "\$wgGroupPermissions['*']['createaccount'] = false;" "MediaWiki: nobody signs up alone"
          ext7_php_add "$f" "wgGroupPermissions[[]['\"][*]['\"][]][[]['\"]edit['\"]" "\$wgGroupPermissions['*']['edit'] = false;" "MediaWiki: only members edit"
          ext6_web_conf "$f"
          [ -d "$d/mw-config" ] && [ ! -L "$d/mw-config" ] && ! ext_pkg_owned "$d/mw-config" && ext_may_destroy && ext_quarantine "$d/mw-config" "leftover MediaWiki installer" ;;
        config.php)
          if grep -q '[$]CFG->dataroot' "$f"; then
            ext6_sed "$f" "web7" "Moodle debug output off" ext6_php_ok 's/^([[:space:]]*[$]CFG->(debugdisplay)[[:space:]]*=[[:space:]]*)[^;]+;/\10;/; s/^([[:space:]]*[$]CFG->debug[[:space:]]*=[[:space:]]*)[^;]+;/\10;/; s/^([[:space:]]*@?ini_set[(]'"'"'display_errors'"'"',[[:space:]]*)'"'"'1'"'"'/\1'"'"'0'"'"'/'
            ext7_php_add "$f" '[$]CFG->preventexecpath' '$CFG->preventexecpath = true;' "Moodle: program paths cannot be changed from the website"
            ext6_web_conf "$f"
          elif grep -Eq '[$]acm_type|PHPBB_INSTALLED' "$f"; then
            ext6_sed "$f" "web7" "phpBB debug output off" ext6_php_ok "s/^([[:space:]]*@?define[(]['\"](DEBUG|DEBUG_EXTRA|DEBUG_CONTAINER)['\"],[[:space:]]*)true/\1false/"
            ext6_web_conf "$f"
            [ -d "$d/install" ] && ext_may_destroy && ext_quarantine "$d/install" "leftover phpBB installer"
          fi ;;
        config.inc.php)
          grep -q "default_host\|imap_host\|des_key" "$f" || continue
          ext6_sed "$f" "web7" "Roundcube installer off" ext6_php_ok "s/^([[:space:]]*[$](config|rcmail_config)[[]['\"]enable_installer['\"][]][[:space:]]*=[[:space:]]*)(true|TRUE|1)/\1false/"
          grep -q 'rcmail-!24ByteDESkey[*]Str' "$f" && ext_todo "web7" "Roundcube still uses its public example key (des_key) in $f - set 24 random characters"
          ext6_web_conf "$f"
          [ -d "${d%/config}/installer" ] && ! ext_pkg_owned "${d%/config}/installer" && ext_may_destroy && ext_quarantine "${d%/config}/installer" "leftover Roundcube installer" ;;
      esac
    done 5< <(find -H "${roots[@]}" -xdev -maxdepth 6 -type f \( -name LocalSettings.php -o -name config.php -o -name config.inc.php \) -print0 2>/dev/null)
  fi
  for f in /etc/gitea/app.ini /etc/gitea/conf/app.ini /var/lib/gitea/custom/conf/app.ini /etc/forgejo/app.ini /etc/gogs/app.ini /home/git/gogs/custom/conf/app.ini /home/git/gitea/custom/conf/app.ini /opt/gitea/custom/conf/app.ini /usr/local/bin/custom/conf/app.ini; do
    [ -f "$f" ] || continue
    ch=0
    ext_ini_set "$f" service DISABLE_REGISTRATION true gitea7 && ch=1
    ext_ini_set "$f" security INSTALL_LOCK true gitea7 && ch=1
    ext_ini_set "$f" security MIN_PASSWORD_LENGTH 12 gitea7 && ch=1
    ext_ini_set "$f" security DISABLE_GIT_HOOKS true gitea7 && ch=1
    grep -Eq '^[[:space:]]*RUN_MODE[[:space:]]*=[[:space:]]*dev' "$f" && ext6_sed "$f" "gitea7" "development mode off" "" 's/^([[:space:]]*RUN_MODE[[:space:]]*=[[:space:]]*)dev/\1prod/' && ch=1
    ext_tighten 640 "$f"
    if [ "$ch" -eq 1 ]; then
      case "$f" in *forgejo*) ext_restart_or_restore forgejo "$f" ;; *gogs*) ext_restart_or_restore gogs "$f" ;; *) ext_restart_or_restore gitea "$f" ;; esac
    fi
  done
  return 0
}

# --- CPX7-6: small settings and leftovers ------------------------------------------------------------------------
ext7_small_settings() {
  local f h list n p
  f=/etc/apt/apt.conf.d/99cpx-no-reboot
  if [ -d /etc/apt/apt.conf.d ] && [ ! -f "$f" ]; then
    printf '// CyberPatriot: automatic updates never restart the VM in the middle of the round\nUnattended-Upgrade::Automatic-Reboot "false";\n' > "$f" && chmod 644 "$f" && ext_change "apt7" "$f" "created" "no automatic restart after updates"
  fi
  [ -f /etc/default/motd-news ] && ext_kv /etc/default/motd-news ENABLED 0 "=" motd7
  f=/etc/security/limits.d/99-cpx7.conf
  if [ -d /etc/security/limits.d ] && [ ! -f "$f" ] && ! grep -Eqs '^[[:space:]]*[*][[:space:]]+(hard|-)[[:space:]]+maxlogins' /etc/security/limits.conf /etc/security/limits.d/*.conf; then
    printf '# CyberPatriot: at most 10 logins per person at the same time\n*    hard    maxlogins    10\n' > "$f" && chmod 644 "$f" && ext_change "limits7" "$f" "created" "maxlogins 10"
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active' && ! ext6_wanted firewalld; then
    ext_svc_off firewalld.service "a second firewall next to UFW can undo its rules"
  fi
  [ -f /etc/fuse.conf ] && ! ext6_wanted sshfs fuse && ext_comment_lines /etc/fuse.conf "fuse7" ext7_fuse_bad
  while IFS= read -r h <&4; do
    for f in .pgpass .my.cnf .mylogin.cnf .netrc .smbcredentials .vnc/passwd .config/rclone/rclone.conf .gnupg/secring.gpg; do
      [ -f "$h/$f" ] && [ ! -L "$h/$f" ] && ext_tighten 600 "$h/$f"
    done
  done 4< <(ext_homes)
  for f in /etc/smbcredentials /etc/samba/credentials /etc/cifs-credentials /etc/ppp/chap-secrets /etc/ppp/pap-secrets /etc/ipsec.secrets /etc/openvpn/*.key /etc/openvpn/server/*.key /etc/wireguard/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 600 "$f"
  done
  # hacking tools and games the other lists miss
  list=$(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 2>/dev/null | awk '$2 ~ /^ii/ {print $1}' |
    grep -Ex 'goldeneye|slowhttptest|luanti|luanti-server|openvas(-scanner)?|gvm|hcxtools|hcxdumptool|cgminer|bfgminer|ethminer|playonlinux|gnomine|xmoto|gnubg|hollywood|exploitdb|set|villain|covenant-kbx|havoc|king-phisher|gophish|sublist3r|feroxbuster|frpc|frps|dayon|sshpass|pyrit|cmospwd|chntpw|samdump2|bkhive|rainbowcrack|truecrack|wapiti|skipfish|arp-scan|arping|nbtscan|onesixtyone|snmpcheck|smtp-user-enum|dnsenum|dnsrecon|fierce|dmitry|amap(-align)?|unicornscan|hunt|siege|t50|thc-ipv6|udptunnel|iodine|dns2tcp|ptunnel(-ng)?|stunnel4|logkeys|lkl|tuxmath|assaultcube|nexuiz|sauerbraten|alien-arena|gnuchess|supertux|armagetronad|ltris|lbreakout2|gweled|tome4|crawl|angband|moon-buggy|nsnake|ninvaders|pacman4console|bastet|greed|kobodeluxe|torcs|speed-dreams|flightgear|widelands|megaglest|unknown-horizons|hexalate|gnome-2048|gnome-chess|gnome-klotski|gnome-nibbles|gnome-robots|gnome-taquin|gnome-tetravex|five-or-more|four-in-a-row|hitori|iagno|lightsoff|swell-foop|tali|gnome-games' | tr '\n' ' ')
  for p in $list; do
    case "$p" in arping|stunnel4|siege) ext_note "packages7" "Installed: $p (network tool - remove it if the README does not need it)"; continue ;; esac
    ext6_wanted "$p" && continue
    if ext_may_destroy; then ext_purge_pkg "$p"; else ext_todo "packages7" "Hacking tool or game: $p"; fi
  done
  # lists of card or social security numbers lying around (only reported: they may be part of a question)
  n=$(timeout 30 grep -rIlE --include='*.txt' --include='*.csv' --include='*.tsv' --include='*.md' --include='*.sql' \
    '(^|[^0-9-])([0-9]{3}-[0-9]{2}-[0-9]{4}|(4[0-9]{3}|5[1-5][0-9]{2}|6011)[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4})([^0-9-]|$)' /home /srv /opt /var/www 2>/dev/null | grep -Ev '/(\.cache|\.mozilla|snap|node_modules|CyberPatriot)/' | head -n 15)
  while IFS= read -r p <&3; do [ -n "$p" ] && ext_todo "privacy7" "File with card or social security numbers: $p - delete it unless the README or a question needs it"; done 3<<< "$n"
  return 0
}
ext7_fuse_bad() { [[ "$1" =~ ^[[:space:]]*user_allow_other ]]; }

sec_ext7_aggressive() {
  local step
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  [ "${CPX_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${Y}=== Extension Pack v7 (CPX7): hidden start-up commands, Tomcat, xrdp, Docker, mail, wikis and forums ===${N}"
  for step in ext7_rescue_shell ext7_dot_files ext7_hidden_programs ext7_tomcat ext7_xrdp ext7_cockpit ext7_docker_defaults ext7_ldap ext7_mail ext7_databases ext7_web_apps ext7_small_settings; do
    "$step" || ext_fail "$step" "CPX7 step reported an error"
  done
  CPX7_RAN="yes"
  log "[CPX7] finished (totals: $CPX_CHANGES changes, $CPX_TODOS to check, $CPX_FAILS failures)"
  return 0
}

sec_ext7_health() {
  local out="" f p="$CPX_HC_PASS" q="$CPX_HC_FAIL"
  if [ "$CPX7_RAN" = "yes" ]; then
    echo -e "\n${CPX_CYAN}=== Extension Pack v7 (CPX7) read-back verification ===${N}"
    out=$(grep -lsE 'SYSTEMD_SULOGIN_FORCE[[:space:]]*=[[:space:]]*"?(1|yes|true)' /etc/systemd/system/*.service.d/*.conf /etc/systemd/system/rescue.service /etc/systemd/system/emergency.service 2>/dev/null | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "Recovery mode asks for the root password" PASS; else ext_hc "Recovery mode asks for the root password" FAIL "$out"; fi
    out=""
    for f in /etc/tomcat*/tomcat-users.xml /opt/tomcat*/conf/tomcat-users.xml /opt/apache-tomcat*/conf/tomcat-users.xml; do
      [ -f "$f" ] && ! ext7_tomcat_line "$f" | cmp -s - "$f" && out="$out $f"
    done
    if [ -z "$out" ]; then ext_hc "No Tomcat account uses a standard password" PASS; else ext_hc "No Tomcat account uses a standard password" FAIL "$out"; fi
    if command -v apt-config >/dev/null 2>&1; then
      if apt-config dump 2>/dev/null | grep -Eiq '^Unattended-Upgrade::Automatic-Reboot "(true|1)"'; then ext_hc "Updates never restart the VM by themselves" FAIL "apt-config dump"; else ext_hc "Updates never restart the VM by themselves" PASS; fi
    fi
    echo "  CPX7 Verification: $((CPX_HC_PASS - p)) passed, $((CPX_HC_FAIL - q)) failed"
  fi
  ext7_safety_check
  return 0
}
# ===================== END OF EXTENSION PACK (CPX) =====================

# ===================== EXTENSION PACK V2 (CPX2) - ADDITIVE DEEP HARDENING =====================
# Strictly additive companion to CPX: fills remaining CIS L1/L2, STIG, persistence, stealth,
# mount, MAC, service, browser, and OS-specific gaps without altering existing CPX/core code.
# Reuses CPX helpers, ledger ($CPX_LEDGER), checklist ($CPX_CHECKLIST), backup/quarantine dir.
# =============================================================================================

CPX2_RAN="no"

ext2_is_bad_shell_or_tunnel() {
  local s="${1,,}"
  local re_tun='(^|[^[:alnum:]_.-])(chisel|ngrok|frpc|frps|cloudflared|ligolo|ligolo-ng|bore|tmate|autossh|iodine|dnscat2?|ptunnel|httptunnel|hans|stunnel4?|tailscaled|zerotier-one|pwncat|ncat|netcat|socat|meterpreter|sliver|cobaltstrike)([[:space:];&|)]|$)'
  local re_sshtun='ssh[[:space:]].*(-[rld][[:space:]]*[0-9]+:|proxycommand|dynamicforward)'
  local re_env='(perl5opt|perl5lib|rubyopt|node_options|pythonpath|prompt_command|bash_env|ld_preload|ld_audit)[[:space:]]*='
  local re_hist='(histfile[[:space:]]*=[[:space:]]*/dev/null|histsize[[:space:]]*=[[:space:]]*0|histfilesize[[:space:]]*=[[:space:]]*0|unset[[:space:]]+histfile)'
  [[ "$s" =~ $re_tun ]] && return 0
  [[ "$s" =~ $re_sshtun ]] && return 0
  [[ "$s" =~ $re_env ]] && [[ "$s" =~ (/tmp|/var/tmp|/dev/shm|/home/|/root/|curl|wget|base64|python|perl|ruby|node|sh) ]] && return 0
  [[ "$s" =~ $re_hist ]] && return 0
  return 1
}

ext2_line_has_stealth() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*|": # CPX-disabled"*|";"*|"//"*) return 1 ;; esac
  ext_line_is_malicious "$lc" && return 0
  ext2_is_bad_shell_or_tunnel "$lc" && return 0
  [[ "${lc,,}" =~ (setsid|nohup)[[:space:]].*(/tmp/|/var/tmp/|/dev/shm/|/home/.*[.]sh|curl|wget|openssl[[:space:]]+s_client) ]] && return 0
  [[ "${lc,,}" =~ openssl[[:space:]]+s_client[[:space:]].*-connect ]] && return 0
  [[ "${lc,,}" =~ (awk|lua[0-9.]*|node)[[:space:]].*(/inet/tcp|socket|child_process|os[.]execute) ]] && return 0
  return 1
}

ext2_file_has_stealth() {
  local f="$1" sz content
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  sz=$(stat -c %s -- "$f" 2>/dev/null || echo 0)
  [ "${sz:-0}" -gt 0 ] 2>/dev/null && [ "$sz" -le 524288 ] || return 1
  grep -Iq . -- "$f" 2>/dev/null || return 1
  ext_file_has_backdoor "$f" && return 0
  content=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*: # CPX-disabled' -- "$f" 2>/dev/null | tr 'A-Z' 'a-z')
  [ -n "$content" ] || return 1
  ext2_is_bad_shell_or_tunnel "$content" && return 0
  [[ "$content" =~ openssl[[:space:]]+s_client[[:space:]].*-connect ]] && return 0
  [[ "$content" =~ (awk|lua[0-9.]*|node)[[:space:]].*(/inet/tcp|child_process|os[.]execute) ]] && return 0
  return 1
}

ext2_nis_compat_line() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in
    +:*|-:*|+|-) return 0 ;;
  esac
  return 1
}

ext2_access_conf_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*) return 1 ;; esac
  [[ "$lc" =~ ^\+[[:space:]]*:[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL ]] && return 0
  return 1
}

ext2_group_conf_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*) return 1 ;; esac
  [[ "${lc,,}" =~ (;|^|[[:space:],])(root|sudo|admin|wheel|shadow|disk|kmem|docker|lxd)([[:space:],]|$) ]] && return 0
  return 1
}

ext2_securetty_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in pts/*) return 0 ;; esac
  return 1
}

ext2_authkey_bad() {
  local lc="${1,,}"
  [[ "$lc" =~ ^[[:space:]]*# ]] && return 1
  [[ "$lc" =~ command=\"[^\"]*(/tmp/|/var/tmp/|/dev/shm/|(^|[^a-z0-9_])(nc|ncat|netcat|socat|bash|sh|dash|python[0-9.]*|perl|curl|wget|base64)([^a-z0-9_]|$)) ]] && return 0
  [[ "$lc" =~ (^|[[:space:],])(cert-authority|environment=|tunnel=) ]] && return 0
  return 1
}

ext2_git_line_bad() {
  local lc="${1,,}"
  [[ "$lc" =~ ^[[:space:]]*(hookspath|sshcommand|pager|editor|fsmonitor|helper)[[:space:]]*= ]] || return 1
  ext2_line_has_stealth "$1" && return 0
  [[ "$lc" =~ hookspath[[:space:]]*=[[:space:]]*(/tmp|/var/tmp|/dev/shm|/home/) ]] && return 0
  return 1
}

# ---------------------------------------------------------------------
# CPX2-1: Deep accounts, NSS, privileged groups, login.defs, PAM extras
# ---------------------------------------------------------------------
ext2_accounts_pam_deep() {
  echo -e "\n${CPX_CYAN}--- CPX2: deep accounts, NSS, extra groups, login.defs, PAM ---${N}"
  local f g m members u h uid gid home sh tmp want_grp

  # Remove legacy NIS '+' / '-' compat entries from account databases.
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_filter_lines "$f" "accounts2" ext2_nis_compat_line || true
  done

  # Verify root account sanity (UID 0, GID 0, home /root).
  if getent passwd root >/dev/null 2>&1; then
    IFS=: read -r _ _ uid gid _ home sh <<< "$(getent passwd root)"
    if [ "$gid" != "0" ] || [ "$home" != "/root" ]; then
      ext_todo "accounts2" "root account has unusual gid=$gid or home=$home - verify /etc/passwd"
    fi
  fi

  # Harden /etc/nsswitch.conf against NIS/NIS+/compat (and LDAP/winbind unless required).
  f=/etc/nsswitch.conf
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
    if [ -n "$tmp" ]; then
      awk -v ldap="${REQ_LDAP:-no}" -v samba="${REQ_SAMBA:-no}" '
        /^[ \t]*#/ || /^[ \t]*$/ { print; next }
        {
          out = $1
          for (i = 2; i <= NF; i++) {
            t = $i; lt = tolower(t)
            if (lt == "nis" || lt == "nisplus" || lt == "yp") continue
            if (lt == "compat") t = "files"
            if (ldap != "yes" && lt == "ldap") continue
            if (samba != "yes" && lt == "winbind") continue
            out = out " " t
          }
          print out
        }' "$f" > "$tmp"
      if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
        ext_backup "$f"
        cat "$tmp" > "$f"
        chmod 644 "$f" 2>/dev/null
        ext_change "accounts2" "$f" "removed legacy NIS/compat/unused directory lookups" "nsswitch.conf hardened"
      fi
      rm -f "$tmp"
    fi
  fi

  # Extra sensitive / snooping groups not pruned by CPX1.
  for g in operator wireshark tcpdump systemd-journal sambashare vboxusers dialout netdev crontab; do
    members=$(getent group "$g" 2>/dev/null | cut -d: -f4)
    [ -n "$members" ] || continue
    for m in ${members//,/ }; do
      [ -n "$m" ] || continue
      ext_is_admin "$m" && continue
      ext_group_spec_allows "$m" "$g" && continue
      ext_is_system_account "$m" && continue
      if [ "$g" = "sambashare" ] && [ "${REQ_SAMBA:-no}" = "yes" ] && ext_is_authorized "$m"; then continue; fi
      if gpasswd -d "$m" "$g" >/dev/null 2>&1; then
        ext_change "groups2" "$m" "removed from sensitive group $g"
      fi
    done
  done

  # Password hash audit beyond MD5/DES ($5$ SHA-256) + pwck/grpck.
  if [ -r /etc/shadow ]; then
    while IFS=: read -r u h _ <&3; do
      [ -n "$u" ] || continue
      case "$h" in
        '$5$'*)
          ext_is_authorized "$u" && ext_todo "accounts2" "Account '$u' uses SHA-256 (\$5\$) hash instead of SHA-512/yescrypt - reset password if possible" ;;
      esac
    done 3< /etc/shadow
  fi
  if command -v pwck >/dev/null 2>&1; then
    tmp=$(pwck -r 2>/dev/null | grep -vE "does not exist$|no changes|^pwck:" | head -n 10 | tr '\n' ' ')
    [ -n "$tmp" ] && ext_todo "accounts2" "pwck -r reported anomalies: ${tmp:0:220}"
  fi
  if command -v grpck >/dev/null 2>&1; then
    tmp=$(grpck -r 2>/dev/null | grep -vE "no changes|^grpck:" | head -n 10 | tr '\n' ' ')
    [ -n "$tmp" ] && ext_todo "accounts2" "grpck -r reported anomalies: ${tmp:0:220}"
  fi

  # Home directory ownership mismatch check (top-level only, never recursive destructive).
  while IFS=: read -r u _ uid gid _ home _ <&3; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || continue
    [[ "$home" =~ ^/home/[^/]+$ ]] && [ -d "$home" ] && [ ! -L "$home" ] || continue
    ext_protected_path "$home" && continue
    if [ "$(stat -c %u -- "$home" 2>/dev/null)" != "$uid" ]; then
      if ext_may_destroy && [ "$(awk -F: -v h="$home" '$6 == h' /etc/passwd 2>/dev/null | wc -l)" -eq 1 ]; then
        chown "$uid:$gid" -- "$home" 2>/dev/null && ext_change "accounts2" "$home" "restored owner to $u ($uid:$gid)"
      else
        ext_todo "accounts2" "Home directory $home is not owned by $u (uid $uid)"
      fi
    fi
  done 3< /etc/passwd

  # login.defs extras not enforced by CPX.
  f=/etc/login.defs
  if [ -f "$f" ]; then
    ext_kv "$f" MD5_CRYPT_ENAB no " " accounts2 || true
    ext_kv "$f" CHFN_RESTRICT rwh " " accounts2 || true
    ext_kv "$f" TTYPERM 0600 " " accounts2 || true
    ext_kv "$f" UMASK 027 " " accounts2 || true
    ext_kv "$f" LOGIN_RETRIES 3 " " accounts2 || true
    ext_kv "$f" LOGIN_TIMEOUT 60 " " accounts2 || true
    ext_kv "$f" FAIL_DELAY 4 " " accounts2 || true
    ext_kv "$f" LOG_UNKFAIL_ENAB yes " " accounts2 || true
    ext_kv "$f" LOG_OK_LOGINS yes " " accounts2 || true
    ext_kv "$f" FAILLOG_ENAB yes " " accounts2 || true
    ext_kv "$f" USERGROUPS_ENAB yes " " accounts2 || true
  fi

  # /etc/adduser.conf: do not silently grant extra groups to newly created users.
  if [ -f /etc/adduser.conf ]; then
    ext_kv /etc/adduser.conf ADD_EXTRA_GROUPS 0 "=" accounts2 || true
  fi

  # /etc/security/faillock.conf extras (even_deny_root, audit, root_unlock_time).
  f=/etc/security/faillock.conf
  if [ -f "$f" ] && [ "${ENABLE_FAILLOCK:-yes}" != "no" ]; then
    if ! grep -Eq '^[[:space:]]*even_deny_root([[:space:]]|$)' "$f"; then
      ext_backup "$f"
      ext_append_line "$f" "even_deny_root"
      ext_change "pam2" "$f" "enabled even_deny_root" "root lockout protection"
    fi
    if ! grep -Eq '^[[:space:]]*audit([[:space:]]|$)' "$f"; then
      ext_backup "$f"
      ext_append_line "$f" "audit"
      ext_change "pam2" "$f" "enabled audit" "log usernames on lockout failures"
    fi
    ext_kv "$f" root_unlock_time "${FAILLOCK_UNLOCK:-900}" " = " pam2 || true
  fi

  # Ensure pam_faillock.so reset line exists in common-account when faillock is in common-auth.
  if [ -f /etc/pam.d/common-auth ] && [ -f /etc/pam.d/common-account ] && \
     grep -Eq '^[[:space:]]*auth[[:space:]].*pam_faillock[.]so[[:space:]]+authfail' /etc/pam.d/common-auth && \
     ! grep -Eq '^[[:space:]]*account[[:space:]].*pam_faillock[.]so' /etc/pam.d/common-account; then
    ext_backup /etc/pam.d/common-account
    ext_append_line /etc/pam.d/common-account "account required pam_faillock.so"
    ext_change "pam2" "/etc/pam.d/common-account" "added pam_faillock.so" "resets failed-login counter on valid login"
  fi

  # /etc/security/pwquality.conf CIS baseline enforcement.
  f=/etc/security/pwquality.conf
  if [ -d /etc/security ]; then
    [ -f "$f" ] || : > "$f"
    ext_kv "$f" minlen "${MIN_LEN:-14}" " = " pam2 || true
    ext_kv "$f" difok 3 " = " pam2 || true
    ext_kv "$f" dcredit -1 " = " pam2 || true
    ext_kv "$f" ucredit -1 " = " pam2 || true
    ext_kv "$f" lcredit -1 " = " pam2 || true
    ext_kv "$f" ocredit -1 " = " pam2 || true
    ext_kv "$f" maxrepeat 3 " = " pam2 || true
    ext_kv "$f" usercheck 1 " = " pam2 || true
    ext_kv "$f" dictcheck 1 " = " pam2 || true
    if ! grep -Eq '^[[:space:]]*enforce_for_root([[:space:]]|$)' "$f"; then
      ext_backup "$f"
      ext_append_line "$f" "enforce_for_root"
      ext_change "pam2" "$f" "enabled enforce_for_root"
    fi
  fi

  # Neutralize pam_env user_readenv=1 (allows user ~/.pam_environment LD_PRELOAD injection).
  for f in /etc/pam.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.cpbak|*.bak|*.orig|*.dpkg-*|*.ucf-*|*~|*.cpx*|*.save) continue ;; esac
    if grep -Eq '^[[:space:]]*[^#].*pam_env[.]so.*user_readenv=1' "$f"; then
      ext_backup "$f"
      sed -i -E 's/user_readenv=1/user_readenv=0/g' "$f"
      ext_change "pam2" "$f" "user_readenv=1 -> 0" "blocks per-user pam_env injection"
    fi
  done

  # Enforce pam_wheel.so on /etc/pam.d/su when an admin group actually has members.
  f=/etc/pam.d/su
  if [ -f "$f" ] && ! grep -Eq '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel[.]so' "$f"; then
    want_grp=""
    if getent group wheel >/dev/null 2>&1 && [ -n "$(getent group wheel | cut -d: -f4)" ]; then
      want_grp="wheel"
    elif getent group sudo >/dev/null 2>&1 && [ -n "$(getent group sudo | cut -d: -f4)" ]; then
      want_grp="sudo"
    fi
    if [ -n "$want_grp" ]; then
      ext_backup "$f"
      ext_append_line "$f" "auth required pam_wheel.so use_uid group=$want_grp"
      ext_change "pam2" "$f" "restricted su to group $want_grp" "pam_wheel.so use_uid"
    fi
  fi

  # Clean dangerous /etc/security/{access.conf,group.conf} grants.
  if [ -f /etc/security/access.conf ]; then
    ext_comment_lines /etc/security/access.conf "pam2" ext2_access_conf_bad || true
  fi
  if [ -f /etc/security/group.conf ]; then
    ext_comment_lines /etc/security/group.conf "pam2" ext2_group_conf_bad || true
  fi

  # Interactive non-login shells (/etc/bash.bashrc) umask & idle timeout.
  f=/etc/bash.bashrc
  if [ -f "$f" ] && ! grep -Eq '^[[:space:]]*umask[[:space:]]+0?27' "$f"; then
    ext_backup "$f"
    ext_append_line "$f" "umask 027"
    ext_change "accounts2" "$f" "added umask 027" "non-login interactive bash default"
  fi
  if [ -f "$f" ] && ! grep -Eq 'TMOUT=[0-9]' "$f"; then
    ext_backup "$f"
    # Not readonly here: /etc/profile reads this file before /etc/profile.d, which sets it again.
    ext_append_line "$f" '[ -n "${TMOUT:-}" ] || { TMOUT=900; export TMOUT; }'
    ext_change "accounts2" "$f" "added TMOUT=900" "15-minute shell idle timeout"
  fi

  # /etc/securetty: drop pts/* entries if the file exists.
  if [ -f /etc/securetty ]; then
    ext_comment_lines /etc/securetty "accounts2" ext2_securetty_bad || true
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX2-2: Deep SSH (authorized_keys options, Match blocks, modern crypto,
#         ssh.socket, client config, banners)
# ---------------------------------------------------------------------
ext2_ssh_deep() {
  echo -e "\n${CPX_CYAN}--- CPX2: deep SSH, authorized_keys, banners ---${N}"
  local f h ak tmp changed u prev banner_txt="Authorized uses only. All activity may be monitored and reported."

  # Login warning banners (never leak OS version).
  for f in /etc/issue /etc/issue.net; do
    if [ ! -f "$f" ] || [ ! -s "$f" ] || grep -Eqi '(ubuntu|debian|linux mint|kernel|\\r|\\v|\\m|\\l)' "$f" 2>/dev/null; then
      ext_backup "$f"
      printf '%s\n' "$banner_txt" > "$f"
      chmod 644 "$f" 2>/dev/null
      ext_change "ssh2" "$f" "set clean authorized-use warning banner"
    fi
  done
  if [ -f /etc/motd ] && [ ! -L /etc/motd ] && grep -Eqi '(ubuntu|debian|linux mint|kernel)' /etc/motd 2>/dev/null; then
    ext_backup /etc/motd
    printf '%s\n' "$banner_txt" > /etc/motd
    chmod 644 /etc/motd 2>/dev/null
    ext_change "ssh2" "/etc/motd" "replaced OS-leaking motd with authorized-use banner"
  fi

  # authorized_keys dangerous options & keys belonging to unauthorized accounts.
  while IFS= read -r h <&4; do
    u=$(awk -F: -v d="$h" '$6 == d {print $1; exit}' /etc/passwd 2>/dev/null)
    for ak in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
      [ -f "$ak" ] && [ ! -L "$ak" ] || continue
      if [ -n "$u" ] && ! ext_is_authorized "$u" && ext_may_destroy; then
        ext_quarantine "$ak" "SSH authorized_keys for unauthorized account '$u'"
        continue
      fi
      if grep -Eqi '^[[:space:]]*[^#].*(command=|environment=|permitopen=|tunnel=|cert-authority)' "$ak" 2>/dev/null; then
        if ext_may_destroy && grep -Eqi '^[[:space:]]*[^#].*(command="[^"]*(/tmp/|/var/tmp/|/dev/shm/|nc|ncat|netcat|socat|bash|python|curl|wget|base64)|cert-authority|environment=|tunnel=)' "$ak" 2>/dev/null; then
          ext_comment_lines "$ak" "ssh2" ext2_authkey_bad || true
        else
          ext_todo "ssh2" "$ak contains restricted/command/forwarding SSH key options - review manually"
        fi
      fi
    done
  done 4< <(ext_homes)

  # Client SSH hardening (/etc/ssh/ssh_config.d/99-cpx2.conf).
  if [ -d /etc/ssh ] && [ -d /etc/ssh/ssh_config.d ]; then
    f=/etc/ssh/ssh_config.d/99-cpx2.conf
    if [ ! -f "$f" ]; then
      cat > "$f" <<'CPX2SSHC'
# CyberPatriot CPX2 SSH client hardening
Host *
    ForwardAgent no
    ForwardX11 no
    HostbasedAuthentication no
    PermitLocalCommand no
    HashKnownHosts yes
    StrictHostKeyChecking ask
CPX2SSHC
      chmod 644 "$f" 2>/dev/null
      ext_change "ssh2" "$f" "created hardened SSH client defaults"
    fi
  fi

  command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ] || return 0

  # Mask ssh.socket too when SSH is not required (Ubuntu 22.10+/24.04).
  if [ "${SSH_REQUIRED:-no}" != "yes" ]; then
    ext_svc_off ssh.socket "SSH socket activation not required by README" mask || true
    ext_svc_off ssh.service "SSH server not required by README" || true
    ext_svc_off sshd.service "SSH server not required by README" || true
    return 0
  fi

  # Deep sshd_config extras + modern crypto (validated with sshd -t and rolled back on failure).
  f=/etc/ssh/sshd_config
  prev=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 0
  cat "$f" > "$prev"
  changed=0
  ext_sshd_main_set "$f" \
    "PermitUserRC no" \
    "Compression no" \
    "DebianBanner no" \
    "AllowStreamLocalForwarding no" \
    "Banner /etc/issue.net" \
    "PrintLastLog yes" \
    "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr" \
    "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256" \
    "KexAlgorithms curve25519-sha256,curve25519-sha256@openssh.com,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256" && changed=1
  if [ "$changed" -eq 1 ]; then
    if sshd -t >/dev/null 2>&1; then
      ext_change "ssh2" "$f" "applied deep SSH directives and modern crypto" "PermitUserRC, Compression, DebianBanner, Banner, Ciphers/MACs/Kex"
      for u in ssh sshd; do
        systemctl is-active --quiet "$u" 2>/dev/null && { systemctl reload "$u" >/dev/null 2>&1 || systemctl restart "$u" >/dev/null 2>&1; break; }
      done
    else
      cat "$prev" > "$f"
      if ext_sshd_main_set "$f" "PermitUserRC no" "Compression no" "AllowStreamLocalForwarding no" "Banner /etc/issue.net" "PrintLastLog yes" && sshd -t >/dev/null 2>&1; then
        ext_change "ssh2" "$f" "applied deep SSH directives (crypto fallback kept defaults)"
      else
        cat "$prev" > "$f"
        ext_fail "ssh2" "sshd -t rejected deep sshd_config settings; restored"
      fi
    fi
  fi
  rm -f "$prev"

  # Audit Match blocks for overrides that weaken hardening.
  if grep -Eiq '^[[:space:]]*Match[[:space:]]' "$f" /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
    tmp=$(grep -RniE '^[[:space:]]*(PermitRootLogin[[:space:]]+yes|PermitEmptyPasswords[[:space:]]+yes|PasswordAuthentication[[:space:]]+yes|X11Forwarding[[:space:]]+yes|AllowTcpForwarding[[:space:]]+yes|ForceCommand[[:space:]]+)' "$f" /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -n 10 | tr '\n' ' ')
    [ -n "$tmp" ] && ext_todo "ssh2" "Review Match/override directives in sshd_config(.d): ${tmp:0:260}"
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX2-3: Stealth persistence vectors missed by CPX4
# ---------------------------------------------------------------------
ext2_persistence_deep() {
  echo -e "\n${CPX_CYAN}--- CPX2: stealth persistence (D-Bus, Python, Git, linger, tmpfiles, hidden cron, tunnels, procs, APT) ---${N}"
  local f d h b target p pp comm exe cmd envd line

  # 1) Hidden dotfiles in /etc/cron.* (glob * misses .hidden!).
  for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      b="${f##*/}"
      case "$b" in .placeholder|.gitignore) continue ;; esac
      ext_pkg_owned "$f" && continue
      if ext_may_destroy; then ext_quarantine "$f" "hidden file inside $d"
      else ext_todo "persistence2" "Hidden file inside $d: $f"; fi
    done 3< <(find "$d" -maxdepth 1 -type f -name '.*' -print0 2>/dev/null)
  done

  # 2) SysVinit rc*.d S* symlinks pointing to unpackaged or malicious init scripts.
  for f in /etc/rc[2-5].d/S*; do
    [ -L "$f" ] || continue
    target=$(readlink -f -- "$f" 2>/dev/null)
    [ -f "$target" ] || continue
    ext_pkg_owned "$target" && continue
    ext_protected_path "$target" && continue
    case "${target,,}" in *ccs*|*cyberpatriot*|*vmware*|*vbox*|*open-vm*|*parallels*) continue ;; esac
    ext_tool_required "${target##*/}" && continue
    if ext2_file_has_stealth "$target"; then
      if ext_may_destroy; then
        rm -f -- "$f" && ext_change "persistence2" "$f" "removed SysVinit boot symlink" "pointed to malicious $target"
        ext_quarantine "$target" "malicious unpackaged init.d script"
      else
        ext_todo "persistence2" "Boot symlink $f -> malicious script $target"
      fi
    elif ext_may_destroy && ext_is_custom_prog "$target"; then
      rm -f -- "$f" && ext_change "persistence2" "$f" "disabled unpackaged SysVinit boot symlink" "-> $target"
    fi
  done

  # 3) Systemd user lingering (/var/lib/systemd/linger/*) for unauthorized or non-admin users.
  if [ -d /var/lib/systemd/linger ]; then
    for f in /var/lib/systemd/linger/*; do
      [ -f "$f" ] || continue
      b="${f##*/}"
      if ! ext_is_authorized "$b" || { [ "${AGGRESSIVE_AUTO:-yes}" = "yes" ] && ! ext_tool_required "$b"; }; then
        if ext_may_destroy; then ext_quarantine "$f" "systemd user lingering enabled for '$b' (background persistence without login)"
        else ext_todo "persistence2" "systemd user lingering enabled for '$b': $f"; fi
      fi
    done
  fi

  # 4) Systemd .mount/.automount/.target units & /etc/tmpfiles.d & /etc/systemd/system-preset.
  for f in /etc/systemd/system/*.mount /etc/systemd/system/*.automount /etc/systemd/system/*.target /etc/systemd/system-preset/*.preset /etc/tmpfiles.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_pkg_owned "$f" && continue
    if grep -Eqi '(/etc/(passwd|shadow|gshadow|sudoers)|chmod|0?4755|/tmp/|/var/tmp/|/dev/shm/|curl|wget|nc |netcat|socat|ld[.]so[.]preload)' "$f" 2>/dev/null; then
      if ext_may_destroy; then ext_quarantine "$f" "suspicious systemd/tmpfiles/preset file"
      else ext_todo "persistence2" "Review suspicious systemd/tmpfiles file: $f"; fi
    fi
  done
  for f in /etc/systemd/system/*.wants/*; do
    [ -L "$f" ] || continue
    target=$(readlink -f -- "$f" 2>/dev/null)
    case "$target" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/home/*)
        ext_may_destroy && rm -f -- "$f" && ext_change "persistence2" "$f" "removed systemd wants symlink to $target" ;;
    esac
  done

  # 5) D-Bus system services & policies (unpackaged Exec= backdoors).
  for d in /etc/dbus-1/system.d /usr/share/dbus-1/system-services /usr/share/dbus-1/services /usr/local/share/dbus-1/system-services; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      ext_pkg_owned "$f" && continue
      if [[ "$f" == *.service ]]; then
        line=$(grep -m 1 '^[[:space:]]*Exec=' "$f" 2>/dev/null)
        if [ -n "$line" ] && { ext_cmd_is_malicious "${line#*=}" || ext2_line_has_stealth "$line" || ext_cmd_is_custom "${line#*=}"; }; then
          if ext_may_destroy; then ext_quarantine "$f" "unpackaged suspicious D-Bus service (${line#*=})"
          else ext_todo "persistence2" "Suspicious D-Bus service: $f (${line#*=})"; fi
        fi
      elif [[ "$f" == *.conf ]] && grep -Eqi 'send_destination="\*"|own="\*"' "$f" 2>/dev/null; then
        ext_todo "persistence2" "Unpackaged D-Bus policy with wildcard grant: $f"
      fi
    done
  done

  # 6) Python startup hooks (.pth with import code, sitecustomize.py, usercustomize.py).
  while IFS= read -r -d '' f <&3; do
    ext_pkg_owned "$f" && continue
    b="${f##*/}"
    case "$b" in distutils-precedence.pth|*-nspkg.pth|setuptools.pth|easy-install.pth|_virtualenv.pth) ext2_file_has_stealth "$f" || continue ;; esac
    if [[ "$b" == *.pth ]]; then
      grep -Eqi '^[[:space:]]*import[[:space:]]' "$f" 2>/dev/null || continue
    fi
    if ext_may_destroy && { ext2_file_has_stealth "$f" || grep -Eqi '(os[.]system|subprocess|socket|urllib|base64|exec[(]|eval[(]|/tmp/|/var/tmp/|/dev/shm/)' "$f" 2>/dev/null; }; then
      ext_quarantine "$f" "unpackaged Python startup code-execution hook"
    else
      ext_todo "persistence2" "Unpackaged Python startup hook: $f"
    fi
  done 3< <(find /usr/lib /usr/local/lib /home /root -xdev -maxdepth 7 -type f \( -name 'sitecustomize.py' -o -name 'usercustomize.py' -o -name '*.pth' \) -print0 2>/dev/null)

  # 7) Git config hooksPath / sshCommand / credential.helper & extra dotfiles.
  for f in /etc/gitconfig; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "persistence2" ext2_git_line_bad || true
  done
  while IFS= read -r h <&4; do
    for f in "$h/.gitconfig" "$h/.config/git/config"; do
      [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "persistence2" ext2_git_line_bad || true
    done
    for f in "$h/.cshrc" "$h/.tcshrc" "$h/.kshrc" "$h/.xsession" "$h/.xinitrc" "$h/.forward" "$h/.procmailrc" "$h/.vimrc" "$h/.exrc" "$h/.envrc"; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      if ext2_file_has_stealth "$f"; then
        if ext_may_destroy && [[ "$f" == */.forward || "$f" == */.procmailrc || "$f" == */.envrc ]]; then
          ext_quarantine "$f" "malicious dotfile hook"
        elif [[ "$f" == */.vimrc || "$f" == */.exrc ]]; then
          ext_todo "persistence2" "Review suspicious editor startup file: $f"
        else
          ext_comment_lines "$f" "persistence2" ext2_line_has_stealth || ext_todo "persistence2" "Review suspicious dotfile: $f"
        fi
      fi
    done
    for f in "$h"/.local/share/applications/*.desktop; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      line=$(grep -m 1 '^[[:space:]]*Exec=' "$f" 2>/dev/null)
      [ -n "$line" ] || continue
      if ext_cmd_is_malicious "${line#*=}" || ext2_line_has_stealth "$line"; then
        if ext_may_destroy; then ext_quarantine "$f" "malicious user desktop shortcut (${line#*=})"
        else ext_todo "persistence2" "Malicious desktop shortcut: $f"; fi
      fi
    done
  done 4< <(ext_homes)

  # 8) Extra env/shell hook scanning (PROMPT_COMMAND, HISTFILE=/dev/null, PERL5OPT, NODE_OPTIONS, etc.).
  for f in /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh /etc/environment /etc/environment.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_shell_comment "$f" "persistence2" ext2_line_has_stealth || true
  done
  ext_scan_script_dir "persistence2" /etc/X11/xinit/xinitrc.d /etc/resolvconf/update.d /etc/acpi/events || true

  # 9) Reverse tunnels, covert VPNs, deleted temp binaries, fake kernel threads, LD_PRELOAD env.
  for d in /proc/[0-9]*; do
    p="${d#/proc/}"
    [ "$p" -gt 2 ] 2>/dev/null || continue
    read -r pp _ <<< "$(ext_proc_stat "$p" 2>/dev/null)"
    [ -n "$pp" ] || continue
    comm=$(cat "$d/comm" 2>/dev/null)
    exe=$(readlink "$d/exe" 2>/dev/null)
    cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
    case "${cmd,,} ${exe,,}" in *cyberpatriot*|*/ccs/*|*ccsclient*) continue ;; esac
    # Fake kernel thread name (real kernel threads have ppid=2 or pid=2 and no exe).
    if [ "$pp" != "2" ] && [ -n "$exe" ]; then
      case "$comm" in
        kworker/*|ksoftirqd/*|migration/*|kswapd*|rcu_sched|kthreadd)
          ext_kill_proc "$p" "fake kernel thread '$comm' running $exe" || true
          continue ;;
      esac
    fi
    # Deleted binary executing from temporary folder.
    case "$exe" in
      /tmp/*" (deleted)"|/var/tmp/*" (deleted)"|/dev/shm/*" (deleted)")
        ext_kill_proc "$p" "process executing deleted temp binary ($exe)" || true
        continue ;;
    esac
    # Reverse tunnels / covert remote proxies (skip if VPN required or README mentions tool).
    if [ "${REQ_VPN:-no}" != "yes" ] && ! ext_tool_required "$cmd"; then
      case "${exe##*/}" in
        chisel|ngrok|frpc|frps|cloudflared|ligolo|bore|tmate|iodine|dnscat2|dnscat|ptunnel|httptunnel|hans|tailscaled|zerotier-one|pwncat|autossh)
          ext_kill_proc "$p" "reverse tunnel / covert VPN process (${exe##*/})" || true
          continue ;;
      esac
      if [[ "${cmd,,}" =~ ^([^[:space:]]*/)?(auto)?ssh[[:space:]].*-[a-z]*[rld][[:space:]]*([a-z0-9.*]+:)?[0-9]+(:|$|[[:space:]]) ]]; then
        if ext_may_destroy; then ext_kill_proc "$p" "SSH port-forward/tunnel" || true
        else ext_todo "persistence2" "Active SSH port-forward/tunnel process pid $p: ${cmd:0:140}"; fi
        continue
      fi
    fi
    # Check process environ for LD_PRELOAD / LD_AUDIT.
    if [ -r "$d/environ" ] && tr '\0' '\n' < "$d/environ" 2>/dev/null | grep -Eq '^(LD_PRELOAD|LD_AUDIT)='; then
      envd=$(tr '\0' '\n' < "$d/environ" 2>/dev/null | grep -E '^(LD_PRELOAD|LD_AUDIT)=.' | grep -vE 'libmozsandbox|libgtk3-nocsd|libjemalloc|libtcmalloc|libgamemode|/snap/|gameoverlay' | head -n 2 | tr '\n' ' ')
      [ -n "$envd" ] && ext_todo "persistence2" "Program '$comm' (pid $p) was started with an injected library: $envd"
    fi
  done

  # 10) Packet sniffers / raw sockets.
  if command -v ss >/dev/null 2>&1; then
    line=$(ss -H0wp 2>/dev/null | grep -vE 'NetworkManager|dhclient|systemd-network|wpa_supplicant|avahi' | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "persistence2" "Raw/packet sockets open (verify no sniffer): ${line:0:220}"
  fi

  # 11) APT/dpkg stealth: diversions of system binaries, held security packages, rogue APT keys/pins.
  if command -v dpkg-divert >/dev/null 2>&1; then
    while IFS= read -r line <&3; do
      case "$line" in
        "local diversion"*"bin/"*)
          ext_todo "apt2" "A system program was renamed by hand (dpkg-divert): $line" ;;
      esac
    done 3< <(dpkg-divert --list 2>/dev/null)
  fi
  if command -v apt-mark >/dev/null 2>&1; then
    for b in $(apt-mark showhold 2>/dev/null); do
      case "$b" in
        sudo|openssh-*|openssl|libssl*|libc6|linux-image*|linux-generic|bash|systemd|ufw|apache2*|nginx*|vsftpd|samba*|firefox*|chromium*|google-chrome*|mysql*|mariadb*|postgresql*|php*|exim4*|postfix*|bind9*)
          if ext_may_destroy && apt-mark unhold "$b" >/dev/null 2>&1; then
            ext_change "apt2" "$b" "unheld security-critical package" "package hold blocked security updates"
          else
            ext_todo "apt2" "Security-critical package is on hold: $b"
          fi ;;
        *) ext_todo "apt2" "Package on hold (verify intentional): $b" ;;
      esac
    done
  fi

  # 12) eBPF / kernel taint / DKMS visibility (forensics & detection).
  if command -v bpftool >/dev/null 2>&1; then
    line=$(bpftool prog show 2>/dev/null | grep -E 'name ' | head -n 10 | tr '\n' ' ')
    [ -n "$line" ] && ext_note "kernel2" "Active eBPF programs: ${line:0:220}"
  fi
  if [ -r /proc/sys/kernel/tainted ]; then
    b=$(cat /proc/sys/kernel/tainted 2>/dev/null)
    [ -n "$b" ] && [ "$b" != "0" ] && ext_note "kernel2" "Kernel taint flag is $b (VM tools and drivers from outside the kernel set it)"
  fi
  if [ -d /var/lib/dkms ]; then
    line=$(find /var/lib/dkms -mindepth 1 -maxdepth 1 -type d -printf '%f ' 2>/dev/null)
    [ -n "$line" ] && ext_note "kernel2" "DKMS modules present: $line"
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX2-4: Filesystem, mount options, GRUB hardening, deep attrs/ACLs,
#         symlinks, hidden files, extended SUID/caps
# ---------------------------------------------------------------------
ext2_fstab_add_opts() {
  local mp="$1" need="$2" f=/etc/fstab tmp opts o missing="" okb="no" prev
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  awk -v mp="$mp" '$1 !~ /^#/ && $2 == mp { found = 1 } END { exit !found }' "$f" 2>/dev/null || return 1
  opts=$(awk -v mp="$mp" '$1 !~ /^#/ && $2 == mp { print $4; exit }' "$f" 2>/dev/null)
  for o in ${need//,/ }; do
    case ",$opts," in *",$o,"*) ;; *) missing="${missing:+$missing,}$o" ;; esac
  done
  [ -n "$missing" ] || return 0
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || return 1
  awk -v mp="$mp" -v add="$missing" '
    $1 !~ /^#/ && $2 == mp && NF >= 4 { $4 = $4 "," add }
    { print }' "$f" > "$tmp"
  if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
    prev=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || { rm -f "$tmp"; return 1; }
    cat "$f" > "$prev"
    findmnt --verify >/dev/null 2>&1 && okb="yes"
    ext_backup "$f"
    cat "$tmp" > "$f"
    if [ "$okb" = "yes" ] && ! findmnt --verify >/dev/null 2>&1; then
      cat "$prev" > "$f"
      rm -f "$tmp" "$prev"
      ext_fail "fs2" "/etc/fstab check failed after adding $missing to $mp; restored"
      return 1
    fi
    rm -f "$prev"
    if mount -o "remount,$missing" "$mp" >/dev/null 2>&1; then
      ext_change "fs2" "$mp" "hardened mount options ($missing)" "updated /etc/fstab and remounted"
    else
      ext_change "fs2" "$mp" "added mount options ($missing) to /etc/fstab" "takes effect on reboot"
    fi
  fi
  rm -f "$tmp"
  return 0
}

ext2_fs_mounts_perms() {
  echo -e "\n${CPX_CYAN}--- CPX2: filesystem mounts, GRUB hardening, ACLs, attrs, symlinks, hidden files ---${N}"
  local f d h a tgt kv lchg=0 add_args="" tmp

  # 1) CIS mount options (only for existing separate mount points; safe for apt/boot).
  ext2_fstab_add_opts /dev/shm "nodev,nosuid,noexec" || mount -o remount,nodev,nosuid,noexec /dev/shm >/dev/null 2>&1 || true
  ext2_fstab_add_opts /tmp "nodev,nosuid" || true
  ext2_fstab_add_opts /var/tmp "nodev,nosuid" || true
  ext2_fstab_add_opts /home "nodev,nosuid" || true
  ext2_fstab_add_opts /var/log "nodev,nosuid,noexec" || true
  ext2_fstab_add_opts /var/log/audit "nodev,nosuid,noexec" || true

  # 2) Clear +i/+a immutable/append-only attributes deeper than CPX15.
  if command -v lsattr >/dev/null 2>&1; then
    for d in /etc/systemd/system /etc/apt /etc/pam.d /etc/profile.d /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /root/.ssh /usr/local/bin /usr/local/sbin; do
      [ -d "$d" ] || continue
      while IFS= read -r -d '' f <&3; do
        a=$(lsattr -d -- "$f" 2>/dev/null | awk '{print $1}')
        case "$a" in *i*|*a*) chattr -ia -- "$f" 2>/dev/null && ext_change "perms2" "$f" "cleared immutable/append-only attribute" ;; esac
      done 3< <(find "$d" -xdev -maxdepth 3 \( -type f -o -type d \) ! -type l -print0 2>/dev/null)
    done
  fi

  # 3) Config & log file permissions missed by CPX15.
  for f in /etc/anacrontab /etc/crontab /etc/cron.allow /etc/at.allow /etc/default/grub /var/spool/cron/crontabs/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in /etc/cron.allow|/etc/at.allow) ext_tighten 640 "$f" ;; /var/spool/cron/crontabs/*) ext_tighten 600 "$f" ;; *) ext_tighten 600 "$f" root:root ;; esac
  done
  for f in /etc/cron.d/*; do [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 600 "$f" root:root; done
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 700 "$f" root:root; done
  done
  for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /etc/security/*.conf /etc/pam.d/* /etc/logrotate.conf /etc/logrotate.d/* /etc/rsyslog.conf /etc/rsyslog.d/* /etc/resolv.conf /etc/fstab /etc/nsswitch.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in */opasswd) ext_tighten 600 "$f" root:root ;; *) ext_tighten 644 "$f" ;; esac
  done
  for f in /etc/audit/auditd.conf /etc/audit/rules.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 640 "$f" root:root
  done
  [ -d /var/log/audit ] && [ ! -L /var/log/audit ] && ext_tighten 750 /var/log/audit
  if [ -d /var/log ]; then
    while IFS= read -r -d '' f <&3; do
      chmod g-wx,o-rwx -- "$f" 2>/dev/null && lchg=$((lchg + 1))
    done 3< <(find /var/log -xdev -maxdepth 3 -type f ! -path '/var/log/journal/*' ! -name 'wtmp*' ! -name 'lastlog' ! -name 'btmp*' -perm /037 -print0 2>/dev/null)
    [ "$lchg" -gt 0 ] && ext_change "perms2" "/var/log" "tightened log permissions (g-wx,o-rwx)" "$lchg file(s)"
  fi

  # 4) Extended ACL cleanup on sensitive config dirs/files.
  if command -v getfacl >/dev/null 2>&1 && command -v setfacl >/dev/null 2>&1; then
    for f in /etc/ssh/sshd_config.d/* /etc/cron.d/* /var/spool/cron/crontabs/* /etc/profile /etc/profile.d/* /etc/ld.so.conf.d/* /etc/systemd/system/* /etc/audit/* /etc/apt/sources.list /etc/apt/sources.list.d/* /etc/hosts; do
      [ -e "$f" ] || continue
      if [ -n "$(getfacl --skip-base -p -- "$f" 2>/dev/null)" ]; then
        setfacl -b -- "$f" 2>/dev/null && ext_change "perms2" "$f" "removed extended ACL"
      fi
    done
  fi

  # 5) Suspicious symlinks pointing to sensitive auth/key files.
  for d in /tmp /var/tmp /dev/shm /home /var/www /srv/www; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      tgt=$(readlink -f -- "$f" 2>/dev/null)
      case "$tgt" in
        /etc/passwd|/etc/shadow|/etc/gshadow|/etc/sudoers|/etc/sudoers.d/*|/root/.ssh/*|/etc/ssh/ssh_host_*_key)
          ext_protected_path "$f" && continue
          if ext_may_destroy; then rm -f -- "$f" && ext_change "fs2" "$f" "removed suspicious symlink to $tgt"
          else ext_todo "fs2" "Suspicious symlink $f -> $tgt"; fi ;;
      esac
    done 3< <(find "$d" -xdev -maxdepth 5 -type l -print0 2>/dev/null)
  done

  # 6) Hidden dotfiles/executables in temp/web/opt/usr/local directories.
  for d in /tmp /var/tmp /dev/shm /var/www /srv/www /opt /usr/local/bin /usr/local/sbin; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      kv="${f##*/}"
      case "$kv" in .X*-lock|.htaccess|.htpasswd|.gitignore|.gitkeep|.env|.placeholder) continue ;; esac
      ext_pkg_owned "$f" && continue
      ext_protected_path "$f" && continue
      if [ -x "$f" ] || ext2_file_has_stealth "$f"; then
        if ext_may_destroy; then ext_quarantine "$f" "hidden executable/suspicious dotfile in $d"
        else ext_todo "fs2" "Hidden executable/suspicious dotfile: $f"; fi
      fi
    done 3< <(find "$d" -xdev -maxdepth 4 \( -path '*/.git/*' -o -path '*/node_modules/*' -o -path '*/.venv/*' -o -path '*/venv/*' \) -prune -o -type f -name '.*' -print0 2>/dev/null)
  done

  # 7) User .gnupg / DB history file permissions and password leak check.
  while IFS= read -r h <&4; do
    if [ -d "$h/.gnupg" ] && [ ! -L "$h/.gnupg" ]; then
      ext_tighten 700 "$h/.gnupg"
      while IFS= read -r -d '' f <&3; do ext_tighten 600 "$f"; done 3< <(find "$h/.gnupg" -maxdepth 2 -type f -print0 2>/dev/null)
    fi
    for f in "$h/.mysql_history" "$h/.psql_history" "$h/.sqlite_history"; do
      [ -f "$f" ] || continue
      ext_tighten 600 "$f"
      grep -Eiq '(identified[[:space:]]+by|password|passwd)' "$f" 2>/dev/null && ext_todo "accounts2" "Database history may contain credentials: $f"
    done
  done 4< <(ext_homes)

  # 8) Extra SUID/SGID check for binaries outside CPX_NEVER_SUID.
  for kv in rsync strace ltrace perf docker podman nsenter setpriv systemd-run journalctl; do
    f=$(command -v "$kv" 2>/dev/null) || continue
    [ -f "$f" ] || continue
    if [ -n "$(find "$f" \( -perm -4000 -o -perm -2000 \) 2>/dev/null)" ]; then
      chmod u-s,g-s -- "$f" 2>/dev/null && ext_change "suid2" "$f" "removed SUID/SGID from $kv"
    fi
  done

  # 9) GRUB kernel hardening flags (audit=1, audit_backlog_limit=8192, pti=on, slab_nomerge, init_on_alloc=1).
  f=/etc/default/grub
  if [ -f "$f" ] && [ ! -L "$f" ] && command -v update-grub >/dev/null 2>&1; then
    for kv in audit=1 audit_backlog_limit=8192 pti=on slab_nomerge init_on_alloc=1; do
      grep -Eq "^[[:space:]]*GRUB_CMDLINE_LINUX(_DEFAULT)?=.*[\"[:space:]]${kv%%=*}([=\"[:space:]]|\$)" "$f" 2>/dev/null || add_args="${add_args:+$add_args }$kv"
    done
    if [ -n "$add_args" ]; then
      ext_backup "$f"
      tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
      if [ -n "$tmp" ]; then
        awk -v add="$add_args" '
          !done && /^[ \t]*GRUB_CMDLINE_LINUX="[^"]*"/ {
            if (match($0, /"[^"]*"/)) {
              inner = substr($0, RSTART + 1, RLENGTH - 2)
              sep = (inner == "" ? "" : " ")
              $0 = substr($0, 1, RSTART) inner sep add substr($0, RSTART + RLENGTH - 1)
              done = 1
            }
          }
          { print }
          END { if (!done) print "GRUB_CMDLINE_LINUX=\"" add "\"" }' "$f" > "$tmp"
        cat "$tmp" > "$f"
        rm -f "$tmp"
        if update-grub >/dev/null 2>&1; then
          ext_change "grub2" "$f" "added kernel hardening boot args" "$add_args"
        else
          ext_restore "$f"
          update-grub >/dev/null 2>&1 || true
          ext_fail "grub2" "update-grub failed after adding boot args; restored"
        fi
      fi
    fi

  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX2-5: Firewall conflicts/loopback, extra sysctl, extra kmods,
#         systemd-resolved, AppArmor enforcement, container hygiene
# ---------------------------------------------------------------------
ext2_network_kernel_mac() {
  echo -e "\n${CPX_CYAN}--- CPX2: firewall conflicts, extra sysctl/kmods, resolved, AppArmor, containers ---${N}"
  local f m line tmp

  # 1) UFW loopback hygiene & conflicting nftables.service check.
  if command -v ufw >/dev/null 2>&1 && [ "${FIREWALL_REQUIRED:-yes}" != "no" ] && ufw status 2>/dev/null | grep -q 'Status: active'; then
    if ! ufw status verbose 2>/dev/null | grep -Eq 'Anywhere on lo.*ALLOW IN'; then
      ufw allow in on lo >/dev/null 2>&1 && ufw allow out on lo >/dev/null 2>&1 && \
      ufw deny in from 127.0.0.0/8 >/dev/null 2>&1 && ufw deny in from ::1 >/dev/null 2>&1 && \
      ext_change "firewall2" "ufw" "added CIS loopback rules (allow lo, deny spoofed 127.0.0.0/8 and ::1)"
    fi
    if ext_unit_exists nftables.service && systemctl is-enabled --quiet nftables.service 2>/dev/null; then
      # Stopping nftables.service flushes every rule, so UFW has to load its own rules again.
      if ext_may_destroy && systemctl disable --now nftables.service >/dev/null 2>&1; then
        ufw reload >/dev/null 2>&1 || ufw --force enable >/dev/null 2>&1
        ext_change "firewall2" "nftables.service" "disabled" "it clears the UFW rules at boot"
      else
        ext_todo "firewall2" "Both UFW and nftables.service are enabled - verify rules do not conflict"
      fi
    fi
  fi
  if command -v ip >/dev/null 2>&1; then
    line=$(ip -o link show 2>/dev/null | grep 'PROMISC' | awk -F: '{print $2}' | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "network2" "Network interface(s) in PROMISC mode (possible sniffer): $line"
    if [ "${REQ_VPN:-no}" != "yes" ]; then
      line=$(ip -o link show 2>/dev/null | awk -F: '{print $2}' | tr -d ' ' | grep -E '^(tun|tap|wg|zt|tailscale)[0-9]*' | tr '\n' ' ')
      [ -n "$line" ] && ext_todo "network2" "VPN/tunnel interface(s) detected (verify README requires): $line"
    fi
  fi

  # 2) Extra CIS sysctl keys not set by CPX9.
  f=/etc/sysctl.d/99-cp-ext2.conf
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
  if [ -n "$tmp" ]; then
    {
      echo "# CyberPatriot CPX2 extra kernel/network hardening"
      for line in \
        net.ipv4.conf.all.arp_ignore=1 \
        net.ipv4.conf.all.arp_announce=2 \
        net.ipv4.conf.default.arp_ignore=1 \
        net.ipv4.conf.default.arp_announce=2 \
        net.ipv4.icmp_ratelimit=100 \
        net.ipv4.tcp_timestamps=0 \
        net.ipv6.conf.all.autoconf=0 \
        net.ipv6.conf.default.autoconf=0 \
        net.ipv6.conf.all.use_tempaddr=2 \
        net.ipv6.conf.default.use_tempaddr=2 \
        vm.mmap_min_addr=65536 \
        kernel.core_uses_pid=1; do
        m="${line%%=*}"
        [ -e "/proc/sys/${m//.//}" ] && echo "$m = ${line#*=}"
      done
    } > "$tmp"
    if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      chmod 644 "$f" 2>/dev/null
      sysctl --system >/dev/null 2>&1 || true
      ext_change "sysctl2" "$f" "applied extra kernel/network sysctl parameters"
    fi
    rm -f "$tmp"
  fi

  # 3) Extra exotic kernel module blacklists + unload currently loaded ones.
  f=/etc/modprobe.d/cpx2-blacklist.conf
  if [ ! -f "$f" ]; then
    {
      echo "# CyberPatriot CPX2 extra kernel module blacklists"
      for m in can atm ax25 netrom rose nfc appletalk ipx decnet x25 econet vivid; do
        echo "install $m /bin/false"
        echo "blacklist $m"
      done

      if ! ext_word_in bluetooth "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}"; then
        echo "install bluetooth /bin/false"
        echo "blacklist bluetooth"
        echo "install btusb /bin/false"
        echo "blacklist btusb"
      fi
    } > "$f"
    chmod 644 "$f" 2>/dev/null
    ext_change "kernel2" "$f" "blacklisted extra unused kernel modules"
  fi
  for m in dccp sctp rds tipc cramfs freevxfs jffs2 hfs hfsplus can atm ax25 netrom rose nfc appletalk ipx decnet x25 econet vivid; do
    if lsmod 2>/dev/null | awk '{print $1}' | grep -qx "$m"; then
      modprobe -r "$m" >/dev/null 2>&1 && ext_change "kernel2" "$m" "unloaded blacklisted kernel module"
    fi
  done

  # 4) systemd-resolved: disable LLMNR and MulticastDNS.
  if [ -d /etc/systemd ] && { ext_unit_exists systemd-resolved.service || [ -f /etc/systemd/resolved.conf ]; }; then
    mkdir -p /etc/systemd/resolved.conf.d 2>/dev/null
    f=/etc/systemd/resolved.conf.d/99-cpx2.conf
    if [ ! -f "$f" ]; then
      printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      systemctl is-active --quiet systemd-resolved 2>/dev/null && systemctl restart systemd-resolved >/dev/null 2>&1 || true
      ext_change "network2" "$f" "disabled LLMNR and MulticastDNS"
    fi
  fi

  # 5) Check /etc/resolv.conf for unexpected non-private/non-standard nameservers.
  if [ -f /etc/resolv.conf ]; then
    line=$(awk '$1 == "nameserver" {print $2}' /etc/resolv.conf 2>/dev/null | grep -Ev '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|208\.67\.22[02]\.22[02])' | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "network2" "Unusual DNS nameserver(s) in /etc/resolv.conf: $line"
  fi

  # 6) AppArmor: enforce key daemon profiles stuck in complain mode.
  if command -v aa-enforce >/dev/null 2>&1 && [ -d /etc/apparmor.d ] && systemctl is-active --quiet apparmor 2>/dev/null; then
    for prof in /etc/apparmor.d/usr.sbin.apache2 /etc/apparmor.d/usr.sbin.nginx /etc/apparmor.d/usr.sbin.mysqld /etc/apparmor.d/usr.sbin.vsftpd /etc/apparmor.d/usr.sbin.smbd /etc/apparmor.d/usr.sbin.named /etc/apparmor.d/usr.sbin.cupsd /etc/apparmor.d/usr.sbin.tcpdump /etc/apparmor.d/usr.sbin.ntpd /etc/apparmor.d/usr.sbin.chronyd /etc/apparmor.d/usr.sbin.rsyslogd; do
      [ -f "$prof" ] || continue
      if command -v aa-status >/dev/null 2>&1 && aa-status 2>/dev/null | awk '/complain mode/{f=1;next} /profiles are in|processes are/{f=0} f' | grep -q "${prof##*/}"; then
        aa-enforce "$prof" >/dev/null 2>&1 && ext_change "apparmor2" "$prof" "switched from complain to enforce mode"
      fi
    done
    if command -v aa-status >/dev/null 2>&1; then
      line=$(aa-status 2>/dev/null | grep -E '^[0-9]+ profiles are in complain mode' | head -n 1)
      case "$line" in ""|"0 "*) ;; *) ext_note "apparmor2" "AppArmor reports: $line" ;; esac
    fi
  fi

  # 7) Container hygiene (Docker/Podman/LXC).
  if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
    [ -S /var/run/docker.sock ] && ext_tighten 660 /var/run/docker.sock
    line=$(docker ps --format '{{.Names}}' 2>/dev/null | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "docker2" "Running Docker containers (verify README requires): $line"
    if command -v python3 >/dev/null 2>&1; then
      for m in $(docker ps -q 2>/dev/null); do
        if docker inspect --format '{{.HostConfig.Privileged}} {{.HostConfig.NetworkMode}} {{range .Mounts}}{{.Source}} {{end}}' "$m" 2>/dev/null | grep -Eq '(^true |^[^ ]* host | / | /etc | /root )'; then
          ext_todo "docker2" "Container $m is privileged, uses host network, or mounts sensitive host paths"
        fi
      done
    fi
    f=/etc/docker/daemon.json
    if [ -f "$f" ] && command -v python3 >/dev/null 2>&1; then
      tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
      if [ -n "$tmp" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
ch=False
for k,v in [("no-new-privileges",True),("live-restore",True)]:
    if d.get(k) != v: d[k]=v; ch=True
if ch: print(json.dumps(d,indent=2))
' "$f" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        ext_backup "$f"
        cat "$tmp" > "$f"
        ext_change "docker2" "$f" "enabled no-new-privileges and live-restore"
        ext7_docker_restart old "$f" || true
      fi
      rm -f "$tmp"
    fi
  fi
  ext_word_in podman "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}" || ext_svc_off podman.socket "Podman socket not required by README" || true
  if ! ext_word_in lxc "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}" && ! ext_word_in lxd "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}"; then
    ext_svc_off lxc.service "LXC not required by README" || true
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX2-6: Extra services, packages, Snap/Flatpak, web/DB/DNS/mail/proxy,
#         auditd/rsyslog/fail2ban/chrony/rkhunter, Chrome/Firefox/Thunderbird,
#         Ubuntu/Mint/Debian OS-specific gaps
# ---------------------------------------------------------------------
ext2_services_apps_deep() {
  echo -e "\n${CPX_CYAN}--- CPX2: extra services, apps, databases, browsers, OS-specific hardening ---${N}"
  local f d h p s tmp ch line f2b_backend

  # 1) Disable telemetry, LAN sharing, and extra remote-access services.
  for s in warpinator.service whoopsie.service kerneloops.service ubuntu-report.service \
           rustdesk.service nxserver.service webmin.service usermin.service guacd.service \
           shellinabox.service ttyd.service wetty.service ModemManager.service rsync.socket; do
    ext_svc_off "$s" "unneeded telemetry, sharing, or remote-access service" || true
  done
  if [ "${REQ_NFS:-no}" != "yes" ]; then
    for s in nfs-mountd.service nfs-idmapd.service nfs-blkmap.service rpc-statd.service; do
      ext_svc_off "$s" "NFS not required by README" || true
    done
  fi
  if ! ext_word_in bluetooth "${KEEP_SERVICES:-} ${REQUIRED_SOFTWARE:-}"; then
    ext_svc_off bluetooth.service "Bluetooth not required by README" || true
  fi

  # 2) Extra prohibited packages not in CPX_EXTRA_PROHIBITED.
  local extra_pkgs="netdiscover scapy evil-winrm bloodhound w3af setoolkit chisel ngrok cloudflared tailscale zerotier-one nomachine webmin usermin guacamole shellinabox ttyd aria2 xmrig cpuminer radare2 lutris retroarch pcsx2 dolphin-emu kodi plexmediaserver jellyfin doom quake wine wine64 winetricks popcorntime transmission qbittorrent deluge frostwire syncthing teamviewer anydesk tightvncserver tigervnc-standalone-server x11vnc realvnc-vnc-server vnc4server vino xrdp warpinator popularity-contest whoopsie"
  local -A inst2=()
  while IFS= read -r p; do [ -n "$p" ] && inst2[$p]=1; done < <(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 2>/dev/null | awk '$2 ~ /^ii/ {print $1}')
  for p in $extra_pkgs; do
    [ -n "${inst2[$p]+x}" ] || continue
    ext_word_in "$p" "${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}" && continue
    case "$p" in
      xrdp|x11vnc|vino|tightvncserver|tigervnc-standalone-server|realvnc-vnc-server|vnc4server|teamviewer|anydesk|rustdesk|nomachine)
        [ "${REQ_REMOTE_ACCESS:-no}" = "yes" ] && continue ;;
      tailscale|zerotier-one)
        [ "${REQ_VPN:-no}" = "yes" ] && continue ;;
    esac
    ext_purge_pkg "$p" || true
  done

  # Broader Snap & Flatpak prohibited sweep (hacking/tunnels/P2P/games/remote-access).
  local re_bad_app='(wireshark|nmap|hydra|john|hashcat|sqlmap|metasploit|chisel|ngrok|rustdesk|nomachine|webmin|cockpit|qbittorrent|transmission|deluge|rtorrent|kodi|lutris|steam|minecraft|retroarch|wine|torbrowser|tor-browser|xmrig|anydesk|teamviewer)'
  if command -v snap >/dev/null 2>&1; then
    while IFS= read -r s <&3; do
      [ -n "$s" ] || continue
      if [[ "${s,,}" =~ $re_bad_app ]] && ! ext_tool_required "$s"; then
        if ext_may_destroy && timeout 300 snap remove --purge "$s" >/dev/null 2>&1; then ext_change "packages2" "snap:$s" "removed prohibited snap"
        else ext_todo "packages2" "Review snap package: $s"; fi
      fi
    done 3< <(snap list 2>/dev/null | awk 'NR > 1 {print $1}')
  fi
  if command -v flatpak >/dev/null 2>&1; then
    while IFS= read -r s <&3; do
      [ -n "$s" ] || continue
      if [[ "${s,,}" =~ $re_bad_app ]] && ! ext_tool_required "$s"; then
        if ext_may_destroy && timeout 300 flatpak uninstall -y "$s" >/dev/null 2>&1; then ext_change "packages2" "flatpak:$s" "removed prohibited flatpak"
        else ext_todo "packages2" "Review flatpak app: $s"; fi
      fi
    done 3< <(flatpak list --app --columns=application 2>/dev/null | sort -u)
  fi

  # Report compilers (never auto-purge in case README/build needs them).
  line=""
  for p in gcc g++ clang nasm rustc go; do command -v "$p" >/dev/null 2>&1 && line="${line:+$line }$p"; done
  [ -n "$line" ] && ext_note "packages2" "Compilers installed: $line"

  # 3) Lighttpd / Caddy / Tomcat / Nginx headers / PHP extras.
  if [ -f /etc/lighttpd/lighttpd.conf ] && command -v lighttpd >/dev/null 2>&1; then
    f=/etc/lighttpd/lighttpd.conf
    ch=0
    if grep -Eq '^[[:space:]]*dir-listing[.]activate[[:space:]]*=[[:space:]]*"enable"' "$f"; then
      ext_backup "$f"
      sed -i -E 's/(dir-listing[.]activate[[:space:]]*=[[:space:]]*)"enable"/\1"disable"/' "$f"; ch=1
    fi
    if ! grep -Eq '^[[:space:]]*server[.]tag[[:space:]]*=' "$f"; then
      ext_backup "$f"; ext_append_line "$f" 'server.tag = "lighttpd"'; ch=1
    fi
    if [ "$ch" -eq 1 ]; then
      if lighttpd -t -f "$f" >/dev/null 2>&1; then
        ext_change "web2" "$f" "hardened lighttpd (dir-listing off, server.tag hidden)"
        ext_restart_or_restore lighttpd "$f" || true
      else
        ext_restore "$f"; ext_fail "web2" "lighttpd -t failed; restored"
      fi
    fi
  fi
  if [ -f /etc/caddy/Caddyfile ] && grep -Eiq '(file_server[[:space:]]+browse|admin[[:space:]]+0[.]0[.]0[.]0|admin[[:space:]]+:)' /etc/caddy/Caddyfile; then
    ext_todo "web2" "Review /etc/caddy/Caddyfile for directory browsing or exposed admin API"
  fi
  for d in /var/lib/tomcat*/webapps /opt/tomcat*/webapps; do
    [ -d "$d" ] || continue
    for p in examples docs host-manager; do
      if [ -d "$d/$p" ] && ext_may_destroy; then
        ext_quarantine "$d/$p" "unneeded Tomcat sample/admin webapp"
      fi
    done
    [ -d "$d/manager" ] && ext_todo "web2" "Tomcat manager app present: $d/manager (remove unless README requires)"
  done
  for f in /etc/tomcat*/server.xml /opt/tomcat*/conf/server.xml; do
    [ -f "$f" ] || continue
    if grep -q 'autoDeploy="true"' "$f"; then
      ext_backup "$f"
      sed -i 's/autoDeploy="true"/autoDeploy="false"/g' "$f"
      ext_change "web2" "$f" "disabled Tomcat autoDeploy"
    fi
  done
  if [ -d /etc/nginx/conf.d ] && command -v nginx >/dev/null 2>&1; then
    f=/etc/nginx/conf.d/99-cpx2-headers.conf
    if [ ! -f "$f" ]; then
      cat > "$f" <<'CPX2NGX'
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
CPX2NGX
      chmod 644 "$f" 2>/dev/null
      if nginx -t >/dev/null 2>&1; then
        ext_change "nginx2" "$f" "added HTTP security headers"
        systemctl is-active --quiet nginx 2>/dev/null && systemctl reload nginx >/dev/null 2>&1 || true
      else
        rm -f "$f"
      fi
    fi
  fi
  for f in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini; do
    [ -f "$f" ] || continue
    ext_kv "$f" session.cookie_samesite Strict " = " php2 || true
    ext_kv "$f" cgi.fix_pathinfo 0 " = " php2 || true
    ext_kv "$f" enable_dl Off " = " php2 || true
  done
  for f in /etc/php/*/fpm/pool.d/*.conf; do
    [ -f "$f" ] || continue
    if grep -Eq '^[[:space:]]*(user|group)[[:space:]]*=[[:space:]]*root[[:space:]]*$' "$f" && id www-data >/dev/null 2>&1; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*(user|group)[[:space:]]*=[[:space:]]*)root[[:space:]]*$/\1www-data/' "$f"
      ext_change "php2" "$f" "switched php-fpm pool from root to www-data"
    fi
  done

  # 4) Extra DB hardening: MongoDB, Redis dangerous commands, MySQL skip-show-database, PostgreSQL DDL logging.
  f=/etc/mongod.conf
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    ch=0
    if ! ext_port_readme_allowed 27017 tcp && grep -Eq '^[[:space:]]*bindIp:[[:space:]]*(0[.]0[.]0[.]0|::)' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*bindIp:[[:space:]]*).*/\1127.0.0.1/' "$f"; ch=1
      ext_change "mongodb2" "$f" "bound MongoDB to 127.0.0.1"
    fi
    if ! grep -Eq '^[[:space:]]*authorization:[[:space:]]*enabled' "$f"; then
      ext_todo "mongodb2" "MongoDB authorization not confirmed enabled in $f"
    fi
    [ "$ch" -eq 1 ] && ext_restart_or_restore mongod "$f" || true
  fi
  f=/etc/redis/redis.conf
  if [ -f "$f" ]; then
    ch=0
    for p in FLUSHALL FLUSHDB DEBUG; do
      if ! grep -Eq "^[[:space:]]*rename-command[[:space:]]+$p[[:space:]]+\"\"" "$f"; then
        ext_backup "$f"
        ext_append_line "$f" "rename-command $p \"\""
        ch=1
      fi
    done
    [ "$ch" -eq 1 ] && { ext_change "redis2" "$f" "disabled dangerous Redis commands (FLUSHALL, FLUSHDB, DEBUG)"; ext_restart_or_restore redis-server "$f" || true; }
  fi
  for f in /etc/postgresql/*/*/postgresql.conf; do
    [ -f "$f" ] || continue
    ext_kv "$f" log_statement "'ddl'" " = " postgresql2 || true

  done
  if [ -d /etc/mysql ] && [ -d /etc/mysql/conf.d ]; then
    f=/etc/mysql/conf.d/99-cpx2.cnf
    if [ ! -f "$f" ]; then
      # "loose_" makes MySQL/MariaDB skip an option its version does not know instead of refusing to start.
      printf '[mysqld]\nloose_skip_show_database\nloose_local_infile=0\nloose_skip_symbolic_links\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      ch=1
      for s in mysql mariadb; do
        systemctl is-active --quiet "$s" 2>/dev/null || continue
        if ! systemctl restart "$s" >/dev/null 2>&1 || ! systemctl is-active --quiet "$s" 2>/dev/null; then
          rm -f "$f"; ch=0
          systemctl restart "$s" >/dev/null 2>&1 || true
          ext_fail "mysql2" "$s did not start with $f; file removed"
        fi
        break
      done
      [ "$ch" -eq 1 ] && ext_change "mysql2" "$f" "added skip-show-database, local-infile=0, no symbolic links"
    fi
  fi

  # 5) Mail/DNS/Proxy/VPN: Debian Exim4, dnsmasq, unbound, Squid extras, OpenVPN/WireGuard perms.
  f=/etc/exim4/update-exim4.conf.conf
  if [ -f "$f" ] && [ "${REQ_MAIL:-no}" != "yes" ] && command -v update-exim4.conf >/dev/null 2>&1; then
    ch=0
    ext_kv "$f" dc_eximconfig_configtype "'local'" "=" mail2 && ch=1 || true
    ext_kv "$f" dc_local_interfaces "'127.0.0.1 ; ::1'" "=" mail2 && ch=1 || true
    if [ "$ch" -eq 1 ]; then
      update-exim4.conf >/dev/null 2>&1 && ext_restart_or_restore exim4 "$f" || true
    fi
  fi
  f=/etc/dnsmasq.conf
  if [ -f "$f" ] && [ "${REQ_DNS:-no}" != "yes" ] && command -v dnsmasq >/dev/null 2>&1; then
    ch=0
    if ! grep -Eq '^[[:space:]]*bind-interfaces' "$f"; then ext_backup "$f"; ext_append_line "$f" "bind-interfaces"; ch=1; fi
    if ! grep -Eq '^[[:space:]]*listen-address=' "$f"; then ext_backup "$f"; ext_append_line "$f" "listen-address=127.0.0.1"; ch=1; fi
    [ "$ch" -eq 1 ] && { ext_change "dns2" "$f" "restricted dnsmasq to loopback"; ext_restart_or_restore dnsmasq "$f" || true; }
  fi
  if [ -d /etc/unbound/unbound.conf.d ] && command -v unbound-checkconf >/dev/null 2>&1; then
    f=/etc/unbound/unbound.conf.d/99-cpx2.conf
    if [ ! -f "$f" ]; then
      printf 'server:\n    hide-identity: yes\n    hide-version: yes\n    qname-minimisation: yes\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      if unbound-checkconf >/dev/null 2>&1; then ext_change "dns2" "$f" "hardened unbound (hide-identity/version, qname-minimisation)"
      else rm -f "$f"; fi
    fi
  fi
  for f in /etc/squid/squid.conf /etc/squid3/squid.conf; do
    [ -f "$f" ] || continue
    ch=0
    if ! grep -Eq '^[[:space:]]*httpd_suppress_version_string[[:space:]]+on' "$f"; then ext_backup "$f"; ext_append_line "$f" "httpd_suppress_version_string on"; ch=1; fi
    if ! grep -Eq '^[[:space:]]*forwarded_for[[:space:]]+off' "$f"; then ext_backup "$f"; ext_append_line "$f" "forwarded_for off"; ch=1; fi
    [ "$ch" -eq 1 ] && ext_change "proxy2" "$f" "hid Squid version and forwarded_for header"
  done
  for d in /etc/openvpn /etc/wireguard; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      ext_tighten 600 "$f" root:root
      if [[ "$f" == /etc/openvpn/* ]] && grep -Eiq '^(cipher[[:space:]]+(BF-CBC|DES|RC4)|auth-user-pass[[:space:]]+/)' "$f" 2>/dev/null; then
        ext_todo "vpn2" "OpenVPN config uses weak cipher or plaintext creds file: $f"
      fi
    done 3< <(find "$d" -maxdepth 3 -type f \( -name '*.conf' -o -name '*.ovpn' -o -name '*.key' -o -name '*.pem' \) -print0 2>/dev/null)
  done

  # 6) auditd.conf, rsyslog remote forwarding audit, Fail2ban sshd jail, chrony cmdport 0, rkhunter hardening.
  f=/etc/audit/auditd.conf
  if [ -f "$f" ]; then
    ext_kv "$f" max_log_file_action keep_logs " = " audit2 || true
    ext_kv "$f" space_left_action syslog " = " audit2 || true
    ext_kv "$f" admin_space_left_action suspend " = " audit2 || true
    ext_kv "$f" disk_full_action syslog " = " audit2 || true
  fi

  if command -v fail2ban-client >/dev/null 2>&1 && [ "${ENABLE_FAIL2BAN:-yes}" != "no" ]; then
    mkdir -p /etc/fail2ban/jail.d 2>/dev/null
    f=/etc/fail2ban/jail.d/99-cpx2-sshd.local
    if [ ! -f "$f" ] && [ "${SSH_REQUIRED:-no}" = "yes" ]; then
      if [ -f /var/log/auth.log ]; then f2b_backend="auto"; else f2b_backend="systemd"; fi
      printf '[sshd]\nenabled = true\nbackend = %s\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n' "$f2b_backend" > "$f"
      chmod 644 "$f" 2>/dev/null
      if fail2ban-client -t >/dev/null 2>&1; then
        systemctl enable --now fail2ban >/dev/null 2>&1 || systemctl restart fail2ban >/dev/null 2>&1 || true
        ext_change "fail2ban2" "$f" "enabled Fail2ban sshd jail (backend=$f2b_backend)"
      else
        rm -f "$f"
      fi
    fi
  fi
  if [ -d /etc/chrony/conf.d ]; then
    f=/etc/chrony/conf.d/99-cpx2.conf
    if [ ! -f "$f" ]; then
      printf 'cmdport 0\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      systemctl is-active --quiet chrony 2>/dev/null && systemctl restart chrony >/dev/null 2>&1 || true
      ext_change "time2" "$f" "disabled chrony remote command port (cmdport 0)"
    fi
  fi
  if [ -f /etc/rkhunter.conf ]; then
    ext_kv /etc/rkhunter.conf ALLOW_SSH_ROOT_USER no "=" scanner2 || true
    ext_kv /etc/rkhunter.conf WEB_CMD '""' "=" scanner2 || true
  fi

  # 7) Chrome/Chromium + Firefox policies.json merge + Thunderbird hardening.
  if [ "${HARDEN_BROWSER:-yes}" != "no" ] && command -v python3 >/dev/null 2>&1; then
    for d in /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/chromium-browser/policies/managed; do
      [ -d "${d%/managed}" ] || [ -d "$d" ] || continue
      mkdir -p "$d" 2>/dev/null || continue
      f="$d/99-cpx2.json"
      if [ ! -f "$f" ]; then
        cat > "$f" <<'CPX2CHR'
{
  "AutofillAddressEnabled": false,
  "AutofillCreditCardEnabled": false,
  "SafeBrowsingProtectionLevel": 2,
  "SafeBrowsingForTrustedSourcesEnabled": true,
  "BlockThirdPartyCookies": true,
  "DefaultPopupsSetting": 2,
  "PasswordManagerEnabled": false,
  "SitePerProcess": true,
  "SSLVersionMin": "tls1.2",
  "DownloadRestrictions": 1,
  "DefaultGeolocationSetting": 2,
  "MetricsReportingEnabled": false,
  "UrlKeyedAnonymizedDataCollectionEnabled": false,
  "RemoteDebuggingAllowed": false,
  "HttpsOnlyMode": "force_enabled"
}
CPX2CHR
        chmod 644 "$f" 2>/dev/null
        ext_change "browser2" "$f" "wrote modern Chrome/Chromium managed policy"
      fi
    done
    for f in /etc/firefox/policies/policies.json /etc/firefox-esr/policies/policies.json /usr/lib/firefox/distribution/policies.json /usr/lib/firefox-esr/distribution/policies.json; do
      [ -d "${f%/*}" ] || continue
      tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || continue
      if python3 -c 'import json,os,sys
p=sys.argv[1]
data={}
if os.path.exists(p):
    try: data=json.load(open(p))
    except Exception: data={}
pol=data.setdefault("policies",{})
ch=False
want={
  "DisableTelemetry": True,
  "DisableFirefoxStudies": True,
  "DisablePocket": True,
  "DisableFormHistory": True,
  "OfferToSaveLogins": False,
  "PasswordManagerEnabled": False,
  "HttpsOnlyMode": "enabled",
  "SSLVersionMin": "tls1.2",
  "ExtensionUpdate": True,
  "AppAutoUpdate": True,
  "DisableAppUpdate": False,
  "PopupBlocking": {"Default": True, "Locked": True},
  "EnableTrackingProtection": {"Value": True, "Cryptomining": True, "Fingerprinting": True}
}
for k,v in want.items():
    if pol.get(k) != v:
        pol[k]=v; ch=True
if ch: print(json.dumps(data,indent=2))
' "$f" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
        [ -f "$f" ] && ext_backup "$f"
        cat "$tmp" > "$f"
        chmod 644 "$f" 2>/dev/null
        ext_change "browser2" "$f" "merged hardened Firefox enterprise policies"
      fi
      rm -f "$tmp"
    done
  fi

  # Firefox extensions inventory + Thunderbird profile hardening.
  while IFS= read -r h <&4; do
    for f in "$h"/.mozilla/firefox/*/extensions.json "$h"/snap/firefox/common/.mozilla/firefox/*/extensions.json; do
      [ -f "$f" ] && command -v python3 >/dev/null 2>&1 || continue
      line=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
xs=[a.get("defaultLocale",{}).get("name",a.get("id","?")) for a in d.get("addons",[]) if a.get("type")=="extension" and a.get("location") not in ("app-builtin","app-system-defaults")]
print(", ".join(xs))' "$f" 2>/dev/null)
      [ -n "$line" ] && ext_todo "browser2" "Firefox add-ons in $f (remove unauthorized): $line"
    done
    if ! pgrep -x thunderbird >/dev/null 2>&1; then
      for d in "$h"/.thunderbird/*/ "$h"/snap/thunderbird/common/.thunderbird/*/; do
        [ -d "$d" ] && [ -f "${d}prefs.js" ] || continue
        f="${d}user.js"
        if [ ! -f "$f" ] || ! grep -q 'CPX2 Thunderbird' "$f" 2>/dev/null; then
          cat >> "$f" <<'CPX2TB'
// CPX2 Thunderbird hardening
user_pref("javascript.enabled", false);
user_pref("mailnews.message_display.disable_remote_image", true);
user_pref("security.tls.version.min", 3);
user_pref("signon.rememberSignons", false);
CPX2TB
          chown --reference="$d" "$f" 2>/dev/null || true
          chmod 644 "$f" 2>/dev/null
          ext_change "browser2" "$f" "hardened Thunderbird profile (no JS, no remote images, TLS 1.2+, no saved passwords)"
        fi
      done
    fi
  done 4< <(ext_homes)

  # 8) OS-specific: Ubuntu GDM3 user list/banner, Mint Cinnamon dconf permissions & Timeshift, Samba usershares.
  if [ -d /etc/gdm3 ] && command -v dconf >/dev/null 2>&1; then
    mkdir -p /etc/dconf/profile /etc/dconf/db/gdm.d 2>/dev/null
    if [ ! -f /etc/dconf/profile/gdm ]; then
      printf 'user-db:user\nsystem-db:gdm\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n' > /etc/dconf/profile/gdm
      chmod 644 /etc/dconf/profile/gdm 2>/dev/null
    fi
    f=/etc/dconf/db/gdm.d/99-cpx2-login
    if [ ! -f "$f" ]; then
      printf "[org/gnome/login-screen]\ndisable-user-list=true\nbanner-message-enable=true\nbanner-message-text='Authorized use only. Activity is monitored and logged.'\n" > "$f"
      chmod 644 "$f" 2>/dev/null
      (umask 022; dconf update) >/dev/null 2>&1 && ext_change "display2" "$f" "hid GDM3 user list and enabled login warning banner"
    fi
  fi
  if [ -d /etc/linuxmint ]; then

    if [ -d /etc/dconf/db ] && command -v dconf >/dev/null 2>&1; then
      find /etc/dconf/db -maxdepth 1 -type f -exec chmod 644 {} + 2>/dev/null || true
    fi
  fi
  if [ -d /var/lib/samba/usershares ] && { [ "${REQ_SAMBA:-no}" != "yes" ] || [ "${SAMBA_GUEST_OK:-no}" != "yes" ]; }; then
    for f in /var/lib/samba/usershares/*; do
      [ -f "$f" ] || continue
      if [ "${REQ_SAMBA:-no}" != "yes" ] && ext_may_destroy; then
        ext_quarantine "$f" "Samba usershare present while Samba is not required"
      elif grep -Eiq '^guest_ok=y' "$f" 2>/dev/null; then
        ext_backup "$f"
        sed -i -E 's/^guest_ok=y/guest_ok=n/I' "$f"
        ext_change "samba2" "$f" "disabled guest_ok on Samba usershare"
      fi
    done
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX2 Entry Points (invoked right after sec_ext_aggressive / sec_ext_health)
# ---------------------------------------------------------------------
sec_ext2_aggressive() {
  local step
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  if [ "${CPX_RAN:-no}" != "yes" ]; then
    ask "Run Extension Pack v2 (CPX2: deep accounts/PAM, SSH, stealth persistence, mounts/GRUB, AppArmor, extra apps/services)?" "Y" || return 0
    ext_init
  fi
  echo -e "\n${Y}=== Extension Pack v2 (CPX2): deep aggressive hardening ===${N}"
  for step in ext2_accounts_pam_deep ext2_ssh_deep ext2_persistence_deep ext2_fs_mounts_perms ext2_network_kernel_mac ext2_services_apps_deep; do
    declare -F "$step" >/dev/null 2>&1 || continue
    "$step" || ext_fail "$step" "CPX2 step reported an error"
  done
  CPX2_RAN="yes"
  log "[CPX2] deep hardening finished (cumulative ledger: $CPX_CHANGES changes, $CPX_TODOS todos, $CPX_FAILS failures)"
  return 0
}

sec_ext2_health() {
  local out p2=0 f2=0
  [ "${CPX2_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== Extension Pack v2 (CPX2) read-back verification ===${N}"
  local prev_p="${CPX_HC_PASS:-0}" prev_f="${CPX_HC_FAIL:-0}"
  if [ -f /etc/passwd ]; then
    out=$(grep -E '^[+-]:' /etc/passwd /etc/shadow /etc/group /etc/gshadow 2>/dev/null | head -n 2 | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "CPX2 no legacy NIS +/- entries" PASS; else ext_hc "CPX2 no legacy NIS +/- entries" FAIL "$out"; fi
  fi
  if [ -f /etc/nsswitch.conf ]; then
    out=$(grep -v '^[[:space:]]*#' /etc/nsswitch.conf | grep -E '\b(nis|nisplus|compat)\b' | head -n 2 | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "CPX2 nsswitch.conf free of NIS/compat" PASS; else ext_hc "CPX2 nsswitch.conf free of NIS/compat" FAIL "$out"; fi
  fi
  if [ -f /etc/pam.d/common-account ] && [ -f /etc/pam.d/common-auth ] && grep -q 'pam_faillock.so authfail' /etc/pam.d/common-auth; then
    if grep -q 'pam_faillock.so' /etc/pam.d/common-account; then ext_hc "CPX2 pam_faillock active in common-account" PASS
    else ext_hc "CPX2 pam_faillock active in common-account" FAIL "missing"; fi
  fi
  if [ -d /var/lib/systemd/linger ]; then
    out=$(ls -A /var/lib/systemd/linger 2>/dev/null | tr '\n' ' ')
    if [ -z "$out" ]; then ext_hc "CPX2 no systemd user linger persistence" PASS; else ext_hc "CPX2 no systemd user linger persistence" FAIL "$out"; fi
  fi
  if [ -e /proc/sys/net/ipv4/conf/all/arp_ignore ]; then
    out=$(sysctl -n net.ipv4.conf.all.arp_ignore 2>/dev/null)
    if [ "$out" = "1" ]; then ext_hc "CPX2 sysctl net.ipv4.conf.all.arp_ignore = 1" PASS; else ext_hc "CPX2 sysctl net.ipv4.conf.all.arp_ignore = 1" FAIL "got $out"; fi
  fi
  if [ -f /etc/default/grub ]; then
    if grep -Eq 'audit=1' /etc/default/grub; then ext_hc "CPX2 GRUB includes audit=1" PASS; else ext_hc "CPX2 GRUB includes audit=1" FAIL "missing audit=1"; fi
  fi
  if [ -f /etc/bash.bashrc ]; then
    if grep -Eq '^[[:space:]]*umask[[:space:]]+0?27' /etc/bash.bashrc; then ext_hc "CPX2 /etc/bash.bashrc enforces umask 027" PASS; else ext_hc "CPX2 /etc/bash.bashrc enforces umask 027" FAIL "missing"; fi
  fi
  p2=$((CPX_HC_PASS - prev_p))
  f2=$((CPX_HC_FAIL - prev_f))
  echo "  CPX2 Verification: $p2 passed, $f2 failed  (cumulative report: $CPX_HEALTH_REPORT)"
  log "[CPX2] verification: $p2 passed, $f2 failed"
  return 0
}
# ===================== END OF EXTENSION PACK V2 (CPX2) =====================

# ===================== EXTENSION PACK V3 (CPX3) - ADDITIVE ULTRA-DEEP HARDENING =====================
# Strictly additive companion to CPX/CPX2: binary-wrapper detection, PAM/NSS/startup dotfiles,
# NetworkManager/proxy/NAT/routes, CUPS CVE-2024-47176, X11, browser manifests/NativeMessagingHosts,
# VS Code tasks, spoofed ELFs, double extensions, archive peeking, orphan homes, extra services/pkgs,
# NTP/journald/logrotate/STIG auditd, and a final attack-surface snapshot.
# ==================================================================================================

CPX3_RAN="no"
CPX3_SURFACE="/var/log/cp-ext/cpx3-surface.txt"

ext3_elf_magic() {
  local f="$1" hdr=""
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  IFS= read -r -d '' -n 4 hdr < "$f" 2>/dev/null || true
  [ "$hdr" = $'\x7fELF' ]
}

ext3_is_bad_archive_entry() {
  local s="${1,,}"
  [[ "$s" =~ (^|/)(nc|nc64|ncat|netcat|socat|mimikatz|rubeus|lazagne|xmrig|minerd|chisel|ngrok|frpc|frps|ligolo|linpeas|winpeas|pspy|pspy64|hydra|nmap|sqlmap|msfvenom)([._-][^/]*)?$ ]] && return 0
  [[ "$s" =~ [.](jpe?g|png|gif|pdf|txt|docx?|mp[34])[.](sh|py|pl|exe|elf|bat|ps1|vbs|hta)$ ]] && return 0
  return 1
}

ext3_dotfile_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}"
  case "$lc" in ""|"#"*|'"'*|";"*|"//"*) return 1 ;; esac
  ext2_line_has_stealth "$lc" && return 0
  [[ "${lc,,}" =~ (run-shell|exec[[:space:]]+sh|exec[[:space:]]+bash|always_set_home|http_proxy|https_proxy|all_proxy) ]] && \
    [[ "${lc,,}" =~ (/tmp/|/var/tmp/|/dev/shm/|curl|wget|nc |netcat|socat|base64|127[.]0[.]0[.]1|localhost) ]] && return 0
  return 1
}

ext3_proxy_line_bad() {
  local lc="${1#"${1%%[![:space:]]*}"}" low
  case "$lc" in ""|"#"*|"//"*) return 1 ;; esac
  low="${lc,,}"
  if [[ "$low" =~ ^[[:space:]]*(export[[:space:]]+)?(http|https|ftp|all)_proxy[[:space:]]*=[[:space:]]* ]]; then
    if [[ "$low" =~ (127[.][0-9]|localhost|::1|0[.]0[.]0[.]0|file:) ]] && ! ext_tool_required "$lc"; then
      return 0
    fi
  fi
  return 1
}

# ---------------------------------------------------------------------
# CPX3-1: Replaced system binaries (shell wrappers), unpackaged NSS/PAM .so,
#         boot/grub integrity, deep PAM checks, extra dotfiles & creds
# ---------------------------------------------------------------------
ext3_integrity_auth_deep() {
  echo -e "\n${CPX_CYAN}--- CPX3: binary wrappers, NSS/PAM .so, boot perms, extra dotfiles/secrets ---${N}"
  local f d b h hdr real u line tmp

  # 1) Detect script/wrapper backdoors impersonating compiled core system binaries.
  for b in ls ps ss netstat lsof sudo su passwd ssh sshd find grep cat login crontab iptables ip6tables nft ufw systemctl top id whoami last lastlog who w stat chmod chown; do
    for d in /bin /sbin /usr/bin /usr/sbin; do
      f="$d/$b"
      [ -L "$d" ] && continue
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      hdr=""
      IFS= read -r -n 2 hdr < "$f" 2>/dev/null || true
      if [ "$hdr" = "#!" ]; then
        # Known legitimate wrapper scripts on Debian/Ubuntu/Mint: skip packaged ones unless suspicious.
        if ext_pkg_owned "$f"; then
          ext2_file_has_stealth "$f" && ext_todo "integrity3" "Packaged wrapper binary $f contains suspicious code - reinstall $(ext_pkg_owner "$f")!"
        else
          ext_todo "integrity3" "UNPACKAGED shell wrapper replacing system command $f - inspect and reinstall package!"
        fi
      fi
    done
  done

  # 2) Unpackaged shared objects in PAM/NSS security library directories (backdoor auth/user hiding!).
  for d in /lib/security /lib64/security /usr/lib/security /lib/*/security /usr/lib/*/security; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      ext_pkg_owned "$f" && continue
      ext6_rogue_pam_module "$f" || ext_todo "integrity3" "PAM module that no package installed: $f"
    done 3< <(find "$d" -maxdepth 1 -type f -name '*.so*' ! -name '*.cpbak' -print0 2>/dev/null)
  done
  for d in /lib /lib64 /usr/lib /lib/*-linux-gnu /usr/lib/*-linux-gnu; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      ext_pkg_owned "$f" && continue
      ext6_rogue_nss_lib "$f" || ext_todo "integrity3" "Name-lookup library that no package installed (can hide users): $f"
    done 3< <(find "$d" -maxdepth 1 -type f -name 'libnss_*.so*' -print0 2>/dev/null)
  done

  # 3) /boot & /etc/grub.d permissions + direct menuentry tamper scan inside grub.cfg.
  for f in /boot/vmlinuz* /boot/initrd.img* /boot/System.map*; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 644 "$f" root:root
  done
  [ -d /etc/grub.d ] && ext_tighten 755 /etc/grub.d root:root
  for f in /etc/grub.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    chmod o-w -- "$f" 2>/dev/null || true
    ext2_file_has_stealth "$f" && ext_todo "grub3" "Suspicious code inside GRUB script $f"
  done
  if [ -f /boot/grub/grub.cfg ]; then
    line=$(grep -niE '(init=/(usr/)?bin/(ba|da|z)?sh|rd[.]break|systemd[.]unit=(rescue|emergency)|nokaslr|mitigations=off|apparmor=0|selinux=0)' /boot/grub/grub.cfg 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "grub3" "Dangerous kernel args still present in /boot/grub/grub.cfg: ${line:0:220}"
  fi

  # 4) Extra PAM checks: pam_rootok in non-su services, pam_umask in common-session, /etc/nologin, faillock dir.
  for f in /etc/pam.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    b="${f##*/}"
    case "$b" in su|su-l|chfn|chsh|runuser|runuser-l|*.cpbak|*.bak|*.dpkg-*|*.cpx*|*~) continue ;; esac
    if grep -Eq '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_rootok[.]so' "$f" 2>/dev/null; then
      ext_todo "pam3" "Unusual 'pam_rootok.so sufficient' in $f - verify legitimate"
    fi
  done
  if [ -f /etc/pam.d/common-session ] && ! grep -Eq '^[[:space:]]*session[[:space:]]+.*pam_umask[.]so' /etc/pam.d/common-session; then
    ext_backup /etc/pam.d/common-session
    ext_append_line /etc/pam.d/common-session "session optional pam_umask.so umask=027"
    ext_change "pam3" "/etc/pam.d/common-session" "added pam_umask.so umask=027"
  fi
  for f in /etc/pam.d/login /etc/pam.d/sshd; do
    [ -f "$f" ] && ! grep -Eq 'pam_nologin[.]so' "$f" 2>/dev/null && ext_todo "pam3" "$f is missing pam_nologin.so"
  done
  [ -f /var/log/faillog ] && ext_tighten 600 /var/log/faillog root:root
  [ -f /var/log/tallylog ] && ext_tighten 600 /var/log/tallylog root:root
  [ -d /run/faillock ] && ext_tighten 755 /run/faillock root:root

  # 5) Check /etc/csh.cshrc, fish, inputrc, tmux.conf, screenrc, npmrc + user credential/secret files.
  for f in /etc/csh.cshrc /etc/csh.login /etc/fish/config.fish /etc/inputrc /etc/tmux.conf /etc/screenrc /etc/npmrc; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "persistence3" ext3_dotfile_line_bad || true
  done
  while IFS= read -r h <&4; do
    for f in "$h/.inputrc" "$h/.tmux.conf" "$h/.screenrc" "$h/.npmrc" "$h/.config/fish/config.fish"; do
      [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "persistence3" ext3_dotfile_line_bad || true
    done
    # Tighten & flag plaintext developer/cloud credential stores.
    for f in "$h/.aws/credentials" "$h/.kube/config" "$h/.docker/config.json" "$h/.config/gh/hosts.yml" "$h/.git-credentials" "$h/.pypirc" "$h/.netrc"; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      ext_tighten 600 "$f"
      ext_note "secrets3" "Credential file present (permissions tightened): $f"
    done
    # Check unencrypted SSH private keys (report-only).
    if command -v ssh-keygen >/dev/null 2>&1 && [ -d "$h/.ssh" ]; then
      for f in "$h"/.ssh/id_rsa "$h"/.ssh/id_ecdsa "$h"/.ssh/id_ed25519 "$h"/.ssh/id_dsa; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        if ssh-keygen -y -P "" -f "$f" >/dev/null 2>&1; then
          ext_note "ssh3" "SSH private key without a passphrase: $f"
        fi
      done
    fi
  done 4< <(ext_homes)

  # 6) Check /etc/cron* for non-root-owned scripts & systemd timers/sockets/drop-in privileges.
  for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      [ "$(stat -c %u -- "$f" 2>/dev/null)" = "0" ] && continue
      ext_line_is_malicious "$f" && ext_may_destroy && ext_quarantine "$f" "cron file owned by a normal user with backdoor content" && continue
      chown root:root -- "$f" 2>/dev/null && chmod go-w -- "$f" 2>/dev/null && ext_change "cron3" "$f" "owner set to root" "a normal user could change a job that runs as root"
    done 3< <(find "$d" -maxdepth 1 -type f ! -name '.placeholder' -print0 2>/dev/null)
  done
  for f in /etc/systemd/system/*.timer /etc/systemd/system/*.socket /etc/systemd/system/*.path; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_pkg_owned "$f" && continue
    b="${f##*/}"
    case "${b,,}" in cp-*|cpx*|*cyberpatriot*|ccs*) continue ;; esac
    if systemctl is-enabled --quiet "$b" 2>/dev/null || systemctl is-active --quiet "$b" 2>/dev/null; then
      case "${b,,}" in *vmware*|*vbox*|snap*|mint*|ubuntu*) continue ;; esac
      ext_tool_required "$b" && continue
      if ext_may_destroy && ext_svc_off "$b" "timer/socket/path unit that no package installed"; then
        ext_note "systemd3" "Switched off $b ($f); turn it on again if the README asks for it"
      else
        ext_todo "systemd3" "Enabled unpackaged systemd unit $b ($f) - verify README requires it"
      fi
    fi
  done
  for f in /etc/systemd/system/*.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ext_pkg_owned "$f" && continue
    if grep -Eiq '^[[:space:]]*(AmbientCapabilities|CapabilityBoundingSet|User=root)' "$f" 2>/dev/null; then
      ext_todo "systemd3" "Unpackaged systemd drop-in escalates user/capabilities: $f"
    fi
  done

  # 7) Orphaned /home/* directories with no matching passwd entry.
  for d in /home/*; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    b="${d##*/}"
    case "$b" in lost+found|ftp|samba|shared) continue ;; esac
    if ! getent passwd "$b" >/dev/null 2>&1 && ! awk -F: -v h="$d" '$6 == h { f = 1 } END { exit !f }' /etc/passwd 2>/dev/null; then
      ext_todo "accounts3" "Orphaned home directory (no user in /etc/passwd): $d"
    fi
  done
  return 0
}

# ---------------------------------------------------------------------
# CPX3-2: NetworkManager, rogue proxies/NAT/routes, /etc/host.conf,
#         DoT/DNSSEC, CUPS CVE-2024-47176, X11 TCP, desktop lockers
# ---------------------------------------------------------------------
ext3_network_desktop_deep() {
  echo -e "\n${CPX_CYAN}--- CPX3: NetworkManager, proxies, NAT/routes, host.conf, CUPS RCE, X11, desktop lockers ---${N}"
  local f d line tmp nm

  # 1) NetworkManager connection profiles (perms 600, cleartext PSKs, rogue DNS/proxies).
  if [ -d /etc/NetworkManager/system-connections ]; then
    for f in /etc/NetworkManager/system-connections/*; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      ext_tighten 600 "$f" root:root
      if grep -Eiq '^(pac-url=|pac-script=)' "$f" 2>/dev/null; then
        ext_todo "network3" "Network connection uses an automatic proxy script - remove it unless the README asks for it: $f"
      fi
    done
  fi

  # 2) Rogue HTTP/HTTPS/ALL proxies in system env/wget/apt configs.
  for f in /etc/environment /etc/profile /etc/wgetrc /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.dpkg-*|*.bak|*.cpx*) continue ;; esac
    case "$f" in
      /etc/profile) ext_shell_comment "$f" "proxy3" ext3_proxy_line_bad || true ;;
      *) ext_comment_lines "$f" "proxy3" ext3_proxy_line_bad || true ;;
    esac
  done

  # 3) iptables / ip6tables NAT redirects & direct rules outside UFW chains.
  for nm in iptables ip6tables; do
    command -v "$nm" >/dev/null 2>&1 || continue
    line=$("$nm" -t nat -S 2>/dev/null | grep -E 'REDIRECT|DNAT|MASQUERADE' | grep -vE 'DOCKER|CNI|LIBVIRT|KUBE' | head -n 6 | tr '\n' ' ')
    if [ -n "$line" ]; then ext6_nat_redirects "$nm" || ext_todo "firewall3" "$nm NAT/port-redirect rules present (verify no backdoor redirect): ${line:0:240}"; fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
      line=$("$nm" -S INPUT 2>/dev/null | grep -E '^-A INPUT .* -j ACCEPT' | grep -vE 'ufw-|-i lo' | head -n 5 | tr '\n' ' ')
      [ -n "$line" ] && ext_todo "firewall3" "$nm direct INPUT ACCEPT rule outside UFW: ${line:0:220}"
    fi
  done

  # 4) /etc/host.conf anti-spoofing + hostname/hosts consistency + systemd-resolved opportunistic DoT.
  f=/etc/host.conf
  if [ -f "$f" ]; then
    # Newer systems no longer know these two words and print an error on every lookup, so test each one.
    for line in "nospoof on" "order hosts,bind"; do
      grep -Eq "^[[:space:]]*${line%% *}[[:space:]]" "$f" && continue
      ext_backup "$f"
      tmp=$(cat "$f")
      ext_append_line "$f" "$line"
      if getent hosts localhost 2>&1 >/dev/null | grep -q 'host[.]conf'; then
        printf '%s\n' "$tmp" > "$f"
      else
        ext_change "network3" "$f" "added $line"
      fi
    done
  fi
  if command -v ip >/dev/null 2>&1; then
    line=$(ip route show 2>/dev/null | grep -vE '^(default|10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|docker|br-|virbr)' | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "network3" "Non-standard static route(s) present: ${line:0:220}"
  fi

  # 5) CUPS CVE-2024-47176/47177 defense (cups-browsed.conf & unit).
  if [ -f /etc/cups/cups-browsed.conf ]; then
    ext_kv /etc/cups/cups-browsed.conf BrowseRemoteProtocols none " " cups3 || true
    ext_kv /etc/cups/cups-browsed.conf BrowseProtocols none " " cups3 || true
    if [ "${REQ_PRINTING:-no}" != "yes" ]; then
      ext_svc_off cups-browsed.service "CUPS browsing daemon (CVE-2024-47176 risk) not required" mask || true
    else
      systemctl is-active --quiet cups-browsed 2>/dev/null && systemctl restart cups-browsed >/dev/null 2>&1 || true
    fi
  fi

  # 6) X11 server TCP listening hardening + unwanted autostart entries.
  f=/etc/X11/xinit/xserverrc
  if [ -f "$f" ] && ! grep -q -- '-nolisten tcp' "$f"; then
    ext_backup "$f"
    sed -i -E 's|(exec[[:space:]]+/usr/bin/X[[:space:]]+[^#]*)|\1 -nolisten tcp|' "$f"
    ext_change "x11_3" "$f" "added -nolisten tcp to X server"
  fi
  if command -v ss >/dev/null 2>&1 && ss -Htln 2>/dev/null | grep -Eq ':(600[0-9]|601[0-9])[[:space:]]'; then
    ext_todo "x11_3" "X11 TCP port 6000+ is listening - disable remote X11 TCP!"
  fi
  for f in /etc/xdg/autostart/*vino*.desktop /etc/xdg/autostart/*x11vnc*.desktop /etc/xdg/autostart/*anydesk*.desktop /etc/xdg/autostart/*teamviewer*.desktop /etc/xdg/autostart/*rustdesk*.desktop /etc/xdg/autostart/*warpinator*.desktop /etc/xdg/autostart/*syncthing*.desktop /etc/xdg/autostart/*transmission*.desktop; do
    [ -f "$f" ] || continue
    ext_tool_required "${f##*/}" && continue
    if [ "${REQ_REMOTE_ACCESS:-no}" = "yes" ] && [[ "${f##*/}" =~ (vino|x11vnc|anydesk|teamviewer|rustdesk) ]]; then continue; fi
    if ext_may_destroy; then ext_quarantine "$f" "unwanted remote/sharing/P2P global autostart entry"
    else ext_todo "desktop3" "Unwanted global autostart entry: $f"; fi
  done

  # 7) Cinnamon / MATE / XFCE screen lock & automount (Mint & non-GNOME desktops).
  if command -v dconf >/dev/null 2>&1 && [ -d /etc/dconf/db/local.d ]; then
    if ls /usr/share/glib-2.0/schemas 2>/dev/null | grep -q 'org[.]cinnamon[.]desktop[.]screensaver'; then
      f=/etc/dconf/db/local.d/99-cpx3-cinnamon
      if [ ! -f "$f" ]; then
        cat > "$f" <<'CPX3CIN'
[org/cinnamon/desktop/session]
idle-delay=uint32 300
[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
[org/cinnamon/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true
CPX3CIN
        chmod 644 "$f" 2>/dev/null
        (umask 022; dconf update) >/dev/null 2>&1 && ext_change "desktop3" "$f" "enforced Cinnamon 5-min lock and disabled media autorun/automount"
      fi
    fi
    if ls /usr/share/glib-2.0/schemas 2>/dev/null | grep -q 'org[.]mate[.]screensaver'; then
      f=/etc/dconf/db/local.d/99-cpx3-mate
      if [ ! -f "$f" ]; then
        printf '[org/mate/screensaver]\nlock-enabled=true\nidle-activation-enabled=true\n[org/mate/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n' > "$f"
        chmod 644 "$f" 2>/dev/null
        (umask 022; dconf update) >/dev/null 2>&1 && ext_change "desktop3" "$f" "enforced MATE screen lock and disabled media autorun"
      fi
    fi
  fi
  if [ -f /etc/usbguard/rules.conf ]; then
    ext_tighten 600 /etc/usbguard/rules.conf root:root
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX3-3: Deep Web/FTP/Samba/SSH/NTP/Journald/Logrotate/Auditd/Updates
# ---------------------------------------------------------------------
ext3_services_logging_deep() {
  echo -e "\n${CPX_CYAN}--- CPX3: deep Apache/Nginx/webroots/FTP/Samba/SSH/NTP/journald/logrotate/auditd ---${N}"
  local f d h ch line tmp

  # 1) Apache extra hardening (disable CGI/include, AllowOverride None conf, timeouts, HSTS note).
  if command -v apache2ctl >/dev/null 2>&1 && [ -d /etc/apache2 ]; then
    for ch in cgi cgid include; do
      if [ -e "/etc/apache2/mods-enabled/$ch.load" ] && ! ext_word_in "$ch" "${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}"; then
        if ext6_web_uses_cgi "$ch"; then ext_note "apache3" "mod_$ch kept: the web site has files that need it"; continue; fi
        a2dismod -q -f "$ch" >/dev/null 2>&1 && ext_change "apache3" "mod_$ch" "disabled unnecessary Apache module"
      fi
    done
    f=/etc/apache2/conf-available/cpx3-hardening.conf
    if [ ! -f "$f" ]; then
      cat > "$f" <<'CPX3AP'
# CPX3 extra Apache hardening
Timeout 60
KeepAliveTimeout 5
MaxKeepAliveRequests 100
LimitRequestBody 10485760
<IfModule mod_ssl.c>
  SSLHonorCipherOrder on
  SSLSessionTickets off
</IfModule>
CPX3AP
      chmod 644 "$f" 2>/dev/null
      a2enconf -q cpx3-hardening >/dev/null 2>&1 || true
      if apache2ctl configtest >/dev/null 2>&1; then
        ext_change "apache3" "$f" "applied Apache timeouts, body limit, and SSL order"
        systemctl is-active --quiet apache2 2>/dev/null && systemctl reload apache2 >/dev/null 2>&1 || true
      else
        a2disconf -q cpx3-hardening >/dev/null 2>&1 || true
        rm -f "$f"
      fi
    fi
  fi

  # 2) Nginx extra hardening (body size, SSL session tickets, alias traversal audit).
  if [ -d /etc/nginx/conf.d ] && command -v nginx >/dev/null 2>&1; then
    f=/etc/nginx/conf.d/99-cpx3-limits.conf
    if [ ! -f "$f" ]; then
      printf 'client_max_body_size 10m;\nssl_prefer_server_ciphers on;\nssl_session_tickets off;\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      if nginx -t >/dev/null 2>&1; then
        ext_change "nginx3" "$f" "applied Nginx body size and TLS ticket hardening"
        systemctl is-active --quiet nginx 2>/dev/null && systemctl reload nginx >/dev/null 2>&1 || true
      else
        rm -f "$f"
      fi
    fi
    line=$(grep -RniE '^[[:space:]]*alias[[:space:]]+[^;]+[^/];' /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "nginx3" "Check Nginx 'alias' missing trailing slash (path traversal risk): ${line:0:200}"
  fi

  # 3) Deep webroot sweep: exposed secrets (.git/config, .env, SQLite DBs, phpMyAdmin/adminer, CGI shells).
  while IFS= read -r d <&4; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      ext_pkg_owned "$f" && continue
      ext6_web_secret "$f" && continue
      ext_todo "web3" "Database or secret file inside the web site - move it out of the web folder: $f"
    done 3< <(find -H "$d" -xdev -maxdepth 8 -type f \( -name '.env' -o -name 'config.php' -o -name 'settings.py' -o -name 'database.yml' -o -name 'application.properties' -o -name 'id_rsa' -o -name '*.pem' -o -name '*.pfx' -o -name '*.kdbx' -o -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' -o -iname 'adminer*.php' \) -print0 2>/dev/null)
    while IFS= read -r -d '' f <&3; do
      ext_pkg_owned "$f" && continue
      if ext2_file_has_stealth "$f"; then
        if ext_may_destroy; then ext_quarantine "$f" "suspicious CGI/script web shell in webroot"
        else ext_todo "web3" "Suspicious script in webroot: $f"; fi
      fi
    done 3< <(find -H "$d" -xdev -maxdepth 8 -type f \( -iname '*.cgi' -o -iname '*.pl' -o -iname '*.py' -o -iname '*.rb' -o -iname '*.sh' \) -size -1024k -print0 2>/dev/null)
    [ -d "$d/.git" ] && ext_tighten 700 "$d/.git" root:root
  done 4< <(ext_webroots)

  # 4) vsftpd & ProFTPD extra hardening.
  f=/etc/vsftpd.conf
  if [ -f "$f" ] && [ "${TRAINING_ROUND2:-no}" != "yes" ]; then
    ch=0
    ext_kv "$f" ftpd_banner "Authorized access only." "=" ftp3 && ch=1 || true
    ext_kv "$f" idle_session_timeout 300 "=" ftp3 && ch=1 || true
    ext_kv "$f" data_connection_timeout 120 "=" ftp3 && ch=1 || true
    ext_kv "$f" max_clients 50 "=" ftp3 && ch=1 || true
    ext_kv "$f" max_per_ip 5 "=" ftp3 && ch=1 || true
    ext_kv "$f" ssl_ciphers HIGH "=" ftp3 && ch=1 || true
    [ "$ch" -eq 1 ] && ext_restart_or_restore vsftpd "$f" || true
  fi
  if [ -f /etc/proftpd/proftpd.conf ] && command -v proftpd >/dev/null 2>&1; then
    ch=0
    ext_kv /etc/proftpd/proftpd.conf UseReverseDNS off " " ftp3 && ch=1 || true
    ext_kv /etc/proftpd/proftpd.conf IdentLookups off " " ftp3 && ch=1 || true
    if [ "$ch" -eq 1 ]; then
      proftpd -t -c /etc/proftpd/proftpd.conf >/dev/null 2>&1 || ext_restore /etc/proftpd/proftpd.conf
      ext_restart_or_restore proftpd /etc/proftpd/proftpd.conf || true
    fi
  fi

  # 5) Samba extra hardening (SMB encryption, follow symlinks off, root-forcing audit).
  f=/etc/samba/smb.conf
  if [ -f "$f" ]; then
    ch=0
    if [ "${SAMBA_GUEST_OK:-no}" = "yes" ]; then line=desired; else line=required; fi
    ext_ini_set "$f" global "smb encrypt" "$line" samba3 && ch=1 || true
    ext_ini_set "$f" global "follow symlinks" no samba3 && ch=1 || true
    ext_ini_set "$f" global "unix extensions" no samba3 && ch=1 || true
    line=$(grep -niE '^[[:space:]]*(force[[:space:]]+(user|group)[[:space:]]*=[[:space:]]*root|admin[[:space:]]+users[[:space:]]*=|include[[:space:]]*=[[:space:]]*(/tmp|/home|/dev/shm))' "$f" 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "samba3" "Dangerous Samba option(s) in $f: ${line:0:220}"
    if [ "$ch" -eq 1 ]; then
      if command -v testparm >/dev/null 2>&1 && ! testparm -s "$f" >/dev/null 2>&1; then
        ext_restore "$f"
        ext_fail "samba3" "testparm rejected CPX3 smb.conf changes; restored"
      else
        ext_restart_or_restore smbd "$f" || true
      fi
    fi
  fi

  # 6) NTP (ntpd) hardening (block monlist amplification).
  f=/etc/ntp.conf
  if [ -f "$f" ]; then
    ch=0
    if ! grep -Eq '^[[:space:]]*disable[[:space:]]+monitor' "$f"; then ext_backup "$f"; ext_append_line "$f" "disable monitor"; ch=1; fi
    if ! grep -Eq '^[[:space:]]*restrict[[:space:]]+default[[:space:]]+kod[[:space:]]+nomodify[[:space:]]+notrap[[:space:]]+nopeer[[:space:]]+noquery' "$f"; then
      ext_backup "$f"; ext_append_line "$f" "restrict default kod nomodify notrap nopeer noquery"; ch=1
    fi
    if ! grep -Eq '^[[:space:]]*restrict[[:space:]]+-6[[:space:]]+default[[:space:]]+kod[[:space:]]+nomodify[[:space:]]+notrap[[:space:]]+nopeer[[:space:]]+noquery' "$f"; then
      ext_backup "$f"; ext_append_line "$f" "restrict -6 default kod nomodify notrap nopeer noquery"; ch=1
    fi
    [ "$ch" -eq 1 ] && { ext_change "time3" "$f" "hardened ntpd (disable monitor + strict restrict)"; ext_restart_or_restore ntp "$f" || true; }
  fi

  # 7) journald persistence + compression + retention, rsyslog cron logging, logrotate retention.
  if [ -d /etc/systemd ]; then
    mkdir -p /etc/systemd/journald.conf.d 2>/dev/null
    f=/etc/systemd/journald.conf.d/99-cpx3.conf
    if [ ! -f "$f" ]; then
      printf '[Journal]\nStorage=persistent\nCompress=yes\nSystemMaxUse=500M\nMaxRetentionSec=1month\nForwardToSyslog=yes\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      systemctl is-active --quiet systemd-journald 2>/dev/null && systemctl restart systemd-journald >/dev/null 2>&1 || true
      ext_change "logging3" "$f" "configured persistent, compressed, retained journald logging"
    fi
  fi
  if [ -f /etc/rsyslog.d/50-default.conf ] && grep -Eq '^[[:space:]]*#cron\.\*' /etc/rsyslog.d/50-default.conf; then
    ext_backup /etc/rsyslog.d/50-default.conf
    sed -i -E 's/^[[:space:]]*#(cron\.\*)/\1/' /etc/rsyslog.d/50-default.conf
    if command -v rsyslogd >/dev/null 2>&1 && rsyslogd -N1 >/dev/null 2>&1; then
      systemctl restart rsyslog >/dev/null 2>&1 || true
      ext_change "logging3" "/etc/rsyslog.d/50-default.conf" "enabled cron.* logging"
    else
      ext_restore /etc/rsyslog.d/50-default.conf
    fi
  fi
  if [ -f /etc/logrotate.conf ] && ! grep -Eq '^[[:space:]]*compress([[:space:]]|$)' /etc/logrotate.conf; then
    ext_backup /etc/logrotate.conf
    ext_append_line /etc/logrotate.conf "compress"
    ext_change "logging3" "/etc/logrotate.conf" "enabled log compression"
  fi

  # 8) Extra STIG auditd rules (validated individually via auditctl before writing).
  if command -v auditctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
    case "$(auditctl -s 2>/dev/null)" in
      *"enabled 2"*) ;;
      *)
        f=/etc/audit/rules.d/65-cpx3.rules
        if [ ! -f "$f" ]; then
          tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
          if [ -n "$tmp" ]; then
            for line in \
              "-w /etc/audit/ -p wa -k cpx3_auditcfg" \
              "-w /var/log/audit/ -p wa -k cpx3_auditlog" \
              "-w /etc/dbus-1/ -p wa -k cpx3_dbus" \
              "-w /etc/polkit-1/ -p wa -k cpx3_polkit" \
              "-w /etc/sysctl.conf -p wa -k cpx3_sysctl" \
              "-w /etc/sysctl.d/ -p wa -k cpx3_sysctl" \
              "-w /etc/resolv.conf -p wa -k cpx3_dns" \
              "-w /etc/ssh/ssh_config -p wa -k cpx3_sshc" \
              "-w /etc/systemd/user/ -p wa -k cpx3_sysd_user" \
              "-w /sbin/insmod -p x -k cpx3_kmod" \
              "-w /sbin/rmmod -p x -k cpx3_kmod" \
              "-w /sbin/modprobe -p x -k cpx3_kmod"; do
              read -ra _p <<< "$line"
              [ -e "${_p[1]}" ] || continue
              if auditctl "${_p[@]}" >/dev/null 2>&1; then printf '%s\n' "$line" >> "$tmp"; fi
            done
            if [ -s "$tmp" ]; then
              mkdir -p /etc/audit/rules.d 2>/dev/null
              cat "$tmp" > "$f"
              chmod 640 "$f" 2>/dev/null
              ext_change "audit3" "$f" "added extra STIG auditd rules"
            fi
            rm -f "$tmp"
          fi
        fi ;;
    esac
  fi

  # 9) Updates hygiene: reboot-required flag, dpkg --audit, unattended-upgrades cleanup flags.
  [ -f /var/run/reboot-required ] && ext_note "updates3" "A restart is needed to finish the updates"
  if command -v dpkg >/dev/null 2>&1; then
    line=$(dpkg --audit 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "updates3" "dpkg --audit reported broken/unconfigured packages: ${line:0:200}"
  fi
  if [ -f /etc/apt/apt.conf.d/20auto-upgrades ]; then
    ext_kv /etc/apt/apt.conf.d/20auto-upgrades 'APT::Periodic::AutocleanInterval' '"7";' " " apt3 || true
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX3-4: Browser manifests/NativeMessagingHosts, VS Code tasks,
#         spoofed ELFs, double extensions, torrents/ROMs, archive peek,
#         extra tunnel/proxy packages, final attack-surface snapshot
# ---------------------------------------------------------------------
ext3_files_browsers_surface() {
  echo -e "\n${CPX_CYAN}--- CPX3: browser manifests, NativeMessagingHosts, spoofed ELFs, archive peek, extra pkgs, snapshot ---${N}"
  local f d h p s b line

  # 1) Extra proxy/tunnel/exfil packages (only when not required by README).
  local extra3="rclone megatools s3cmd syncthing tinyproxy 3proxy dante-server cntlm polipo shadowsocks-libev dropbear darkhttpd thttpd webfs gotty ncftp lftp ghidra"
  local -A inst3=()
  while IFS= read -r p; do [ -n "$p" ] && inst3[$p]=1; done < <(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 2>/dev/null | awk '$2 ~ /^ii/ {print $1}')
  for p in $extra3; do
    [ -n "${inst3[$p]+x}" ] || continue
    ext_word_in "$p" "${REQUIRED_SOFTWARE:-} ${KEEP_SERVICES:-}" && continue
    case "$p" in
      tinyproxy|3proxy|dante-server|cntlm|polipo) [ "${REQ_PROXY:-no}" = "yes" ] && continue ;;
      darkhttpd|thttpd|webfs) [ "${REQ_WEB:-no}" = "yes" ] && continue ;;
    esac
    ext_purge_pkg "$p" || true
  done

  # 2) Chrome/Chromium/Brave/Edge NativeMessagingHosts & risky extension manifest audit + VS Code tasks.
  for d in /etc/opt/chrome/native-messaging-hosts /etc/chromium/native-messaging-hosts /etc/opt/edge/native-messaging-hosts /etc/brave/native-messaging-hosts; do
    [ -d "$d" ] || continue
    for f in "$d"/*.json; do
      [ -f "$f" ] && ! ext_pkg_owned "$f" && ext_todo "browser3" "Unpackaged browser NativeMessagingHost: $f"
    done
  done
  while IFS= read -r h <&4; do
    if command -v python3 >/dev/null 2>&1; then
      while IFS= read -r -d '' f <&3; do
        line=$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(0)
perms=set(str(x) for x in d.get("permissions",[])+d.get("host_permissions",[]))
risky=sorted(x for x in perms if x in ("<all_urls>","*://*/*","http://*/*","https://*/*","cookies","webRequestBlocking","debugger","proxy","nativeMessaging"))
if risky:
    print(d.get("name","?"), "->", ", ".join(risky))' "$f" 2>/dev/null)
        [ -n "$line" ] && ext_todo "browser3" "High-privilege browser extension ($f): ${line:0:180}"
      done 3< <(find "$h/.config/google-chrome" "$h/.config/chromium" "$h/.config/BraveSoftware/Brave-Browser" "$h/.config/microsoft-edge" -maxdepth 6 -type f -name 'manifest.json' -path '*/Extensions/*' -print0 2>/dev/null)
    fi
    while IFS= read -r -d '' f <&3; do
      if grep -Eqi '"runOn"[[:space:]]*:[[:space:]]*"folderOpen"' "$f" 2>/dev/null; then
        ext_todo "persistence3" "VS Code auto-run task (runOn folderOpen): $f"
      fi
    done 3< <(find "$h" -xdev -maxdepth 5 -type f -path '*/.vscode/tasks.json' -print0 2>/dev/null)
  done 4< <(ext_homes)

  # 3) Spoofed ELF binaries, double-extension tricks, .torrent/extra media, ROM/VM disks, archive peek.
  local -a scan_dirs=(/tmp /var/tmp /dev/shm /var/www /srv/www /opt)
  while IFS= read -r h <&4; do
    for s in Desktop Downloads Documents Pictures Music Videos; do
      [ -d "$h/$s" ] && scan_dirs+=("$h/$s")
    done
  done 4< <(ext_homes)
  for d in "${scan_dirs[@]}"; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      ext_protected_path "$f" && continue
      ext_pkg_owned "$f" && continue
      b="${f##*/}"
      b="${b,,}"
      case "$b" in
        *.jpg|*.jpeg|*.png|*.gif|*.bmp|*.ico|*.pdf|*.txt|*.doc|*.docx|*.mp3|*.mp4|*.wav|*.log|*.csv)
          if ext3_elf_magic "$f"; then
            if ext_may_destroy; then ext_quarantine "$f" "spoofed ELF executable disguised as non-executable ($b)"
            else ext_todo "files3" "Spoofed ELF executable: $f"; fi
          fi ;;
        *.pdf.sh|*.docx.sh|*.txt.sh|*.jpg.sh|*.png.sh|*.pdf.py|*.txt.py|*.jpg.py|*.doc.exe|*.pdf.exe|*.jpg.elf|*.txt.elf)
          if ext_may_destroy; then ext_quarantine "$f" "suspicious double-extension file ($b)"
          else ext_todo "files3" "Suspicious double-extension file: $f"; fi ;;
        *.torrent|*.opus|*.m2ts|*.vob|*.asf|*.rm|*.rmvb|*.divx|*.f4v|*.ac3|*.dts|*.amr|*.ape|*.wv|*.mka)
          if ext_may_destroy; then ext_quarantine "$f" "prohibited extra media/torrent file"
          else ext_todo "files3" "Extra media/torrent file: $f"; fi ;;
        *.nes|*.sfc|*.smc|*.gba|*.gb|*.gbc|*.n64|*.z64|*.nds)
          if ext_may_destroy; then ext_quarantine "$f" "game ROM"
          else ext_todo "files3" "Game ROM: $f"; fi ;;
        *.ova|*.ovf|*.qcow2|*.vmdk|*.vdi)
          ext_todo "files3" "VM disk image (review against README): $f" ;;
        *.zip)
          if command -v unzip >/dev/null 2>&1 && [ "$(stat -c %s -- "$f" 2>/dev/null || echo 0)" -lt 104857600 ]; then
            while IFS= read -r line <&5; do
              if ext3_is_bad_archive_entry "$line"; then
                ext_todo "files3" "ZIP archive $f contains risky entry: $line"
                break
              fi
            done 5< <(unzip -Z1 -- "$f" 2>/dev/null | head -n 500)
          fi ;;
        *.tar|*.tar.gz|*.tgz|*.tar.xz|*.txz|*.tar.bz2|*.tbz2)
          if command -v tar >/dev/null 2>&1 && [ "$(stat -c %s -- "$f" 2>/dev/null || echo 0)" -lt 104857600 ]; then
            while IFS= read -r line <&5; do
              if ext3_is_bad_archive_entry "$line"; then
                ext_todo "files3" "TAR archive $f contains risky entry: $line"
                break
              fi
            done 5< <(tar -tf "$f" 2>/dev/null | head -n 500)
          fi ;;
      esac
    done 3< <(find "$d" -xdev -maxdepth 5 -type f -print0 2>/dev/null)
  done

  # 4) Final attack-surface snapshot for rapid team review before round ends.
  mkdir -p /var/log/cp-ext 2>/dev/null || true
  {
    echo "=== CPX3 Attack-Surface Snapshot ($(date '+%F %T')) ==="
    echo "--- Listening TCP/UDP Ports ---"
    command -v ss >/dev/null 2>&1 && ss -tulnp 2>/dev/null || true
    echo "--- Human Accounts (UID >= 1000) ---"
    awk -F: '$3 >= 1000 && $3 < 65534 {print $1 ":" $3 ":" $6 ":" $7}' /etc/passwd 2>/dev/null || true
    echo "--- Active sudoers Rules ---"
    grep -rhsE '^[[:space:]]*[^#%@]' /etc/sudoers /etc/sudoers.d 2>/dev/null || true
    echo "--- Enabled Systemd Units (service/socket/timer) ---"
    command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files --state=enabled --no-pager 2>/dev/null | grep -E '\.(service|socket|timer)' || true
    echo "--- Kernel Taint ---"
    cat /proc/sys/kernel/tainted 2>/dev/null || true
    echo "--- Reboot Required ---"
    [ -f /var/run/reboot-required ] && echo "YES" || echo "NO"
  } > "$CPX3_SURFACE" 2>/dev/null || true
  chmod 600 "$CPX3_SURFACE" 2>/dev/null || true
  log "[CPX3] attack-surface snapshot saved to $CPX3_SURFACE"
  return 0
}

# ---------------------------------------------------------------------
# CPX3 Entry Points
# ---------------------------------------------------------------------
sec_ext3_aggressive() {
  local step
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  if [ "${CPX_RAN:-no}" != "yes" ] && [ "${CPX2_RAN:-no}" != "yes" ]; then
    ask "Run Extension Pack v3 (CPX3: binary wrappers, NSS/PAM .so, NetworkManager/NAT/CUPS/X11, browser manifests, spoofed ELFs, archive peek, snapshot)?" "Y" || return 0
    ext_init
  fi
  echo -e "\n${Y}=== Extension Pack v3 (CPX3): ultra-deep hardening ===${N}"
  for step in ext3_integrity_auth_deep ext3_network_desktop_deep ext3_services_logging_deep ext3_files_browsers_surface; do
    declare -F "$step" >/dev/null 2>&1 || continue
    "$step" || ext_fail "$step" "CPX3 step reported an error"
  done
  CPX3_RAN="yes"
  log "[CPX3] ultra-deep hardening finished (cumulative ledger: $CPX_CHANGES changes, $CPX_TODOS todos, $CPX_FAILS failures)"
  return 0
}

sec_ext3_health() {
  local out prev_p="${CPX_HC_PASS:-0}" prev_f="${CPX_HC_FAIL:-0}" p3 f3
  [ "${CPX3_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== Extension Pack v3 (CPX3) read-back verification ===${N}"
  if [ -f /etc/host.conf ]; then
    if grep -Eq '^[[:space:]]*nospoof[[:space:]]+on' /etc/host.conf; then ext_hc "CPX3 /etc/host.conf sets nospoof on" PASS
    else ext_hc "CPX3 /etc/host.conf sets nospoof on" FAIL "missing nospoof on"; fi
  fi
  if [ -f /etc/pam.d/common-session ]; then
    if grep -Eq 'pam_umask[.]so' /etc/pam.d/common-session; then ext_hc "CPX3 common-session enforces pam_umask" PASS
    else ext_hc "CPX3 common-session enforces pam_umask" FAIL "missing"; fi
  fi
  if [ -f /etc/cups/cups-browsed.conf ] && [ "${REQ_PRINTING:-no}" != "yes" ]; then
    out=$(systemctl is-active cups-browsed.service 2>/dev/null || true)
    if [ "$out" != "active" ]; then ext_hc "CPX3 cups-browsed inactive (CVE-2024-47176)" PASS
    else ext_hc "CPX3 cups-browsed inactive (CVE-2024-47176)" FAIL "still active"; fi
  fi
  if [ -s "$CPX3_SURFACE" ]; then ext_hc "CPX3 attack-surface snapshot written" PASS "$CPX3_SURFACE"
  else ext_hc "CPX3 attack-surface snapshot written" FAIL "missing"; fi
  p3=$((CPX_HC_PASS - prev_p))
  f3=$((CPX_HC_FAIL - prev_f))
  echo "  CPX3 Verification: $p3 passed, $f3 failed  (snapshot: $CPX3_SURFACE)"
  log "[CPX3] verification: $p3 passed, $f3 failed"
  return 0
}
# ===================== END OF EXTENSION PACK V3 (CPX3) =====================

# ===================== EXTENSION PACK V4 (CPX4) - ADDITIVE DEEP HARDENING =====================
# Strictly additive companion to CPX/CPX2/CPX3:
#   - Rogue root CAs, SSL private key perms, weak SSH host keys, krb5 crypto
#   - Sudoers hardened defaults drop-in (visudo-validated), shadow/opasswd/aging verification
#   - Transient systemd units (/run/systemd/transient), Apache/Nginx/PHP rogue module loads
#   - APT insecure Acquire flags, resolv.conf immutable, ARP spoof check, rsyslog listeners
#   - Crash/coredump purge, cron tar/rsync wildcard privesc audit, /etc/default/* check
#   - Non-root owned system files, fstab user-mount hardening, GNOME privacy/USB locks
#   - Forensics triage summary (/var/log/cp-ext/cpx4-forensics.txt)
# =============================================================================================

CPX4_RAN="no"
CPX4_FORENSICS="/var/log/cp-ext/cpx4-forensics.txt"

ext4_apt_insecure_bad() {
  local low="${1,,}"
  case "$low" in ""|"#"*|"//"*) return 1 ;; esac
  [[ "$low" =~ (allowunauthenticated|allowinsecurerepositories|allowdowngradetoinsecurerepositories) ]] && [[ "$low" =~ (true|1|yes) ]] && return 0
  [[ "$low" =~ acquire::(http|https)::(verify-peer|verify-host) ]] && [[ "$low" =~ (false|0|no) ]] && return 0
  [[ "$low" =~ acquire::check-valid-until ]] && [[ "$low" =~ (false|0|no) ]] && return 0
  return 1
}

ext4_krb5_weak_bad() {
  local low="${1,,}"
  case "$low" in ""|"#"*|";"*) return 1 ;; esac
  [[ "$low" =~ (des-cbc-crc|des-cbc-md4|des-cbc-md5|rc4-hmac|arcfour-hmac) ]] && return 0
  return 1
}

# ---------------------------------------------------------------------
# CPX4-1: Rogue CAs, TLS key perms, weak SSH host keys, krb5,
#         sudoers defaults drop-in, shadow/aging/UID/GID integrity
# ---------------------------------------------------------------------
ext4_crypto_auth_deep() {
  echo -e "\n${CPX_CYAN}--- CPX4: rogue CAs, TLS perms, SSH host keys, krb5, sudoers defaults, account integrity ---${N}"
  local f d b u tmp line bad_ca_re='(fiddler|portswigger|burp|mitmproxy|charles|superfish|edellroot|do_not_trust|privdog|komodia|dsdtestprovider)'

  # 1) Interception / rogue root CA certificates (equivalent of Windows H10 check).
  for d in /usr/local/share/ca-certificates /etc/ca-certificates/trust-source/anchors; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      b="${f##*/}"
      if [[ "${b,,}" =~ $bad_ca_re ]]; then
        if ext_may_destroy; then
          ext_quarantine "$f" "interception/rogue root CA certificate"
          command -v update-ca-certificates >/dev/null 2>&1 && update-ca-certificates --fresh >/dev/null 2>&1 || true
        else
          ext_todo "certs4" "Rogue/interception CA cert in $d: $f"
        fi
      elif command -v openssl >/dev/null 2>&1; then
        line=$(openssl x509 -in "$f" -noout -subject -issuer 2>/dev/null | tr '\n' ' ')
        if [[ "${line,,}" =~ $bad_ca_re ]]; then
          if ext_may_destroy; then
            ext_quarantine "$f" "interception/rogue root CA certificate ($line)"
            command -v update-ca-certificates >/dev/null 2>&1 && update-ca-certificates --fresh >/dev/null 2>&1 || true
          else
            ext_todo "certs4" "Rogue/interception CA cert: $f ($line)"
          fi
        else
          ext_todo "certs4" "Custom local CA certificate installed (verify README requires): $f ($line)"
        fi
      fi
    done 3< <(find "$d" -maxdepth 3 -type f \( -iname '*.crt' -o -iname '*.pem' -o -iname '*.cer' \) -print0 2>/dev/null)
  done

  # 2) /etc/ssl/private permissions (keys must not be world-readable).
  if [ -d /etc/ssl/private ] && [ ! -L /etc/ssl/private ]; then
    ext_tighten 710 /etc/ssl/private
    while IFS= read -r -d '' f <&3; do
      ext_tighten 640 "$f"
    done 3< <(find /etc/ssl/private -maxdepth 2 -type f -print0 2>/dev/null)
  fi

  # 3) Weak SSH host keys (DSA or RSA < 2048 bits) & missing AllowUsers reminder.
  if [ -d /etc/ssh ]; then
    if [ -f /etc/ssh/ssh_host_dsa_key ] && ext_may_destroy; then
      ext_quarantine /etc/ssh/ssh_host_dsa_key "outdated DSA SSH host key" || true
      rm -f /etc/ssh/ssh_host_dsa_key.pub
      ext6_sshd_drop_line "HostKey[[:space:]]+/etc/ssh/ssh_host_dsa_key"
    fi
    if command -v ssh-keygen >/dev/null 2>&1 && [ -f /etc/ssh/ssh_host_rsa_key.pub ]; then
      line=$(ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub 2>/dev/null | awk '{print $1}')
      if [[ "$line" =~ ^[0-9]+$ ]] && [ "$line" -lt 2048 ]; then
        ext_quarantine /etc/ssh/ssh_host_rsa_key "RSA SSH host key with only $line bits" && rm -f /etc/ssh/ssh_host_rsa_key.pub
        if [ ! -e /etc/ssh/ssh_host_rsa_key ] && ssh-keygen -q -t rsa -b 4096 -N "" -f /etc/ssh/ssh_host_rsa_key >/dev/null 2>&1; then
          ext_change "ssh4" "/etc/ssh/ssh_host_rsa_key" "new 4096-bit host key" "was $line bits"
          systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true
        else
          ext_todo "ssh4" "SSH RSA host key was too short - create a new one: sudo ssh-keygen -A"
        fi
      fi
    fi
    if [ "${SSH_REQUIRED:-no}" = "yes" ] && [ -n "${AUTHORIZED_USERS:-}${ADMIN_USERS:-}" ] && [ -f /etc/ssh/sshd_config ]; then
      if ! grep -RqiE '^[[:space:]]*(AllowUsers|AllowGroups)[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
        ext_note "ssh4" "SSH has no AllowUsers/AllowGroups line"
      fi
    fi
  fi

  # 4) Kerberos config weak crypto (des/rc4/arcfour).
  for f in /etc/krb5.conf /etc/krb5.conf.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_comment_lines "$f" "crypto4" ext4_krb5_weak_bad || true
  done

  # 5) Sudoers hardened defaults drop-in (validated with visudo -c; auto-removed if invalid).
  if command -v visudo >/dev/null 2>&1 && [ -d /etc/sudoers.d ]; then
    f=/etc/sudoers.d/99-cpx4-defaults
    if [ ! -f "$f" ]; then
      cat > "$f" <<'CPX4SUDO'
# CyberPatriot CPX4 hardened sudo defaults
Defaults use_pty
Defaults env_reset
Defaults passwd_tries=3
Defaults timestamp_timeout=5
Defaults !pwfeedback
Defaults logfile="/var/log/sudo.log"
CPX4SUDO
      chown root:root "$f" 2>/dev/null
      chmod 440 "$f" 2>/dev/null
      if visudo -c >/dev/null 2>&1; then
        ext_change "sudo4" "$f" "added hardened sudo defaults drop-in (use_pty, passwd_tries=3, timeout=5)"
      else
        rm -f "$f"
        ext_fail "sudo4" "visudo rejected $f; removed"
      fi
    fi
    # Flag hidden dotfiles or non-root-owned files in /etc/sudoers.d.
    while IFS= read -r -d '' f <&3; do
      if [ "$(stat -c %u -- "$f" 2>/dev/null)" != "0" ]; then
        chown root:root -- "$f" 2>/dev/null && chmod 440 -- "$f" 2>/dev/null && ext_change "sudo4" "$f" "owner set to root"
      fi
      b="${f##*/}"
      case "$b" in .*) ext_may_destroy && ext_quarantine "$f" "hidden file in /etc/sudoers.d" || ext_todo "sudo4" "Hidden file in /etc/sudoers.d: $f" ;; esac
    done 3< <(find /etc/sudoers.d -maxdepth 1 -type f -print0 2>/dev/null)
  fi

  # 6) Backup account file perms + aging enforcement on authorized accounts + UID/GID integrity.
  for f in /etc/security/opasswd /etc/security/opasswd.old /etc/shadow- /etc/gshadow-; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 600 "$f"
  done
  for f in /etc/passwd- /etc/group-; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_tighten 644 "$f" root:root
  done

  if command -v chage >/dev/null 2>&1; then
    local maxd="${MAX_DAYS:-60}" mind="${MIN_DAYS:-1}"
    [[ "$maxd" =~ ^[0-9]+$ ]] || maxd=60
    [[ "$mind" =~ ^[0-9]+$ ]] || mind=1
    for u in $(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd 2>/dev/null); do
      ext_is_authorized "$u" || continue
      inlist "$u" "${README_LOCK_USERS:-}" && continue
      local cmax cmin cinact
      cmax=$(awk -F: -v user="$u" '$1 == user {print $5}' /etc/shadow 2>/dev/null)
      cmin=$(awk -F: -v user="$u" '$1 == user {print $4}' /etc/shadow 2>/dev/null)
      cinact=$(awk -F: -v user="$u" '$1 == user {print $7}' /etc/shadow 2>/dev/null)
      if [ -z "$cmax" ] || ! [[ "$cmax" =~ ^[0-9]+$ ]] || [ "$cmax" -gt "$maxd" ] || [ "$cmax" -eq 0 ]; then
        chage -M "$maxd" "$u" >/dev/null 2>&1 && ext_change "accounts4" "$u" "enforced max password age $maxd days (was ${cmax:-unset})"
      fi
      if [ -z "$cmin" ] || ! [[ "$cmin" =~ ^[0-9]+$ ]] || [ "$cmin" -lt "$mind" ]; then
        chage -m "$mind" "$u" >/dev/null 2>&1 && ext_change "accounts4" "$u" "enforced min password age $mind days (was ${cmin:-unset})"
      fi
      ext_unexpire "$u" "$maxd" || true
      if [ -z "$cinact" ] || ! [[ "$cinact" =~ ^[0-9]+$ ]] || [ "$cinact" -gt 30 ]; then
        chage -I 30 "$u" >/dev/null 2>&1 && ext_change "accounts4" "$u" "enforced inactive lockout 30 days (was ${cinact:-unset})"
      fi
    done
  fi

  # Duplicate UIDs (non-zero), missing primary GIDs, duplicate human home dirs, missing/writable shells.
  line=$(awk -F: '$3 != 0 { c[$3]++; u[$3] = u[$3] (u[$3] ? "," : "") $1 } END { for (id in c) if (c[id] > 1) print id ":" u[id] }' /etc/passwd 2>/dev/null | tr '\n' ' ')
  [ -n "$line" ] && ext_todo "accounts4" "Duplicate non-zero UID(s) in /etc/passwd: $line"
  line=$(awk -F: 'FNR==NR{g[$3]=1;next} !($4 in g){print $1 "(gid=" $4 ")"}' /etc/group /etc/passwd 2>/dev/null | head -n 10 | tr '\n' ' ')
  [ -n "$line" ] && ext_todo "accounts4" "User(s) with non-existent primary GID: $line"
  line=$(awk -F: '$3 >= 1000 && $3 < 65534 { c[$6]++; u[$6] = u[$6] (u[$6] ? "," : "") $1 } END { for (h in c) if (c[h] > 1) print h "(" u[h] ")" }' /etc/passwd 2>/dev/null | tr '\n' ' ')
  [ -n "$line" ] && ext_todo "accounts4" "Duplicate home directory shared by multiple human users: $line"
  while IFS=: read -r u _ _ _ _ _ sh <&3; do
    [ -n "$sh" ] || continue
    ext_is_login_shell "$sh" || continue
    if [ ! -x "$sh" ]; then
      ext_todo "accounts4" "Account '$u' has missing/non-executable shell: $sh"
    elif [ -n "$(find "$sh" -perm -0002 2>/dev/null)" ]; then
      ext_todo "accounts4" "Account '$u' login shell is world-writable: $sh"
    fi
  done 3< /etc/passwd
  return 0
}

# ---------------------------------------------------------------------
# CPX4-2: Transient systemd units, rogue Apache/Nginx/PHP modules,
#         extra dotfiles (emacs/nano/less/mailcap), cron wildcard privesc,
#         non-root system files, /etc/default/* check
# ---------------------------------------------------------------------
ext4_persistence_modules_deep() {
  echo -e "\n${CPX_CYAN}--- CPX4: transient units, rogue web/PHP modules, editor hooks, cron wildcards, system owners ---${N}"
  local f d h b line tmp

  # 1) Transient systemd units (/run/systemd/transient/) created via systemd-run.
  if [ -d /run/systemd/transient ]; then
    for f in /run/systemd/transient/*.service /run/systemd/transient/*.timer; do
      [ -f "$f" ] || continue
      b="${f##*/}"
      case "${b,,}" in cp-*|cpx*|ccs*|*cyberpatriot*|snap.*|session-*|user@*|app-*|dbus-*) continue ;; esac
      line=$(grep -m 1 '^[[:space:]]*ExecStart=' "$f" 2>/dev/null)
      line="${line#*=}"
      if [ -n "$line" ] && { ext_cmd_is_malicious "$line" || ext2_line_has_stealth "$line"; } && ext_may_destroy; then
        systemctl stop "$b" "${b%.service}.timer" >/dev/null 2>&1
        ext_change "systemd4" "$b" "stopped" "temporary service with a backdoor command: ${line:0:120}"
      elif [ -n "$line" ] && ext_cmd_is_custom "$line"; then
        ext_todo "systemd4" "Temporary service started by hand (systemd-run): $b ${line:0:140}"
      fi
    done
  fi

  # 2) Rogue Apache LoadModule / Nginx load_module / PHP extension= outside standard lib dirs.
  for f in /etc/apache2/mods-enabled/*.load /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    while IFS= read -r line <&3; do
      [[ "$line" =~ ^[[:space:]]*LoadModule[[:space:]]+[^[:space:]]+[[:space:]]+\"?([^\";[:space:]]+) ]] || continue
      b="${BASH_REMATCH[1]}"
      case "$b" in
        /usr/lib/apache2/modules/*|modules/*) ;;
        *) ext_todo "web4" "Apache LoadModule points outside standard dir ($f): $b" ;;
      esac
    done 3< "$f"
  done
  for f in /etc/nginx/nginx.conf /etc/nginx/modules-enabled/*.conf; do
    [ -f "$f" ] || continue
    while IFS= read -r line <&3; do
      [[ "$line" =~ ^[[:space:]]*load_module[[:space:]]+\"?([^\";[:space:]]+) ]] || continue
      b="${BASH_REMATCH[1]}"
      case "$b" in
        /usr/lib/nginx/modules/*|modules/*) ;;
        *) ext_todo "web4" "Nginx load_module points outside standard dir ($f): $b" ;;
      esac
    done 3< "$f"
  done
  for f in /etc/php/*/*/php.ini /etc/php/*/*/conf.d/*.ini; do
    [ -f "$f" ] || continue
    while IFS= read -r line <&3; do
      [[ "$line" =~ ^[[:space:]]*(zend_)?extension[[:space:]]*=[[:space:]]*\"?(/[^\"[:space:];]+) ]] || continue
      b="${BASH_REMATCH[2]}"
      case "$b" in
        /usr/lib/php/*|/usr/lib64/php/*) ;;
        *) ext_todo "web4" "PHP extension points outside standard dir ($f): $b" ;;
      esac
    done 3< "$f"
  done

  # 3) Unpackaged .so libraries in /usr/local/lib (possible LD hijack).
  if [ -d /usr/local/lib ]; then
    while IFS= read -r -d '' f <&3; do
      ext_pkg_owned "$f" && continue
      ext_note "integrity4" "Shared library that no package installed: $f"
    done 3< <(find /usr/local/lib -maxdepth 3 -type f -name '*.so*' -print0 2>/dev/null)
  fi

  # 4) Extra dotfiles (emacs, nanorc, lessfilter, bashrc.d) + /etc/mailcap suspicious handlers.
  while IFS= read -r h <&4; do
    for f in "$h/.emacs" "$h/.emacs.d/init.el" "$h/.nanorc" "$h/.lessfilter" "$h"/.bashrc.d/*; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      ext2_file_has_stealth "$f" && ext_todo "persistence4" "Suspicious user startup/editor hook: $f"
    done
  done 4< <(ext_homes)
  if [ -f /etc/mailcap ]; then
    line=$(grep -niE '(/tmp/|/var/tmp/|/dev/shm/|curl[[:space:]]+.*\|[[:space:]]*(ba)?sh|nc[[:space:]]+-e|netcat|socat)' /etc/mailcap 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && { ext_comment_lines /etc/mailcap "persistence4" ext2_line_has_stealth || ext_todo "persistence4" "Suspicious /etc/mailcap handler: ${line:0:200}"; }
  fi

  # 5) Cron wildcard privilege escalation audit (tar/rsync/chmod/chown with '*').
  for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    line=$(grep -niE '(tar|rsync|chown|chmod)[[:space:]].*([[:space:]]\*($|[[:space:]]))' "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 3 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "cron4" "Possible cron wildcard privesc in $f: ${line:0:200}"
  done

  # 6) /etc/default/* permissions & malicious DAEMON_ARGS/OPTIONS/ARGS.
  for f in /etc/default/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "${f##*/}" in grub) continue ;; esac
    ext_tighten 644 "$f"
    line=$(grep -niE '^[[:space:]]*(DAEMON_ARGS|OPTIONS|ARGS|EXTRA_ARGS|FLAGS)=.*(/tmp/|/var/tmp/|/dev/shm/|nc[[:space:]]|netcat|socat|curl[[:space:]]|wget[[:space:]])' "$f" 2>/dev/null | head -n 3 | tr '\n' ' ')
    [ -n "$line" ] && { ext_comment_lines "$f" "persistence4" ext2_line_has_stealth || [[ ! "$line" =~ /tmp/|/dev/shm/ ]] || ext_todo "persistence4" "Suspicious service args in $f: ${line:0:200}"; }
  done

  # 7) Non-root-owned system binaries/config files.
  while IFS= read -r -d '' f <&3; do
    case "${f##*/}" in at|atd|batch|man|mandb) continue ;; esac
    # chown also drops a set-user-ID bit, which is what we want for a program owned by a normal user
    chown root -- "$f" 2>/dev/null && ext_change "integrity4" "$f" "owner set to root" "another user could replace it"
  done 3< <(find /bin/ /sbin/ /usr/bin/ /usr/sbin/ /usr/local/bin/ /usr/local/sbin/ /etc/systemd/system/ /etc/pam.d/ /etc/ssh/ -xdev -maxdepth 2 -type f ! -user root -print0 2>/dev/null)

  # 8) Kernel update/package hooks outside CPX42 list.
  ext_scan_script_dir "persistence4" /etc/kernel/header_postinst.d /etc/ca-certificates/update.d /etc/update-notifier/package-data-downloads 2>/dev/null || true

  # 9) World-writable systemd/binary/library directories.
  for d in /etc/systemd/system /usr/local/bin /usr/local/sbin /usr/local/lib /etc/pam.d /etc/ssh; do
    [ -d "$d" ] && [ ! -L "$d" ] && ext_tighten 755 "$d"
  done
  return 0
}

# ---------------------------------------------------------------------
# CPX4-3: APT insecure Acquire flags, resolv.conf immutable, ARP spoof,
#         rsyslog listeners, crash/coredump cleanup, fstab user mounts,
#         iptables legacy vs nft, systemd system.conf, GNOME privacy/USB
# ---------------------------------------------------------------------
ext4_net_apt_desktop_deep() {
  echo -e "\n${CPX_CYAN}--- CPX4: APT TLS/auth flags, ARP/iptables/rsyslog, crashes, fstab user mounts, systemd, GNOME privacy ---${N}"
  local f d line tmp

  # 1) APT insecure options (Verify-Peer false, AllowUnauthenticated, Check-Valid-Until false).
  for f in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.dpkg-*|*.bak|*.cpx*) continue ;; esac
    tmp=$(cat "$f" 2>/dev/null)
    if ext_comment_lines "$f" "apt4" ext4_apt_insecure_bad && command -v apt-config >/dev/null 2>&1 && ! apt-config dump >/dev/null 2>&1; then
      printf '%s\n' "$tmp" > "$f"
      ext_todo "apt4" "Insecure APT option inside a block in $f - remove it by hand"
    fi
  done
  if [ -f /etc/apt/sources.list ] || [ -d /etc/apt/sources.list.d ]; then
    line=$(grep -RniE '\[[^]]*trusted=yes[^]]*\]' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && { ext6_apt_untrust || ext_todo "apt4" "APT source uses [trusted=yes] (bypasses GPG signature checks!): ${line:0:220}"; }
  fi
  if command -v snap >/dev/null 2>&1; then
    line=$(snap refresh --time 2>/dev/null | grep -i 'hold:' || true)
    if [ -n "$line" ]; then
      if snap refresh --unhold >/dev/null 2>&1; then ext_change "apt4" "snap" "updates were on hold; released"
      else ext_todo "apt4" "Snap refresh hold detected: $line"; fi
    fi
  fi

  # 2) /etc/resolv.conf immutable attribute check.
  if [ -f /etc/resolv.conf ] && command -v lsattr >/dev/null 2>&1; then
    line=$(lsattr -d /etc/resolv.conf 2>/dev/null | awk '{print $1}')
    case "$line" in
      *i*)
        chattr -i /etc/resolv.conf 2>/dev/null && ext_change "network4" "/etc/resolv.conf" "cleared immutable flag (+i) pinned on DNS config" ;;
    esac
  fi

  # 3) Duplicate MACs in ARP cache (possible ARP spoofing) + iptables legacy/nft split-brain.
  if command -v ip >/dev/null 2>&1; then
    line=$(ip neigh show 2>/dev/null | awk '/lladdr/ { c[$5]++; ips[$5] = ips[$5] (ips[$5] ? "," : "") $1 } END { for (m in c) if (c[m] > 1) print m "(" ips[m] ")" }' | tr '\n' ' ')
    [ -n "$line" ] && ext_note "network4" "Two addresses share one MAC address: $line"
  fi
  if command -v iptables-legacy >/dev/null 2>&1 && command -v iptables-nft >/dev/null 2>&1; then
    local leg_cnt nft_cnt
    leg_cnt=$(iptables-legacy -S 2>/dev/null | wc -l || echo 0)
    nft_cnt=$(iptables-nft -S 2>/dev/null | wc -l || echo 0)
    if [ "${leg_cnt:-0}" -gt 4 ] && [ "${nft_cnt:-0}" -gt 4 ]; then
      ext_note "firewall4" "Both iptables-legacy ($leg_cnt lines) and iptables-nft ($nft_cnt lines) contain rules"
    fi
  fi

  # 4) rsyslog remote listener check (TCP/UDP 514 shouldn't be open unless log server).
  ext6_rsyslog_network

  # 5) Clean stray crash dumps / coredumps (contain memory & passwords).
  for d in /var/crash /var/lib/systemd/coredump; do
    [ -d "$d" ] || continue
    local ccnt=0
    while IFS= read -r -d '' f <&3; do
      ext_may_destroy && rm -f -- "$f" && ccnt=$((ccnt + 1))
    done 3< <(find "$d" -maxdepth 1 -type f \( -name '*.crash' -o -name 'core.*' -o -name '*.lz4' -o -name '*.zst' \) -print0 2>/dev/null)
    [ "$ccnt" -gt 0 ] && ext_change "cleanup4" "$d" "removed $ccnt crash/core dump file(s)"
  done

  # 6) Check /etc/fstab for 'user'/'users' mount options missing noexec,nosuid,nodev.
  if [ -f /etc/fstab ]; then
    line=$(awk '$1 !~ /^#/ && NF >= 4 && $4 ~ /(^|,)users?(,|$)/ && ($4 !~ /noexec/ || $4 !~ /nosuid/ || $4 !~ /nodev/) { print $2 "(" $4 ")" }' /etc/fstab 2>/dev/null | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "fs4" "fstab user-mountable entry missing nodev,nosuid,noexec: $line"
  fi

  # 7) Check /var/log/{wtmp,btmp,lastlog} integrity & permissions.
  [ -f /var/log/wtmp ] && ext_tighten 664 /var/log/wtmp
  [ -f /var/log/lastlog ] && ext_tighten 664 /var/log/lastlog
  [ -f /var/log/btmp ] && ext_tighten 660 /var/log/btmp

  # 8) systemd manager hardening drop-in (no core dumps, no Ctrl-Alt-Del burst reboot).
  if [ -d /etc/systemd ]; then
    mkdir -p /etc/systemd/system.conf.d 2>/dev/null
    f=/etc/systemd/system.conf.d/99-cpx4.conf
    if [ ! -f "$f" ]; then
      cat > "$f" <<'CPX4SYSD'
[Manager]
DumpCore=no
DefaultLimitCORE=0
CtrlAltDelBurstAction=none
CPX4SYSD
      chmod 644 "$f" 2>/dev/null
      systemctl daemon-reload >/dev/null 2>&1 || true
      ext_change "systemd4" "$f" "disabled systemd DumpCore, core limit, and Ctrl-Alt-Del burst reboot"
    fi
  fi

  # 9) CUPS privacy settings (do not keep old print job files/metadata indefinitely).
  if [ -f /etc/cups/cupsd.conf ]; then
    ext_kv /etc/cups/cupsd.conf PreserveJobFiles No " " cups4 || true
    ext_kv /etc/cups/cupsd.conf PreserveJobHistory No " " cups4 || true
  fi

  # 10) GNOME privacy & USB protection via dconf (only when schemas exist).
  if command -v dconf >/dev/null 2>&1 && [ -d /etc/dconf/db/local.d ] && ls /usr/share/glib-2.0/schemas 2>/dev/null | grep -q 'org[.]gnome[.]desktop[.]privacy'; then
    f=/etc/dconf/db/local.d/99-cpx4-privacy
    if [ ! -f "$f" ]; then
      cat > "$f" <<'CPX4PRIV'
[org/gnome/desktop/privacy]
remember-recent-files=false
remove-old-temp-files=true
remove-old-trash-files=true
send-software-usage-stats=false
report-technical-problems=false
usb-protection=true
usb-protection-level='lockscreen'
CPX4PRIV
      chmod 644 "$f" 2>/dev/null
      (umask 022; dconf update) >/dev/null 2>&1 && ext_change "privacy4" "$f" "enabled GNOME privacy & USB lockscreen protection"
    fi
  fi

  # 11) Auditd reliability tuning + forensics triage report.
  if [ -f /etc/audit/auditd.conf ]; then
    ext_kv /etc/audit/auditd.conf flush incremental_async " = " audit4 || true
    ext_kv /etc/audit/auditd.conf freq 50 " = " audit4 || true
  fi


  mkdir -p /var/log/cp-ext 2>/dev/null || true
  {
    echo "=== CPX4 Forensics Triage Summary ($(date '+%F %T')) ==="
    echo "--- Recent Failed Logins (lastb -n 20) ---"
    command -v lastb >/dev/null 2>&1 && lastb -n 20 2>/dev/null || true
    echo "--- Recent Successful Logins (last -n 20) ---"
    command -v last >/dev/null 2>&1 && last -n 20 2>/dev/null || true
    echo "--- Active Faillock Counters ---"
    command -v faillock >/dev/null 2>&1 && faillock 2>/dev/null | head -n 40 || true
    echo "--- Recent Sudo/Auth Events ---"
    [ -r /var/log/auth.log ] && grep -E '(useradd|adduser|usermod|userdel|groupadd|sudo:|COMMAND=|sshd.*Accepted|sshd.*Failed)' /var/log/auth.log 2>/dev/null | tail -n 40 || true
    echo "--- World-Writable Sockets in /tmp /var/tmp /run ---"
    find /tmp /var/tmp /run -maxdepth 3 -type s -perm -0002 2>/dev/null | head -n 20 || true
    echo "--- Unusual Dev/Python/Node Listening Processes ---"
    command -v ss >/dev/null 2>&1 && ss -tulnp 2>/dev/null | grep -iE '(python|node|ruby|jupyter|code-server|flask|uvicorn|gunicorn|vnc|x2go|dropbear)' || true
  } > "$CPX4_FORENSICS" 2>/dev/null || true
  chmod 600 "$CPX4_FORENSICS" 2>/dev/null || true
  log "[CPX4] forensics triage written to $CPX4_FORENSICS"
  return 0
}

# ---------------------------------------------------------------------
# CPX4 Entry Points
# ---------------------------------------------------------------------
sec_ext4_aggressive() {
  local step
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  if [ "${CPX_RAN:-no}" != "yes" ] && [ "${CPX2_RAN:-no}" != "yes" ] && [ "${CPX3_RAN:-no}" != "yes" ]; then
    ask "Run Extension Pack v4 (CPX4: rogue CAs, sudoers defaults, aging, transient units, rogue web/PHP modules, APT TLS, ARP/rsyslog, GNOME privacy, forensics)?" "Y" || return 0
    ext_init
  fi
  echo -e "\n${Y}=== Extension Pack v4 (CPX4): deep forensics & hardening ===${N}"
  for step in ext4_crypto_auth_deep ext4_persistence_modules_deep ext4_net_apt_desktop_deep; do
    declare -F "$step" >/dev/null 2>&1 || continue
    "$step" || ext_fail "$step" "CPX4 step reported an error"
  done
  CPX4_RAN="yes"
  log "[CPX4] completed (cumulative ledger: $CPX_CHANGES changes, $CPX_TODOS todos, $CPX_FAILS failures)"
  return 0
}

sec_ext4_health() {
  local prev_p="${CPX_HC_PASS:-0}" prev_f="${CPX_HC_FAIL:-0}" p4 f4
  [ "${CPX4_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== Extension Pack v4 (CPX4) read-back verification ===${N}"
  if [ -d /etc/sudoers.d ] && command -v visudo >/dev/null 2>&1; then
    if visudo -c >/dev/null 2>&1; then ext_hc "CPX4 sudoers (incl. drop-in) valid" PASS
    else ext_hc "CPX4 sudoers (incl. drop-in) valid" FAIL "visudo -c failed"; fi
  fi
  if [ -f /etc/systemd/system.conf.d/99-cpx4.conf ]; then
    ext_hc "CPX4 systemd DumpCore/CtrlAltDel hardening present" PASS
  fi
  if [ -s "$CPX4_FORENSICS" ]; then ext_hc "CPX4 forensics triage report written" PASS "$CPX4_FORENSICS"
  else ext_hc "CPX4 forensics triage report written" FAIL "missing"; fi
  p4=$((CPX_HC_PASS - prev_p))
  f4=$((CPX_HC_FAIL - prev_f))
  echo "  CPX4 Verification: $p4 passed, $f4 failed  (forensics: $CPX4_FORENSICS)"
  log "[CPX4] verification: $p4 passed, $f4 failed"
  return 0
}
# ===================== END OF EXTENSION PACK V4 (CPX4) =====================

# ===================== EXTENSION PACK V5 (CPX5) - ADDITIVE DEEP HARDENING =====================
# Strictly additive companion to CPX/CPX2/CPX3/CPX4:
#   - Sudoers subtle bypasses (Runas_Alias, !tty_tickets, timestamp_type=global, lecture=never)
#   - /etc/subuid & /etc/subgid, PAM common-password check, chsh/chfn/pkexec, auth_keys owner
#   - Strict L2 sysctl (io_uring_disabled=2, bootp_relay, drop_gratuitous_arp, SACK, RA limits, ftrace)
#   - Env-hijack vars (GCONV_PATH, HOSTALIASES, LOCPATH, NLSPATH, LD_CONFIG_FILE), PATH stat audit
#   - .deny removal once .allow exists, config symlinks escaping /etc|/usr|/lib, stray agents/sockets
#   - Extra services: Memcached, Elasticsearch, Grafana, Jenkins, MongoDB/Redis/Samba/vsftpd/CUPS extras
#   - Global pip/npm/gem offensive package audit, classic snaps, Flatpak host overrides, AppArmor unconfined
#   - Extra validated auditd syscall rules (ptrace, bpf, userfaultfd, kexec_load, unshare, setns)
#   - logind RemoveIPC=yes, NAutoVTs=2, /etc/hosts localhost sanity, ClamAV/AIDE status
# =============================================================================================

CPX5_RAN="no"
CPX5_REPORT="/var/log/cp-ext/cpx5-surface.txt"

ext5_env_hijack_bad() {
  local low="${1,,}"
  case "$low" in ""|"#"*) return 1 ;; esac
  [[ "$low" =~ (^|[[:space:];])(export[[:space:]]+)?(gconv_path|hostaliases|locpath|nlspath|ld_config_file|tmpdir)[[:space:]]*= ]] && \
    [[ "$low" =~ (/tmp|/var/tmp|/dev/shm|/home/|/root/) ]] && return 0
  return 1
}

# ---------------------------------------------------------------------
# CPX5-1: Sudo subtle bypasses, subuid/subgid, common-password,
#         authorized_keys ownership, SSH extra directives, .deny cleanup
# ---------------------------------------------------------------------
ext5_auth_sudo_ssh_deep() {
  echo -e "\n${CPX_CYAN}--- CPX5: sudo subtle bypasses, subuid/subgid, PAM common-password, auth_keys owner, .deny ---${N}"
  local f d h u owner line tmp

  # 1) Sudoers subtle bypasses (global timestamp sharing, !tty_tickets, Runas_Alias review).
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "${f##*/}" in *.*|*~) [ "$f" != "/etc/sudoers" ] && continue ;; esac
    ext6_sudo_defaults "$f"
  done

  # 2) /etc/subuid & /etc/subgid unexpected userns ranges.
  for f in /etc/subuid /etc/subgid; do
    [ -f "$f" ] || continue
    line=$(awk -F: 'NF>=3 && $1 != "" { print $1 ":" $2 ":" $3 }' "$f" 2>/dev/null | head -n 10 | tr '\n' ' ')
    if [ -n "$line" ]; then
      while IFS=: read -r u _ _ <&3; do
        [ -n "$u" ] || continue
        ext_is_authorized "$u" || ext_note "accounts5" "$f has an ID range for '$u'"
      done 3< "$f"
    fi
  done

  # 3) Remove /etc/cron.deny and /etc/at.deny once matching .allow exists (CIS).
  if [ -f /etc/cron.allow ] && [ -f /etc/cron.deny ]; then
    ext_quarantine /etc/cron.deny "superseded by /etc/cron.allow (CIS)" || rm -f /etc/cron.deny 2>/dev/null || true
  fi
  if [ -f /etc/at.allow ] && [ -f /etc/at.deny ]; then
    ext_quarantine /etc/at.deny "superseded by /etc/at.allow (CIS)" || rm -f /etc/at.deny 2>/dev/null || true
  fi

  # 4) Verify /etc/pam.d/common-password enforces pwquality/pwhistory and strong minlen.
  f=/etc/pam.d/common-password
  if [ -f "$f" ]; then
    grep -Eq '^[[:space:]]*password[[:space:]].*pam_pwquality[.]so' "$f" || ext_todo "pam5" "$f lacks pam_pwquality.so"
    grep -Eq '^[[:space:]]*password[[:space:]].*pam_pwhistory[.]so' "$f" || grep -Eq '^[[:space:]]*password[[:space:]].*pam_unix[.]so.*remember=' "$f" || ext_todo "pam5" "$f lacks password history (pam_pwhistory / remember=)"
    line=$(grep -E '^[[:space:]]*password[[:space:]].*minlen=[0-9]+' "$f" 2>/dev/null | sed -nE 's/.*minlen=([0-9]+).*/\1/p' | head -n 1)
    if [[ "$line" =~ ^[0-9]+$ ]] && [ "$line" -lt "${MIN_LEN:-14}" ]; then
      ext_todo "pam5" "$f sets inline minlen=$line (< ${MIN_LEN:-14}) - raise it to match README"
    fi
  fi

  # 5) Check critical auth binary permissions and pkexec/chsh/chfn.
  for f in /usr/bin/sudo /bin/su /usr/bin/su /usr/bin/passwd /usr/bin/pkexec /usr/bin/chsh /usr/bin/chfn; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    owner=$(stat -c '%U:%G %a' -- "$f" 2>/dev/null)
    case "$owner" in
      root:root*) ;;
      *) ext_todo "integrity5" "Auth binary $f has unexpected ownership/mode: $owner" ;;
    esac
  done

  # 6) Check authorized_keys ownership (must belong to home user or root).
  while IFS= read -r h <&4; do
    u=$(awk -F: -v d="$h" '$6 == d {print $1; exit}' /etc/passwd 2>/dev/null)
    for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
      [ -f "$f" ] && [ ! -L "$f" ] || continue
      owner=$(stat -c '%U' -- "$f" 2>/dev/null)
      if [ "$owner" != "root" ] && [ -n "$u" ] && [ "$owner" != "$u" ]; then
        chown "$u" -- "$f" 2>/dev/null && chmod 600 -- "$f" 2>/dev/null && ext_change "ssh5" "$f" "owner set to $u" "was $owner, who could add login keys for $u"
      fi
    done
  done 4< <(ext_homes)

  # 7) Extra SSH hardening directives (TCPKeepAlive no, X11DisplayOffset 10, ClientAlive) when SSH required.
  if [ "${SSH_REQUIRED:-no}" = "yes" ] && command -v sshd >/dev/null 2>&1 && [ -f /etc/ssh/sshd_config ]; then
    tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
    if [ -n "$tmp" ]; then
      cat /etc/ssh/sshd_config > "$tmp"
      if ext_sshd_main_set /etc/ssh/sshd_config "TCPKeepAlive no" "RekeyLimit 512M 1h" "IgnoreUserKnownHosts yes"; then
        if sshd -t >/dev/null 2>&1; then
          ext_change "ssh5" "/etc/ssh/sshd_config" "added TCPKeepAlive no, RekeyLimit 512M 1h, IgnoreUserKnownHosts yes"
          systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true
        else
          cat "$tmp" > /etc/ssh/sshd_config
          ext_fail "ssh5" "sshd -t rejected CPX5 sshd directives; restored"
        fi
      fi
      rm -f "$tmp"
    fi
  fi

  # 8) /etc/hosts localhost sanity & /etc/security/time.conf audit.
  if [ -f /etc/hosts ]; then
    if ! grep -Eq '^[[:space:]]*127[.]0[.]0[.]1[[:space:]].*\blocalhost\b' /etc/hosts; then
      ext_backup /etc/hosts
      ext_append_line /etc/hosts "127.0.0.1 localhost" && ext_change "network5" "/etc/hosts" "added 127.0.0.1 localhost"
    fi
  fi
  if [ -f /etc/security/time.conf ]; then
    line=$(grep -vE '^[[:space:]]*(#|$)' /etc/security/time.conf 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "pam5" "Active rules in /etc/security/time.conf: ${line:0:180}"
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX5-2: Strict L2 sysctl, env-hijacks, PATH dir mode audit,
#         config symlinks escaping /etc|/usr|/lib, logind RemoveIPC,
#         extra syscall auditd rules, UFW exposed risky ports
# ---------------------------------------------------------------------
ext5_kernel_env_fw_deep() {
  echo -e "\n${CPX_CYAN}--- CPX5: strict L2 sysctl, env hijacks, PATH ACLs, escaping symlinks, logind, auditd, UFW ---${N}"
  local f d p line tmp k v

  # 1) Strict L2 sysctl parameters NOT set in CPX9 or CPX2.
  f=/etc/sysctl.d/99-cp-ext5.conf
  tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
  if [ -n "$tmp" ]; then
    {
      echo "# CyberPatriot CPX5 strict L2 kernel/network hardening"
      for line in \
        kernel.io_uring_disabled=2 \
        net.ipv4.conf.all.bootp_relay=0 \
        net.ipv4.conf.default.bootp_relay=0 \
        net.ipv4.conf.all.drop_gratuitous_arp=1 \
        net.ipv4.conf.all.drop_unicast_in_l2_multicast=1 \
        net.ipv4.conf.all.ignore_routes_with_linkdown=1 \
        net.ipv4.conf.default.ignore_routes_with_linkdown=1 \
        net.ipv4.conf.all.shared_media=0 \
        net.ipv4.conf.default.shared_media=0 \
        net.ipv4.tcp_synack_retries=2 \
        net.ipv4.tcp_syn_retries=3 \
        net.ipv4.tcp_fin_timeout=15 \
        net.ipv4.tcp_keepalive_probes=5 \
        net.ipv4.tcp_keepalive_intvl=15 \
        net.ipv6.conf.all.accept_ra_defrtr=0 \
        net.ipv6.conf.default.accept_ra_defrtr=0 \
        net.ipv6.conf.all.accept_ra_pinfo=0 \
        net.ipv6.conf.default.accept_ra_pinfo=0 \
        net.ipv6.conf.all.accept_ra_rtr_pref=0 \
        net.ipv6.conf.default.accept_ra_rtr_pref=0 \
        net.ipv6.conf.all.router_solicitations=0 \
        net.ipv6.conf.default.router_solicitations=0; do
        k="${line%%=*}"; v="${line#*=}"
        [ -e "/proc/sys/${k//.//}" ] && echo "$k = $v"
      done
    } > "$tmp"
    if [ -s "$tmp" ] && ! cmp -s "$tmp" "$f"; then
      ext_backup "$f"
      cat "$tmp" > "$f"
      chmod 644 "$f" 2>/dev/null
      sysctl --system >/dev/null 2>&1 || true
      ext_change "sysctl5" "$f" "applied strict L2 sysctl parameters"
    fi
    rm -f "$tmp"
  fi

  # 2) Scan startup files for glibc/loader env-hijack variables (GCONV_PATH, HOSTALIASES, LOCPATH, NLSPATH, LD_CONFIG_FILE).
  for f in /etc/environment /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh /etc/environment.d/*.conf; do
    [ -f "$f" ] && [ ! -L "$f" ] && ext_shell_comment "$f" "persistence5" ext5_env_hijack_bad || true
  done

  # 3) Audit runtime $PATH directories for world/group write or non-root ownership.
  local -a pdirs=()
  IFS=':' read -ra pdirs <<< "$PATH"
  for d in "${pdirs[@]}"; do
    [ -n "$d" ] || continue
    case "$d" in
      .|..|./*|../*) ext_todo "persistence5" "Relative entry in root PATH: '$d'" ; continue ;;
    esac
    [ -d "$d" ] || continue
    line=$(stat -c '%U %a' -- "$d" 2>/dev/null)
    if [ "$(stat -c %u -- "$d" 2>/dev/null)" != "0" ] || [ -n "$(find "$d" -maxdepth 0 -perm /022 2>/dev/null)" ]; then
      case "$d" in
        /usr/*|/bin|/sbin|/opt/*|/snap/bin)
          if chown root -- "$d" 2>/dev/null && chmod go-w -- "$d" 2>/dev/null; then ext_change "perms5" "$d" "only root can write to this program folder" "was $line"; continue; fi ;;
      esac
      ext_todo "persistence5" "PATH directory has unsafe owner/perms: $d ($line)"
    fi
  done

  # 4) Config symlinks inside /etc/{pam.d,sysctl.d,udev/rules.d,modprobe.d,tmpfiles.d} escaping system trees.
  for d in /etc/pam.d /etc/sysctl.d /etc/udev/rules.d /etc/modprobe.d /etc/tmpfiles.d; do
    [ -d "$d" ] || continue
    while IFS= read -r -d '' f <&3; do
      p=$(readlink -f -- "$f" 2>/dev/null)
      case "$p" in
        /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*)
          if ext_may_destroy && rm -f -- "$f"; then ext_change "persistence5" "$f" "removed link" "pointed to $p"
          else ext_todo "persistence5" "Config symlink escapes system dir: $f -> $p"; fi ;;
      esac
    done 3< <(find "$d" -maxdepth 2 -type l -print0 2>/dev/null)
  done

  # 5) Check systemd-logind hardening (RemoveIPC=yes, NAutoVTs=2).
  if [ -d /etc/systemd ]; then
    mkdir -p /etc/systemd/logind.conf.d 2>/dev/null
    f=/etc/systemd/logind.conf.d/99-cpx5.conf
    if [ ! -f "$f" ]; then
      printf '[Login]\nRemoveIPC=yes\nNAutoVTs=2\n' > "$f"
      chmod 644 "$f" 2>/dev/null
      ext_change "systemd5" "$f" "set logind RemoveIPC=yes and NAutoVTs=2"
    fi
  fi

  # 6) Extra validated auditd syscall rules (ptrace, bpf, userfaultfd, kexec_load, unshare, setns) + ENRICHED.
  if [ -f /etc/audit/auditd.conf ]; then
    ext_kv /etc/audit/auditd.conf log_format ENRICHED " = " audit5 || true
    ext_kv /etc/audit/auditd.conf name_format HOSTNAME " = " audit5 || true
    if grep -Eq '^[[:space:]]*tcp_listen_port[[:space:]]*=' /etc/audit/auditd.conf; then
      ext_backup /etc/audit/auditd.conf
      sed -i -E 's/^([[:space:]]*tcp_listen_port[[:space:]]*=)/##\1/' /etc/audit/auditd.conf
      ext_change "audit5" "/etc/audit/auditd.conf" "network listener switched off"
    fi
  fi
  if command -v auditctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
    case "$(auditctl -s 2>/dev/null)" in
      *"enabled 2"*) ;;
      *)
        f=/etc/audit/rules.d/66-cpx5-syscalls.rules
        if [ ! -f "$f" ]; then
          tmp=$(mktemp /tmp/cpx.XXXXXX 2>/dev/null) || tmp=""
          if [ -n "$tmp" ]; then
            local arch5="b64"
            case "$(uname -m 2>/dev/null)" in x86_64|aarch64|ppc64*|s390x|riscv64) arch5="b64" ;; *) arch5="b32" ;; esac
            for line in \
              "-a always,exit -F arch=$arch5 -S ptrace -F auid>=1000 -F auid!=4294967295 -k cpx5_ptrace" \
              "-a always,exit -F arch=$arch5 -S bpf -k cpx5_bpf" \
              "-a always,exit -F arch=$arch5 -S kexec_load -k cpx5_kexec" \
              "-a always,exit -F arch=$arch5 -S unshare,setns -F auid>=1000 -F auid!=4294967295 -k cpx5_ns"; do
              read -ra _p <<< "$line"
              auditctl "${_p[@]}" >/dev/null 2>&1 && printf '%s\n' "$line" >> "$tmp"
            done
            if [ -s "$tmp" ]; then
              cat "$tmp" > "$f"
              chmod 640 "$f" 2>/dev/null
              ext_change "audit5" "$f" "added extra syscall auditd rules (ptrace/bpf/kexec/unshare/setns)"
            fi
            rm -f "$tmp"
          fi
        fi ;;
    esac
  fi

  # 7) UFW audit for active ALLOW rules exposing high-risk ports to Anywhere.
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    for p in 21 22 23 139 161 445 2049 2375 3306 3389 5432 5601 5900 6379 6443 9200 10250 11211 27017; do
      ext_port_required "$p" tcp && continue
      ufw status 2>/dev/null | grep -Eq "^$p(/tcp)?[[:space:]].*ALLOW.*Anywhere" || continue
      if ext_may_destroy; then
        ufw --force delete allow "$p/tcp" >/dev/null 2>&1
        ufw --force delete allow "$p" >/dev/null 2>&1
      fi
      if ufw status 2>/dev/null | grep -Eq "^$p(/tcp)?[[:space:]].*ALLOW.*Anywhere"; then
        ext_todo "firewall5" "UFW lets everyone reach port $p, which the README did not list"
      else
        ext_change "firewall5" "port $p" "closed" "the README did not list it"
      fi
    done
  fi
  return 0
}

# ---------------------------------------------------------------------
# CPX5-3: Extra services (Memcached, Elasticsearch, Grafana, Jenkins,
#         Samba/vsftpd/CUPS extras), pip/npm/gem audit, classic snaps,
#         Flatpak host overrides, AppArmor unconfined, ClamAV/AIDE
# ---------------------------------------------------------------------
ext5_apps_services_deep() {
  echo -e "\n${CPX_CYAN}--- CPX5: Memcached/ES/Grafana/Jenkins, Samba/FTP/CUPS extras, pip/npm, snaps/flatpak, AppArmor unconfined ---${N}"
  local f d h ch line u uid

  # 1) Memcached, Elasticsearch, Grafana, Jenkins hardening.
  f=/etc/memcached.conf
  if [ -f "$f" ] && [ "${REQ_MEMCACHED:-no}" != "yes" ]; then
    if ! grep -Eq '^-l[[:space:]]+127[.]0[.]0[.]1' "$f"; then
      ext_backup "$f"
      if grep -Eq '^-l[[:space:]]+' "$f"; then
        sed -i -E 's/^-l[[:space:]]+.*/-l 127.0.0.1/' "$f"
      else
        ext_append_line "$f" "-l 127.0.0.1"
      fi
      ext_change "memcached5" "$f" "bound Memcached to 127.0.0.1"
      ext_restart_or_restore memcached "$f" || true
    fi
  fi
  f=/etc/elasticsearch/elasticsearch.yml
  if [ -f "$f" ] && [ "${REQ_ELASTIC:-no}" != "yes" ]; then
    if grep -Eq '^[[:space:]]*network[.]host:[[:space:]]*(0[.]0[.]0[.]0|"?::"?)' "$f"; then
      ext_backup "$f"
      sed -i -E 's/^([[:space:]]*network[.]host:)[[:space:]]*.*/\1 127.0.0.1/' "$f"
      ext_change "elastic5" "$f" "bound Elasticsearch to 127.0.0.1"
    fi
    grep -Eq '^[[:space:]]*xpack[.]security[.]enabled:[[:space:]]*true' "$f" || ext_todo "elastic5" "Elasticsearch xpack.security.enabled not confirmed true in $f"
  fi
  f=/etc/grafana/grafana.ini
  if [ -f "$f" ]; then
    ext_ini_set "$f" users allow_sign_up false grafana5 || true
    ext_ini_set "$f" auth.anonymous enabled false grafana5 || true
  fi
  if [ -f /var/lib/jenkins/config.xml ] && grep -q '<useSecurity>false</useSecurity>' /var/lib/jenkins/config.xml; then
    ext_todo "jenkins5" "CRITICAL: Jenkins has <useSecurity>false</useSecurity> (unauthenticated RCE!)"
  fi

  # 2) Samba client/server protocol extras + vsftpd extra flags + /etc/ftpusers system accounts.
  f=/etc/samba/smb.conf
  if [ -f "$f" ]; then
    ch=0
    ext_ini_set "$f" global "client min protocol" SMB2 samba5 && ch=1 || true
    ext_ini_set "$f" global "client signing" mandatory samba5 && ch=1 || true
    ext_ini_set "$f" global "deadtime" 15 samba5 && ch=1 || true
    if [ "$ch" -eq 1 ]; then
      if ! command -v testparm >/dev/null 2>&1 || testparm -s "$f" >/dev/null 2>&1; then
        ext_restart_or_restore smbd "$f" || true
      else
        ext_todo "samba5" "testparm rejected $f after CPX5 changes; review before restarting smbd"
      fi
    fi
  fi
  f=/etc/vsftpd.conf
  if [ -f "$f" ] && [ "${TRAINING_ROUND2:-no}" != "yes" ]; then
    ch=0
    ext_kv "$f" connect_from_port_20 YES "=" ftp5 && ch=1 || true
    ext_kv "$f" log_ftp_protocol YES "=" ftp5 && ch=1 || true
    ext_kv "$f" dual_log_enable YES "=" ftp5 && ch=1 || true
    ext_kv "$f" pam_service_name vsftpd "=" ftp5 && ch=1 || true
    [ "$ch" -eq 1 ] && ext_restart_or_restore vsftpd "$f" || true
  fi
  if [ -f /etc/ftpusers ]; then
    local added_ftp=0 backed_ftp=0
    while IFS=: read -r u _ uid _ <&3; do
      [[ "$uid" =~ ^[0-9]+$ ]] && [ "$uid" -lt 1000 ] || continue
      [ "$u" = "ftp" ] && continue
      if ! grep -qxF "$u" /etc/ftpusers; then
        if [ "$backed_ftp" -eq 0 ]; then ext_backup /etc/ftpusers; backed_ftp=1; fi
        printf '%s\n' "$u" >> /etc/ftpusers
        added_ftp=$((added_ftp + 1))
      fi
    done 3< /etc/passwd
    [ "$added_ftp" -gt 0 ] && ext_change "ftp5" "/etc/ftpusers" "blocked $added_ftp system account(s) (UID<1000) from FTP login"
  fi
  if [ -f /etc/cups/cupsd.conf ] && [ "${REQ_PRINTING:-no}" != "yes" ]; then
    ext_kv /etc/cups/cupsd.conf WebInterface No " " cups5 || true
  fi

  # 3) Global pip / npm offensive package audit (report-only).
  local bad_py='^(impacket|pwntools|pypykatz|lsassy|certipy|bloodhound|crackmapexec|netexec|responder|sqlmap|frida|scapy)$'
  if command -v pip3 >/dev/null 2>&1; then
    line=$(pip3 list --format=freeze 2>/dev/null | cut -d= -f1 | grep -iE "$bad_py" | tr '\n' ' ')
    for u in $line; do
      ext_tool_required "$u" && continue
      if ext_may_destroy && { pip3 uninstall -y "$u" >/dev/null 2>&1 || pip3 uninstall -y --break-system-packages "$u" >/dev/null 2>&1; } && ! pip3 show "$u" >/dev/null 2>&1; then
        ext_change "packages5" "pip:$u" "uninstalled" "attack tool"
      else
        ext_todo "packages5" "Attack tool installed with pip: $u - remove it: sudo pip3 uninstall $u"
      fi
    done
  fi
  if command -v npm >/dev/null 2>&1; then
    line=$(npm list -g --depth=0 2>/dev/null | grep -iE '(ngrok|localtunnel|http-server|serve|wetty|gotty|chisel)' | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "packages5" "Risky global npm package(s) installed: ${line:0:200}"
  fi

  # 4) Classic snaps & Flatpak dangerous overrides.
  if command -v snap >/dev/null 2>&1; then
    line=$(snap list 2>/dev/null | awk 'NR>1 && $NF ~ /classic/ {print $1}' | tr '\n' ' ')
    [ -n "$line" ] && ext_note "snap5" "Snaps without a sandbox (classic): $line"
  fi
  while IFS= read -r h <&4; do
    d="$h/.local/share/flatpak/overrides"
    [ -d "$d" ] || continue
    line=$(grep -RniE '(filesystems=host|filesystems=/|system-bus)' "$d" 2>/dev/null | head -n 5 | tr '\n' ' ')
    [ -n "$line" ] && ext_todo "flatpak5" "Permissive Flatpak override(s) in $d: ${line:0:220}"
  done 4< <(ext_homes)

  # 5) AppArmor unconfined network-facing daemons report + ClamAV / AIDE status.
  if command -v aa-unconfined >/dev/null 2>&1 && systemctl is-active --quiet apparmor 2>/dev/null; then
    line=$(aa-unconfined 2>/dev/null | grep 'not confined' | grep -vE '(systemd-|NetworkManager|wpa_supplicant|avahi|dhclient|sshd)' | head -n 10 | tr '\n' ' ')
    [ -n "$line" ] && ext_note "apparmor5" "Network services without an AppArmor profile: ${line:0:260}"
  fi
  if command -v aide >/dev/null 2>&1 && [ ! -f /var/lib/aide/aide.db ]; then
    ext_note "integrity5" "AIDE has no database yet (sudo aideinit creates it)"
  fi


  # 6) Check /etc/grub.d permissions & stray forwarding sockets in /tmp /run/user.
  mkdir -p /var/log/cp-ext 2>/dev/null || true
  {
    echo "=== CPX5 Supplemental Surface Report ($(date '+%F %T')) ==="
    echo "--- Suspicious /tmp & /run/user Sockets ---"
    find /tmp /var/tmp /run/user -maxdepth 3 -type s 2>/dev/null | head -n 40 || true
    echo "--- Active SSH/GPG Agents & Dev Servers ---"
    ps -ef 2>/dev/null | grep -iE '(ssh-agent|gpg-agent|socat|http\.server|jupyter|code-server|flask|uvicorn|x2go|x0vnc)' | grep -v grep | head -n 20 || true
    echo "--- /etc/subuid & /etc/subgid ---"
    cat /etc/subuid /etc/subgid 2>/dev/null | head -n 30 || true
  } > "$CPX5_REPORT" 2>/dev/null || true
  chmod 600 "$CPX5_REPORT" 2>/dev/null || true
  log "[CPX5] supplemental surface report written to $CPX5_REPORT"
  return 0
}

# ---------------------------------------------------------------------
# CPX5 Entry Points
# ---------------------------------------------------------------------
sec_ext5_aggressive() {
  local step
  [ "${SELF_TEST:-no}" = "yes" ] && return 0
  [ "${AUDIT_ONLY:-no}" = "yes" ] && return 0
  if [ "${CPX_RAN:-no}" != "yes" ] && [ "${CPX2_RAN:-no}" != "yes" ] && [ "${CPX3_RAN:-no}" != "yes" ] && [ "${CPX4_RAN:-no}" != "yes" ]; then
    ask "Run Extension Pack v5 (CPX5: sudo subtle bypasses, L2 sysctl, env hijacks, PATH audit, Memcached/ES/Grafana/Jenkins, pip/npm, AppArmor unconfined)?" "Y" || return 0
    ext_init
  fi
  echo -e "\n${Y}=== Extension Pack v5 (CPX5): strict L2 & app-layer hardening ===${N}"
  for step in ext5_auth_sudo_ssh_deep ext5_kernel_env_fw_deep ext5_apps_services_deep; do
    declare -F "$step" >/dev/null 2>&1 || continue
    "$step" || ext_fail "$step" "CPX5 step reported an error"
  done
  CPX5_RAN="yes"
  log "[CPX5] completed (cumulative ledger: $CPX_CHANGES changes, $CPX_TODOS todos, $CPX_FAILS failures)"
  return 0
}

sec_ext5_health() {
  local prev_p="${CPX_HC_PASS:-0}" prev_f="${CPX_HC_FAIL:-0}" p5 f5
  [ "${CPX5_RAN:-no}" = "yes" ] || return 0
  echo -e "\n${CPX_CYAN}=== Extension Pack v5 (CPX5) read-back verification ===${N}"
  if [ -e /proc/sys/net/ipv4/conf/all/drop_gratuitous_arp ]; then
    if [ "$(sysctl -n net.ipv4.conf.all.drop_gratuitous_arp 2>/dev/null)" = "1" ]; then
      ext_hc "CPX5 sysctl drop_gratuitous_arp = 1" PASS
    else
      ext_hc "CPX5 sysctl drop_gratuitous_arp = 1" FAIL "not 1"
    fi
  fi
  if [ -f /etc/cron.allow ]; then
    if [ ! -e /etc/cron.deny ]; then ext_hc "CPX5 /etc/cron.deny absent when cron.allow exists" PASS
    else ext_hc "CPX5 /etc/cron.deny absent when cron.allow exists" FAIL "cron.deny present"; fi
  fi
  if [ -f /etc/hosts ]; then
    if grep -Eq '^[[:space:]]*127[.]0[.]0[.]1[[:space:]].*\blocalhost\b' /etc/hosts; then ext_hc "CPX5 /etc/hosts contains 127.0.0.1 localhost" PASS
    else ext_hc "CPX5 /etc/hosts contains 127.0.0.1 localhost" FAIL "missing"; fi
  fi
  if [ -s "$CPX5_REPORT" ]; then ext_hc "CPX5 supplemental surface report written" PASS "$CPX5_REPORT"
  else ext_hc "CPX5 supplemental surface report written" FAIL "missing"; fi
  p5=$((CPX_HC_PASS - prev_p))
  f5=$((CPX_HC_FAIL - prev_f))
  echo "  CPX5 Verification: $p5 passed, $f5 failed  (report: $CPX5_REPORT)"
  log "[CPX5] verification: $p5 passed, $f5 failed"
  return 0
}
# ===================== END OF EXTENSION PACK V5 (CPX5) =====================

# ---------------------------------------------------------------------
# EXECUTE MODULES (core modules + Extension Pack)
# ---------------------------------------------------------------------
sec_ext_early
sec_readme_misc
sec_users
sec_passwords
sec_pam
sec_sudoers
sec_sysctl
sec_perms
sec_ssh
sec_remove
sec_backdoor
sec_files
sec_network
sec_desktop
sec_scanner
sec_services
sec_deep_audit
sec_browser
sec_defenses
sec_ext_pre
sec_ext_aggressive
sec_ext2_aggressive
sec_ext3_aggressive
sec_ext4_aggressive
sec_ext5_aggressive
sec_ext6_aggressive
sec_ext7_aggressive
sec_upgrade
sec_guide_108_audit
sec_training_round2_exact
sec_final_sweep
ext_backup_sweep
sec_health
sec_known_points
sec_verify
sec_ext_health
sec_ext2_health
sec_ext3_health
sec_ext4_health
sec_ext5_health
sec_ext6_health
sec_ext7_health
ext_start_background_upgrade

echo -e "\n${G}====================================================${N}"
echo -e "${G}   Hardening run completed. Review WARN/FAIL items.          ${N}"
echo -e "${G}====================================================${N}"
echo "Summary written to: $SUMMARY"
echo "Log file written to: $LOG"
echo "Manual-review findings: $FINDINGS"
echo "Read-only pre-change baseline: $BASELINE"
echo "TR2 answer-key report: $TR2_REPORT"
echo "0-108 guide audit report: $GUIDE_REPORT"
echo "README wizard report: $README_REPORT"
echo "Score-gap report: $SCORE_GAP_REPORT"
echo "Change log: $CHANGELOG"
echo "Extension changes: /var/log/cp-ext/changes.tsv"
echo "Extension manual checklist: /var/log/cp-ext/manual-checklist.txt   <- review this next"
echo "Extension verification: /var/log/cp-ext/health.txt"
[ -s /root/cp-ext-generated-passwords.txt ] && echo "Generated passwords: /root/cp-ext-generated-passwords.txt (root only)"
if [ "${CPX_BG_UPGRADE:-no}" = "yes" ]; then
  echo "Background updates  : /var/log/cp-apt-upgrade.log (check for CP_UPGRADE_DONE or CP_UPGRADE_FAILED)"
fi


