"""
Auto-detect and collect domains & upstream mappings from:
  - Safeline WAF (LXC: /data/safeline/resources/nginx/sites-enabled/IF_backend_*)
  - Nginx Proxy Manager / NPM (LXC: /data/nginx/proxy_host/*.conf)
  - aaPanel (LXC & QEMU: /www/server/panel/vhost/nginx, /www/server/panel/vhost/apache, /www/server/nginx/conf/vhost)
  - Standard Nginx / Apache (LXC & QEMU: /etc/nginx/sites-enabled, /etc/nginx/conf.d, /etc/apache2/sites-enabled, /etc/httpd/conf.d)

For Proxmox LXC containers, scanning runs directly via hypervisor SSH (`pct exec`),
reusing one SSH connection per Proxmox host — no guest SSH credentials, Safeline API tokens,
or NPM login passwords required.
"""
import base64
import os
import re
import sqlite3
import yaml
import paramiko

# Standard Nginx & aaPanel Nginx config paths
NGINX_SEARCH_PATHS = [
    "/etc/nginx/sites-enabled",
    "/etc/nginx/conf.d",
]

AAPANEL_NGINX_PATHS = [
    "/www/server/panel/vhost/nginx",
    "/www/server/nginx/conf/vhost",
]

AAPANEL_APACHE_PATHS = [
    "/www/server/panel/vhost/apache",
]

APACHE_SEARCH_PATHS = [
    "/etc/apache2/sites-enabled",
    "/etc/httpd/conf.d",
]

SEARCH_PATHS = NGINX_SEARCH_PATHS + AAPANEL_NGINX_PATHS

GREP_CMD = (
    "grep -rhoP --exclude='*bak*' --exclude='*.old' --exclude='*.disabled' --exclude='*~' --exclude='*.save' '(?<=server_name\\s)[^;]+' "
    + " ".join(SEARCH_PATHS)
    + " 2>/dev/null"
)

IGNORE_TOKENS = {
    "_",
    "localhost",
    "127.0.0.1",
    "default_server",
    "none",
    "localhost-nginx-proxy-manager",
    "nginxproxymanager",
    "phpmyadmin",
    "bt.default.com",
    "example.com",
    "example.org",
    "example.net",
    "*.example.com",
    "$host",
    "$server_name",
}

PANEL_DISPLAY_NAMES = {
    "aapanel": "aaPanel",
    "1panel": "1Panel",
    "hestiacp": "HestiaCP",
    "cyberpanel": "CyberPanel",
    "cloudpanel": "CloudPanel",
    "cpanel": "cPanel / WHM",
    "directadmin": "DirectAdmin",
    "plesk": "Plesk",
    "webmin": "Webmin",
    "fastpanel": "FastPanel",
    "ispconfig": "ISPConfig",
}

PANEL_DETECT_SCRIPT = r'''
# 5. Hosting Control Panels (aaPanel, 1Panel, HestiaCP, CyberPanel, CloudPanel, cPanel, DirectAdmin, Plesk, Webmin, FastPanel, ISPConfig)
# Emit: PANEL|<panel_type>|<scheme>|<port>|<path>|<bound_domain>
if [ -d /www/server/panel ]; then
  p_port=$(tr -d ' \t\r\n' < /www/server/panel/data/port.pl 2>/dev/null)
  [ -z "$p_port" ] && p_port="7800"
  p_path=$(tr -d ' \t\r\n' < /www/server/panel/data/admin_path.pl 2>/dev/null)
  p_ssl=$(tr -d ' \t\r\n' < /www/server/panel/data/ssl.pl 2>/dev/null | tr 'A-Z' 'a-z')
  if [ "$p_ssl" = "true" ] || [ "$p_ssl" = "1" ] || [ "$p_ssl" = "on" ]; then
    p_scheme="https"
  else
    p_scheme="http"
  fi
  p_dom=$(tr -d ' \t\r\n' < /www/server/panel/data/domain.conf 2>/dev/null)
  printf 'PANEL|aapanel|%s|%s|%s|%s\n' "$p_scheme" "$p_port" "$p_path" "$p_dom"
fi

if command -v 1pctl >/dev/null 2>&1 || [ -f /opt/1panel/db/core.db ] || [ -f /opt/1panel/db/1Panel.db ] || [ -d /opt/1panel ]; then
  p_port="" ; p_path="" ; p_scheme="http" ; p_dom=""
  if command -v 1pctl >/dev/null 2>&1; then
    info=$(1pctl user-info 2>/dev/null)
    p_url=$(printf '%s\n' "$info" | grep -oE 'https?://[^[:space:]]+' | head -n1)
    if [ -n "$p_url" ]; then
      p_scheme=$(printf '%s' "$p_url" | sed -E 's#^(https?)://.*#\1#')
      rest="${p_url#*://}"
      hostport="${rest%%/*}"
      if [ "$hostport" != "$rest" ]; then
        p_path="/${rest#*/}"
      fi
      case "$hostport" in
        *:*) p_port="${hostport##*:}" ; host_only="${hostport%:*}" ;;
        *)   p_port="" ; host_only="$hostport" ;;
      esac
      if ! printf '%s' "$host_only" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
        p_dom="$host_only"
      fi
    fi
    if [ -z "$p_port" ] && [ -z "$p_url" ]; then
      p_port=$(printf '%s\n' "$info" | grep -iE 'port|端口' | grep -oE '[0-9]{2,5}' | head -n1)
      p_path=$(printf '%s\n' "$info" | grep -iE 'entrance|安全入口' | sed -E 's/^[^:：]+[:：][[:space:]]*//' | tr -d ' \t\r\n')
      if printf '%s\n' "$info" | grep -iqE 'https://|ssl.*enable|protocol.*https'; then
        p_scheme="https"
      fi
    fi
  fi
  for dbfile in /opt/1panel/db/core.db /opt/1panel/db/1Panel.db; do
    if [ -z "$p_port" ] && [ -f "$dbfile" ] && command -v sqlite3 >/dev/null 2>&1; then
      p_port=$(sqlite3 "$dbfile" "SELECT value FROM settings WHERE key='ServerPort';" 2>/dev/null | tr -d ' \t\r\n')
      p_path=$(sqlite3 "$dbfile" "SELECT value FROM settings WHERE key='SecurityEntrance';" 2>/dev/null | tr -d ' \t\r\n')
      p_ssl=$(sqlite3 "$dbfile" "SELECT value FROM settings WHERE key='SSL';" 2>/dev/null | tr -d ' \t\r\n' | tr 'A-Z' 'a-z')
      if [ "$p_ssl" = "enable" ] || [ "$p_ssl" = "true" ] || [ "$p_ssl" = "1" ]; then
        p_scheme="https"
      fi
      p_dom=$(sqlite3 "$dbfile" "SELECT value FROM settings WHERE key='BindDomain';" 2>/dev/null | tr -d ' \t\r\n')
    fi
  done
  if [ -n "$p_port" ] || [ -n "$p_path" ] || [ -n "$p_dom" ]; then
    printf 'PANEL|1panel|%s|%s|%s|%s\n' "$p_scheme" "$p_port" "$p_path" "$p_dom"
  fi
fi

if [ -d /usr/local/hestia ]; then
  p_port=$(grep -oP 'listen\s+(?:[0-9.]+:)?\K[0-9]+' /usr/local/hestia/nginx/conf/nginx.conf 2>/dev/null | head -n1)
  [ -z "$p_port" ] && p_port="8083"
  printf 'PANEL|hestiacp|https|%s||\n' "$p_port"
fi

if [ -d /usr/local/CyberCP ] || [ -d /usr/local/lscp ]; then
  p_port=$(grep -oE ':[0-9]+' /usr/local/lscp/conf/bind.conf 2>/dev/null | tr -d ':' | head -n1)
  [ -z "$p_port" ] && p_port="8090"
  printf 'PANEL|cyberpanel|https|%s||\n' "$p_port"
fi

if [ -d /home/clp ]; then
  p_port=$(grep -oP 'listen\s+(?:[0-9.]+:)?\K[0-9]+' /etc/nginx/sites-enabled/cloudpanel.conf 2>/dev/null | head -n1)
  [ -z "$p_port" ] && p_port="8443"
  printf 'PANEL|cloudpanel|https|%s||\n' "$p_port"
fi

if [ -d /usr/local/cpanel ]; then
  printf 'PANEL|cpanel|https|2087||\n'
fi

if [ -d /usr/local/directadmin ]; then
  p_port=$(grep -oP '^port=\K[0-9]+' /usr/local/directadmin/conf/directadmin.conf 2>/dev/null | head -n1)
  [ -z "$p_port" ] && p_port="2222"
  p_ssl=$(grep -oP '^ssl=\K[0-9]+' /usr/local/directadmin/conf/directadmin.conf 2>/dev/null | head -n1)
  p_scheme="https"
  [ "$p_ssl" = "0" ] && p_scheme="http"
  printf 'PANEL|directadmin|%s|%s||\n' "$p_scheme" "$p_port"
fi

if [ -d /usr/local/psa ]; then
  printf 'PANEL|plesk|https|8443||\n'
fi

if [ -f /etc/webmin/miniserv.conf ]; then
  p_port=$(grep -oP '^port=\K[0-9]+' /etc/webmin/miniserv.conf 2>/dev/null | head -n1)
  [ -z "$p_port" ] && p_port="10000"
  p_ssl=$(grep -oP '^ssl=\K[0-9]+' /etc/webmin/miniserv.conf 2>/dev/null | head -n1)
  p_scheme="https"
  [ "$p_ssl" = "0" ] && p_scheme="http"
  printf 'PANEL|webmin|%s|%s||\n' "$p_scheme" "$p_port"
fi

if [ -d /usr/local/fastpanel2 ]; then
  printf 'PANEL|fastpanel|https|8888||\n'
fi

if [ -d /usr/local/ispconfig ]; then
  printf 'PANEL|ispconfig|https|8080||\n'
fi
'''

# Compact bash script run inside each LXC via `pct exec <vmid> -- bash -lc ...`
# Emits structured lines:
#   SAFELINE|<domain>|<upstream_ip>|<upstream_port>
#   NPM|<domain>|<upstream_ip>|<upstream_port>
#   AAPANEL|<domain>||
#   WEB|<domain>||
#   PANEL|<panel_type>|<scheme>|<port>|<path>|<bound_domain>
LXC_DISCOVER_SCRIPT = r'''
# 1. Safeline WAF
if [ -d /data/safeline/resources/nginx/sites-enabled ]; then
  for f in /data/safeline/resources/nginx/sites-enabled/IF_backend_*; do
    [ -f "$f" ] || continue
    up=$(grep -oE 'server[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?' "$f" | head -n1 | awk '{print $2}')
    up_ip="${up%%:*}"
    up_port="${up#*:}"
    [ "$up_port" = "$up_ip" ] && up_port=""
    grep -oP '(?<=server_name\s)[^;]+' "$f" 2>/dev/null | tr ' \t' '\n' | sort -u | while read -r d; do
      [ -n "$d" ] && printf 'SAFELINE|%s|%s|%s\n' "$d" "$up_ip" "$up_port"
    done
  done
fi

# 2. Nginx Proxy Manager (NPM)
if [ -d /data/nginx/proxy_host ]; then
  for f in /data/nginx/proxy_host/*.conf; do
    [ -f "$f" ] || continue
    up_ip=$(grep -oP 'set\s+\$server\s+"?\K[^";]+' "$f" 2>/dev/null | head -n1)
    up_port=$(grep -oP 'set\s+\$port\s+"?\K[^";]+' "$f" 2>/dev/null | head -n1)
    grep -oP '(?<=server_name\s)[^;]+' "$f" 2>/dev/null | tr ' \t' '\n' | sort -u | while read -r d; do
      [ -n "$d" ] && printf 'NPM|%s|%s|%s\n' "$d" "$up_ip" "$up_port"
    done
  done
fi

# 3. aaPanel (Nginx + Apache)
if [ -d /www/server/panel/vhost/nginx ] || [ -d /www/server/nginx/conf/vhost ]; then
  grep -rhoP --exclude='0.*' --exclude='*bak*' --exclude='*.old' --exclude='*.disabled' --exclude='*~' --exclude='*.save' \
    '(?<=server_name\s)[^;]+' /www/server/panel/vhost/nginx /www/server/nginx/conf/vhost 2>/dev/null \
    | tr ' \t' '\n' | sort -u | while read -r d; do
      [ -n "$d" ] && printf 'AAPANEL|%s||\n' "$d"
    done
fi
if [ -d /www/server/panel/vhost/apache ]; then
  grep -rhoiP --exclude='0.*' --exclude='*bak*' --exclude='*.old' --exclude='*.disabled' --exclude='*~' --exclude='*.save' \
    '(?<=ServerAlias\s)[^\r\n]+' /www/server/panel/vhost/apache 2>/dev/null \
    | tr ' \t' '\n' | sort -u | while read -r d; do
      [ -n "$d" ] && printf 'AAPANEL|%s||\n' "$d"
    done
fi

# 4. 1Panel (OpenResty conf.d & www/sites)
if [ -d /opt/1panel/www/conf.d ] || [ -d /opt/1panel/apps/openresty/openresty/conf/conf.d ] || [ -d /opt/1panel/www/sites ]; then
  for dpath in /opt/1panel/www/conf.d /opt/1panel/apps/openresty/openresty/conf/conf.d; do
    if [ -d "$dpath" ]; then
      grep -rhoP --exclude='0.*' --exclude='*bak*' --exclude='*.old' --exclude='*.disabled' '(?<=server_name\s)[^;]+' "$dpath" 2>/dev/null \
        | tr ' \t' '\n' | sort -u | while read -r d; do
          [ -n "$d" ] && printf 'ONEPANEL|%s||\n' "$d"
        done
    fi
  done
  if [ -d /opt/1panel/www/sites ]; then
    for sdir in /opt/1panel/www/sites/*; do
      [ -d "$sdir" ] || continue
      sname=$(basename "$sdir")
      case "$sname" in
        *.old|*.bak|*.disabled|*~|default|localhost) continue ;;
      esac
      printf 'ONEPANEL|%s||\n' "$sname"
    done
  fi
fi

# 5. CyberPanel (OpenLiteSpeed vhosts)
if [ -d /usr/local/lsws/conf/vhosts ]; then
  for vdir in /usr/local/lsws/conf/vhosts/*; do
    [ -d "$vdir" ] || continue
    vname=$(basename "$vdir")
    case "$vname" in
      Example|example|*-suspended|*.old|*.bak|localhost) continue ;;
    esac
    printf 'CYBERPANEL|%s||\n' "$vname"
  done
fi

# 6. Standard Nginx / Apache
if [ -d /etc/nginx/sites-enabled ] || [ -d /etc/nginx/conf.d ]; then
  grep -rhoP --exclude='*bak*' --exclude='*.old' --exclude='*.disabled' --exclude='*~' --exclude='*.save' \
    '(?<=server_name\s)[^;]+' /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null \
    | tr ' \t' '\n' | sort -u | while read -r d; do
      [ -n "$d" ] && printf 'WEB|%s||\n' "$d"
    done
fi
if [ -d /etc/apache2/sites-enabled ] || [ -d /etc/httpd/conf.d ]; then
  grep -rhoiP --exclude='*bak*' --exclude='*.old' --exclude='*.disabled' --exclude='*~' --exclude='*.save' \
    '(?<=(ServerName|ServerAlias)\s)[^\r\n]+' /etc/apache2/sites-enabled /etc/httpd/conf.d 2>/dev/null \
    | tr ' \t' '\n' | sort -u | while read -r d; do
      [ -n "$d" ] && printf 'WEB|%s||\n' "$d"
    done
fi
''' + PANEL_DETECT_SCRIPT


def get_ssh_passphrase():
    pw = os.environ.get("SSH_KEY_PASSPHRASE")
    if pw:
        return pw
    pw_file = os.environ.get("SSH_KEY_PASSPHRASE_FILE")
    if pw_file and os.path.exists(pw_file):
        with open(pw_file, "r", encoding="utf-8") as f:
            return f.read().strip()
    try:
        import inventory_store
        stored_pw = (inventory_store.get_ssh_default() or {}).get("passphrase")
        if stored_pw:
            return stored_pw
    except Exception:
        pass
    return None


def is_valid_domain(token):
    if not token:
        return False
    t = token.strip().strip(";").strip('"').strip("'").lower()
    if not t or t in IGNORE_TOKENS:
        return False
    if t.startswith(("~", "$", "#", "/", "http://", "https://")):
        return False
    if "." not in t:
        return False
    # Ignore pure IPv4 addresses or internal aaPanel prefixes
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", t):
        return False
    if re.match(r"^(ssl|80|443)\.", t):
        return False
    return True


def connect_ssh(host, port, username, key_path, timeout=8):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs = dict(
        port=int(port or 22),
        username=username or "root",
        key_filename=key_path,
        timeout=timeout,
    )
    passphrase = get_ssh_passphrase()
    if passphrase:
        connect_kwargs["passphrase"] = passphrase
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
    client.connect(host, **connect_kwargs)
    return client


def scan_vm(ip, ssh_cfg):
    key_path = ssh_cfg.get("key_path", "")
    if not key_path or not os.path.exists(key_path):
        return None, []
    try:
        client = connect_ssh(
            ip,
            ssh_cfg.get("port", 22),
            ssh_cfg.get("user", "root"),
            key_path,
            timeout=ssh_cfg.get("timeout", 8),
        )
        stdin, stdout, stderr = client.exec_command(GREP_CMD, timeout=ssh_cfg.get("timeout", 8))
        output = stdout.read().decode(errors="ignore")
        panel_cmd = f"sh -c 'echo {_PANEL_SCRIPT_B64} | base64 -d | bash'"
        _, p_stdout, _ = client.exec_command(panel_cmd, timeout=ssh_cfg.get("timeout", 8))
        panel_out = p_stdout.read().decode(errors="ignore")
        client.close()
    except Exception as e:
        print(f"  [SSH FAILED] {ip}: {e}")
        return None, []

    domains = set()
    for line in output.splitlines():
        for token in line.split():
            token = token.strip().rstrip(";")
            if is_valid_domain(token):
                domains.add(token.lower())
    _, panels = parse_lxc_output(panel_out)
    return domains, panels


def _normalize_panel_path(raw_path):
    p = (raw_path or "").strip()
    if not p or p == "/":
        return ""
    if not p.startswith("/"):
        p = "/" + p
    return p


def parse_lxc_output(output):
    """Parse structured output from LXC_DISCOVER_SCRIPT into:
      - records: deduplicated set of (source_type, domain, upstream_ip, upstream_port)
      - panels: list of dicts {panel_type, panel_name, scheme, port, path, custom_url}
    """
    type_map = {
        "SAFELINE": "safeline",
        "NPM": "npm",
        "AAPANEL": "aapanel",
        "ONEPANEL": "1panel",
        "CYBERPANEL": "cyberpanel",
        "WEB": "nginx_or_aapanel",
    }
    records = set()
    panels_by_type = {}
    for line in output.splitlines():
        if "|" not in line:
            continue
        parts = line.strip().split("|")
        if len(parts) < 2:
            continue
        tag = parts[0].strip().upper()
        if tag == "PANEL":
            ptype = parts[1].strip().lower()
            if ptype not in PANEL_DISPLAY_NAMES:
                continue
            scheme = (parts[2].strip().lower() if len(parts) > 2 else "") or "https"
            if scheme not in ("http", "https"):
                scheme = "https"
            port = (parts[3].strip() if len(parts) > 3 else "")
            if port and not port.isdigit():
                port = ""
            path = _normalize_panel_path(parts[4] if len(parts) > 4 else "")
            bound_dom = (parts[5].strip() if len(parts) > 5 else "")
            custom_url = None
            if bound_dom and is_valid_domain(bound_dom):
                port_part = f":{port}" if port else ""
                custom_url = f"{scheme}://{bound_dom}{port_part}{path}"
            panels_by_type[ptype] = {
                "panel_type": ptype,
                "panel_name": PANEL_DISPLAY_NAMES[ptype],
                "scheme": scheme,
                "port": port,
                "path": path,
                "custom_url": custom_url,
            }
            continue
        if tag not in type_map:
            continue
        domain = parts[1].strip().strip(";").lower()
        if not is_valid_domain(domain):
            continue
        up_ip = parts[2].strip() if len(parts) > 2 and parts[2].strip() else None
        up_port = parts[3].strip() if len(parts) > 3 and parts[3].strip() else None
        records.add((type_map[tag], domain, up_ip, up_port))
    return records, list(panels_by_type.values())


_LXC_SCRIPT_B64 = base64.b64encode(LXC_DISCOVER_SCRIPT.encode("utf-8")).decode("ascii")
_PANEL_SCRIPT_B64 = base64.b64encode(PANEL_DETECT_SCRIPT.encode("utf-8")).decode("ascii")


def scan_lxc_with_client(client, vmid):
    """Run auto-discovery inside an LXC using an existing Proxmox host SSH connection."""
    cmd = f"pct exec {vmid} -- sh -c 'echo {_LXC_SCRIPT_B64} | base64 -d | bash'"
    try:
        stdin, stdout, stderr = client.exec_command(cmd, timeout=15)
        output = stdout.read().decode(errors="ignore")
        return parse_lxc_output(output)
    except Exception:
        return set(), []


def _ensure_vm_panels_table(cur):
    cur.execute("""
        CREATE TABLE IF NOT EXISTS vm_panels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            proxmox_host TEXT DEFAULT '',
            vmid INTEGER DEFAULT 0,
            found_on_ip TEXT NOT NULL,
            panel_type TEXT NOT NULL,
            panel_name TEXT NOT NULL,
            scheme TEXT DEFAULT 'https',
            port TEXT DEFAULT '',
            path TEXT DEFAULT '',
            custom_url TEXT,
            detected_by TEXT DEFAULT 'auto',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(proxmox_host, vmid, found_on_ip, panel_type)
        )
    """)


def _upsert_vm_panels(cur, proxmox_host, vmid, found_on_ip, panels):
    for p in panels:
        cur.execute(
            """INSERT INTO vm_panels
                 (proxmox_host, vmid, found_on_ip, panel_type, panel_name, scheme, port, path, custom_url, detected_by, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'auto', CURRENT_TIMESTAMP)
               ON CONFLICT(proxmox_host, vmid, found_on_ip, panel_type) DO UPDATE SET
                 panel_name = excluded.panel_name,
                 scheme = excluded.scheme,
                 port = excluded.port,
                 path = excluded.path,
                 custom_url = excluded.custom_url,
                 detected_by = 'auto',
                 updated_at = CURRENT_TIMESTAMP""",
            (
                proxmox_host or "",
                int(vmid or 0),
                found_on_ip,
                p["panel_type"],
                p["panel_name"],
                p["scheme"],
                p["port"],
                p["path"],
                p["custom_url"],
            ),
        )


def collect(config, db_path, skip_qemu_ssh=False):
    conn = sqlite3.connect(db_path, timeout=30.0)
    cur = conn.cursor()
    _ensure_vm_panels_table(cur)

    # Map Proxmox host configs by host name
    import inventory_store
    proxmox_hosts = inventory_store.get_proxmox_hosts() or config.get("proxmox_hosts", [])
    host_map = {h["name"]: h for h in proxmox_hosts}

    # 1. Scan all running LXC containers grouped by Proxmox host (1 SSH connection per PVE)
    cur.execute(
        "SELECT proxmox_host, vmid, name, local_ip, public_ip FROM proxmox_vms WHERE vm_type='lxc' AND status='running' ORDER BY proxmox_host, vmid"
    )
    lxcs = cur.fetchall()
    print(f"[domains] Auto-scanning {len(lxcs)} running LXC containers (Safeline / NPM / Panels / Web) via pct exec ...")

    by_host = {}
    for row in lxcs:
        by_host.setdefault(row[0], []).append(row)

    scanned_ips = set()
    counts = {"safeline": 0, "npm": 0, "aapanel": 0, "nginx_or_aapanel": 0}
    detected_services = {"safeline": set(), "npm": set(), "aapanel": set()}
    detected_panels_count = 0

    for pve_host, host_lxcs in by_host.items():
        h_cfg = host_map.get(pve_host)
        if not h_cfg:
            continue
        try:
            client = connect_ssh(
                h_cfg["ssh_host"],
                h_cfg.get("ssh_port", 22),
                h_cfg.get("ssh_user", "root"),
                h_cfg["ssh_key_path"],
                timeout=10,
            )
        except Exception as e:
            print(f"  [PVE SSH FAILED] {pve_host} ({h_cfg['ssh_host']}): {e}")
            continue

        try:
            for _, vmid, name, local_ip, public_ip in host_lxcs:
                found_ip = local_ip or public_ip
                if not found_ip:
                    continue
                records, panels = scan_lxc_with_client(client, vmid)
                scanned_ips.add(found_ip)

                # Refresh auto-detected web/panel domains & panels for this LXC only after successful SSH
                cur.execute(
                    "DELETE FROM domain_map WHERE source_type IN ('nginx_or_aapanel', 'aapanel', '1panel', 'cyberpanel') AND found_on_ip = ?",
                    (found_ip,),
                )
                cur.execute(
                    "DELETE FROM vm_panels WHERE detected_by = 'auto' AND proxmox_host = ? AND vmid = ?",
                    (pve_host, int(vmid or 0)),
                )

                if not records and not panels:
                    continue

                if panels:
                    _upsert_vm_panels(cur, pve_host, vmid, found_ip, panels)
                    detected_panels_count += len(panels)

                # Refresh safeline/npm records for this specific auto-detected LXC IP
                found_types = {r[0] for r in records}
                for stype in ("safeline", "npm"):
                    if stype in found_types:
                        cur.execute(
                            "DELETE FROM domain_map WHERE source_type = ? AND found_on_ip = ?",
                            (stype, found_ip),
                        )
                        detected_services[stype].add(f"{name} ({found_ip})")
                if "aapanel" in found_types:
                    detected_services["aapanel"].add(f"{name} ({found_ip})")

                for stype, domain, up_ip, up_port in records:
                    cur.execute(
                        """INSERT INTO domain_map (domain, source_type, found_on_ip, upstream_ip, upstream_port)
                           VALUES (?, ?, ?, ?, ?)""",
                        (domain, stype, found_ip, up_ip, up_port),
                    )
                    counts[stype] = counts.get(stype, 0) + 1

                summary_parts = [
                    f"{t}:{sum(1 for r in records if r[0] == t)}" for t in sorted(found_types)
                ]
                if panels:
                    summary_parts.append("panels:" + ",".join(
                        f"{p['panel_name']}({p['scheme']}:*:{p['port']}{p['path']})" for p in panels
                    ))
                print(f"  [{pve_host} LXC {vmid} ({name})] {found_ip} -> {', '.join(summary_parts)}")
        finally:
            try:
                client.close()
            except Exception:
                pass

    # 2. For QEMU VMs (optional direct SSH if ssh_default key exists)
    if not skip_qemu_ssh:
        ssh_cfg = inventory_store.get_ssh_default() or config.get("ssh_default") or {}
        if ssh_cfg.get("key_path") and os.path.exists(ssh_cfg["key_path"]):
            cur.execute(
                "SELECT proxmox_host, vmid, local_ip FROM proxmox_vms WHERE vm_type='qemu' AND local_ip IS NOT NULL AND status='running'"
            )
            qemu_rows = [row for row in cur.fetchall() if row[2] not in scanned_ips]
            if qemu_rows:
                print(f"[domains] Scanning {len(qemu_rows)} QEMU VMs via direct SSH ...")
                for q_host, q_vmid, ip in qemu_rows:
                    domains, panels = scan_vm(ip, ssh_cfg)
                    if domains is not None:
                        cur.execute(
                            "DELETE FROM domain_map WHERE source_type IN ('nginx_or_aapanel', 'aapanel') AND found_on_ip = ?",
                            (ip,),
                        )
                        cur.execute(
                            "DELETE FROM vm_panels WHERE detected_by = 'auto' AND found_on_ip = ?",
                            (ip,),
                        )
                    if panels:
                        _upsert_vm_panels(cur, q_host, q_vmid, ip, panels)
                        detected_panels_count += len(panels)
                    if domains:
                        for domain in domains:
                            cur.execute(
                                """INSERT INTO domain_map (domain, source_type, found_on_ip)
                                   VALUES (?, 'nginx_or_aapanel', ?)""",
                                (domain, ip),
                            )
                        print(f"  [QEMU] {ip}: {len(domains)} domains found")
                        counts["nginx_or_aapanel"] += len(domains)
        else:
            print("[domains] Skipping QEMU direct SSH (no valid ssh_default key_path configured).")

    # 3. Insert manual overrides for VMs unreachable via SSH
    overrides = inventory_store.get_manual_overrides() or config.get("manual_overrides", []) or []
    for item in overrides:
        cur.execute(
            """INSERT INTO domain_map (domain, source_type, found_on_ip)
               VALUES (?, ?, ?)""",
            (item["domain"].lower(), item.get("source_type", "manual"), item["found_on_ip"]),
        )

    conn.commit()
    conn.close()
    print(
        f"[domains] Completed. "
        f"Safeline: {counts['safeline']} domains ({len(detected_services['safeline'])} LXC) | "
        f"NPM: {counts['npm']} domains ({len(detected_services['npm'])} LXC) | "
        f"aaPanel: {counts['aapanel']} domains ({len(detected_services['aapanel'])} LXC) | "
        f"Web: {counts['nginx_or_aapanel']} domains | "
        f"Panels detected: {detected_panels_count}."
    )


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Auto-detect and collect Safeline, NPM, aaPanel, and Nginx/Apache domains.")
    parser.add_argument("--lxc-only", action="store_true", help="Only scan Proxmox LXCs via pct exec (skip QEMU direct SSH).")
    args = parser.parse_args()
    with open("config.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    collect(cfg, cfg["database_path"], skip_qemu_ssh=args.lxc_only)
