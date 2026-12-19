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

# Compact bash script run inside each LXC via `pct exec <vmid> -- bash -lc ...`
# Emits structured lines:
#   SAFELINE|<domain>|<upstream_ip>|<upstream_port>
#   NPM|<domain>|<upstream_ip>|<upstream_port>
#   AAPANEL|<domain>||
#   WEB|<domain>||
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

# 4. Standard Nginx / Apache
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
'''


def get_ssh_passphrase():
    pw = os.environ.get("SSH_KEY_PASSPHRASE")
    if pw:
        return pw
    pw_file = os.environ.get("SSH_KEY_PASSPHRASE_FILE")
    if pw_file and os.path.exists(pw_file):
        with open(pw_file, "r", encoding="utf-8") as f:
            return f.read().strip()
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
        return None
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
        client.close()
    except Exception as e:
        print(f"  [SSH FAILED] {ip}: {e}")
        return None

    domains = set()
    for line in output.splitlines():
        for token in line.split():
            token = token.strip().rstrip(";")
            if is_valid_domain(token):
                domains.add(token.lower())
    return domains


def parse_lxc_output(output):
    """Parse structured output from LXC_DISCOVER_SCRIPT into a deduplicated set of tuples:
    (source_type, domain, upstream_ip, upstream_port)"""
    type_map = {
        "SAFELINE": "safeline",
        "NPM": "npm",
        "AAPANEL": "aapanel",
        "WEB": "nginx_or_aapanel",
    }
    records = set()
    for line in output.splitlines():
        if "|" not in line:
            continue
        parts = line.strip().split("|")
        if len(parts) < 2:
            continue
        tag = parts[0].strip().upper()
        if tag not in type_map:
            continue
        domain = parts[1].strip().strip(";").lower()
        if not is_valid_domain(domain):
            continue
        up_ip = parts[2].strip() if len(parts) > 2 and parts[2].strip() else None
        up_port = parts[3].strip() if len(parts) > 3 and parts[3].strip() else None
        records.add((type_map[tag], domain, up_ip, up_port))
    return records


_LXC_SCRIPT_B64 = base64.b64encode(LXC_DISCOVER_SCRIPT.encode("utf-8")).decode("ascii")


def scan_lxc_with_client(client, vmid):
    """Run auto-discovery inside an LXC using an existing Proxmox host SSH connection."""
    cmd = f"pct exec {vmid} -- sh -c 'echo {_LXC_SCRIPT_B64} | base64 -d | bash'"
    try:
        stdin, stdout, stderr = client.exec_command(cmd, timeout=15)
        output = stdout.read().decode(errors="ignore")
        return parse_lxc_output(output)
    except Exception:
        return set()


def collect(config, db_path, skip_qemu_ssh=False):
    conn = sqlite3.connect(db_path, timeout=30.0)
    cur = conn.cursor()

    # Clear old auto-discovered web/aapanel scan results
    cur.execute("DELETE FROM domain_map WHERE source_type IN ('nginx_or_aapanel', 'aapanel')")

    # Map Proxmox host configs by host name
    import inventory_store
    proxmox_hosts = inventory_store.get_proxmox_hosts() or config.get("proxmox_hosts", [])
    host_map = {h["name"]: h for h in proxmox_hosts}

    # 1. Scan all running LXC containers grouped by Proxmox host (1 SSH connection per PVE)
    cur.execute(
        "SELECT proxmox_host, vmid, name, local_ip, public_ip FROM proxmox_vms WHERE vm_type='lxc' AND status='running' ORDER BY proxmox_host, vmid"
    )
    lxcs = cur.fetchall()
    print(f"[domains] Auto-scanning {len(lxcs)} running LXC containers (Safeline / NPM / aaPanel / Web) via pct exec ...")

    by_host = {}
    for row in lxcs:
        by_host.setdefault(row[0], []).append(row)

    scanned_ips = set()
    counts = {"safeline": 0, "npm": 0, "aapanel": 0, "nginx_or_aapanel": 0}
    detected_services = {"safeline": set(), "npm": set(), "aapanel": set()}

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
                records = scan_lxc_with_client(client, vmid)
                if not records:
                    continue

                scanned_ips.add(found_ip)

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

                summary_str = ", ".join(
                    f"{t}:{sum(1 for r in records if r[0] == t)}" for t in sorted(found_types)
                )
                print(f"  [{pve_host} LXC {vmid} ({name})] {found_ip} -> {summary_str}")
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
                "SELECT DISTINCT local_ip FROM proxmox_vms WHERE vm_type='qemu' AND local_ip IS NOT NULL AND status='running'"
            )
            qemu_ips = [row[0] for row in cur.fetchall() if row[0] not in scanned_ips]
            if qemu_ips:
                print(f"[domains] Scanning {len(qemu_ips)} QEMU VMs via direct SSH ...")
                for ip in qemu_ips:
                    domains = scan_vm(ip, ssh_cfg)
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
        f"Web: {counts['nginx_or_aapanel']} domains."
    )


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Auto-detect and collect Safeline, NPM, aaPanel, and Nginx/Apache domains.")
    parser.add_argument("--lxc-only", action="store_true", help="Only scan Proxmox LXCs via pct exec (skip QEMU direct SSH).")
    args = parser.parse_args()
    with open("config.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    collect(cfg, cfg["database_path"], skip_qemu_ssh=args.lxc_only)
