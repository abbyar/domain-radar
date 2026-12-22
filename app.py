"""
Domain Radar Web UI: Type a domain to instantly find:
  - The VM/LXC hosting that domain
  - If fronted by a reverse proxy (Safeline WAF or NPM): the VM/LXC running the proxy
Run: python app.py  (default port 5000)
"""
import os
import re
import sys
import time
import secrets
from datetime import timedelta
from urllib.parse import urlparse, urljoin
import yaml
import sqlite3
import threading
import subprocess
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.yaml")

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
app.config["TEMPLATES_AUTO_RELOAD"] = True

with open(CONFIG_PATH, encoding="utf-8") as f:
    CONFIG = yaml.safe_load(f)
_raw_db_path = CONFIG["database_path"]
DB_PATH = _raw_db_path if os.path.isabs(_raw_db_path) else os.path.join(BASE_DIR, _raw_db_path)


def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    return conn

# Authentication Configuration
AUTH_CONFIG = CONFIG.get("auth", {})
if "DOMAIN_RADAR_AUTH_ENABLED" in os.environ:
    AUTH_ENABLED = os.environ.get("DOMAIN_RADAR_AUTH_ENABLED", "").lower() in ("1", "true", "yes")
else:
    AUTH_ENABLED = bool(AUTH_CONFIG.get("enabled", True))

AUTH_USERNAME = os.environ.get("DOMAIN_RADAR_AUTH_USER") or str(AUTH_CONFIG.get("username", "admin"))
AUTH_PASSWORD = os.environ.get("DOMAIN_RADAR_AUTH_PASS") or str(AUTH_CONFIG.get("password", "adminpassword"))
SESSION_LIFETIME_DAYS = int(AUTH_CONFIG.get("session_lifetime_days", 7))

# Persistent Session Secret Key
session_secret = os.environ.get("DOMAIN_RADAR_SECRET_KEY") or AUTH_CONFIG.get("session_secret")
if not session_secret or session_secret == "domain-radar-secret-change-me":
    secret_file = os.path.join(BASE_DIR, ".session_secret")
    if os.path.exists(secret_file):
        try:
            with open(secret_file, "r") as sf:
                session_secret = sf.read().strip()
        except Exception:
            session_secret = None
    if not session_secret:
        session_secret = secrets.token_hex(32)
        try:
            with open(secret_file, "w") as sf:
                sf.write(session_secret)
        except Exception:
            pass

app.secret_key = session_secret
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.permanent_session_lifetime = timedelta(days=SESSION_LIFETIME_DAYS)


def init_auth_db():
    """Ensure auth_users and vm_panels tables exist and auth_users has a default user."""
    try:
        conn = get_conn()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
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
        conn.commit()
        row = conn.execute("SELECT COUNT(*) FROM auth_users").fetchone()
        if row and row[0] == 0:
            pwd_hash = AUTH_PASSWORD if AUTH_PASSWORD.startswith(("scrypt:", "pbkdf2:", "argon2:")) else generate_password_hash(AUTH_PASSWORD)
            conn.execute("INSERT INTO auth_users (username, password_hash) VALUES (?, ?)", (AUTH_USERNAME, pwd_hash))
            conn.commit()
        conn.close()
    except Exception as e:
        print(f"[WARN] Failed to initialize auth_users table: {e}")

init_auth_db()


def verify_credentials(user_input, pass_input):
    """Safely verify username and password against database auth_users.
    Falls back to config.yaml if user not yet in database."""
    if not user_input or not pass_input:
        return False
    user_input = str(user_input).strip()
    try:
        conn = get_conn()
        row = conn.execute("SELECT password_hash FROM auth_users WHERE username = ?", (user_input,)).fetchone()
        conn.close()
        if row:
            stored_hash = row["password_hash"]
            if stored_hash.startswith(("scrypt:", "pbkdf2:", "argon2:")):
                return check_password_hash(stored_hash, pass_input)
            return secrets.compare_digest(pass_input, stored_hash)
    except Exception:
        pass

    # Fallback to config.yaml / environment variables
    if not secrets.compare_digest(user_input, AUTH_USERNAME.strip()):
        return False
    stored_pw = AUTH_PASSWORD.strip()
    if stored_pw.startswith(("scrypt:", "pbkdf2:", "argon2:")):
        try:
            return check_password_hash(stored_pw, pass_input)
        except Exception:
            return False
    return secrets.compare_digest(pass_input, stored_pw)


def is_safe_url(target):
    """Check if the redirect URL belongs to the same host to prevent open redirect."""
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


@app.before_request
def enforce_authentication():
    """Protect all dashboard routes and APIs if authentication is enabled."""
    if not AUTH_ENABLED:
        return None

    if request.endpoint in ("login", "logout", "static", "favicon"):
        return None

    if session.get("authenticated"):
        return None

    # Unauthenticated API calls return JSON 401
    if request.path.startswith("/api/"):
        return jsonify({
            "status": "error",
            "message": "Authentication required. Please log in.",
            "login_url": "/login"
        }), 401

    # Unauthenticated Web page calls redirect to /login
    target_next = request.full_path if request.query_string else request.path
    return redirect(url_for("login", next=target_next))

# Thread-safe rescan state tracking
rescan_lock = threading.Lock()
rescan_state = {
    "is_running": False,
    "status": "idle",       # "idle", "running", "completed", "error"
    "current_step": "",
    "step_index": 0,
    "total_steps": 9,
    "started_at": 0,
    "duration": 0,
    "error": None,
    "skip_ssh": False,
}

# Thread-safe public health & Cloudflare sync state tracking
health_check_lock = threading.Lock()
health_check_state = {
    "is_running": False,
    "status": "idle",       # "idle", "running", "completed", "error"
    "phase": "",
    "checked": 0,
    "total": 0,
    "started_at": 0,
    "duration": 0,
    "summary": None,
    "error": None,
}


PANEL_FALLBACK_SPECS = [
    ("aapanel", "aaPanel", "https", "7800", ("aapanel",)),
    ("hestiacp", "HestiaCP", "https", "8083", ("hestia",)),
    ("cyberpanel", "CyberPanel", "https", "8090", ("cyberpanel",)),
    ("cloudpanel", "CloudPanel", "https", "8443", ("cloudpanel",)),
    ("cpanel", "cPanel / WHM", "https", "2087", ("cpanel",)),
    ("directadmin", "DirectAdmin", "https", "2222", ("directadmin",)),
    ("plesk", "Plesk", "https", "8443", ("plesk",)),
    ("webmin", "Webmin", "https", "10000", ("webmin", "virtualmin")),
    ("fastpanel", "FastPanel", "https", "8888", ("fastpanel",)),
    ("ispconfig", "ISPConfig", "https", "8080", ("ispconfig",)),
]


def _format_panel_entry(p, local_ip, public_ip, estimated=False):
    scheme = p.get("scheme") if p.get("scheme") in ("http", "https") else "https"
    port = str(p.get("port") or "").strip()
    port_part = f":{port}" if port else ""
    path = str(p.get("path") or "").strip()
    if path and not path.startswith("/"):
        path = "/" + path
    if path == "/":
        path = ""
    local_url = f"{scheme}://{local_ip}{port_part}{path}" if local_ip else None
    public_url = (
        f"{scheme}://{public_ip}{port_part}{path}"
        if public_ip and public_ip != local_ip
        else None
    )
    custom_url = p.get("custom_url") or None
    if custom_url and not str(custom_url).startswith(("http://", "https://")):
        custom_url = None
    return {
        "panel_type": p["panel_type"],
        "panel_name": p["panel_name"],
        "scheme": scheme,
        "port": port,
        "path": path,
        "local_url": local_url,
        "public_url": public_url,
        "custom_url": custom_url,
        "estimated": bool(estimated),
    }


def resolve_vm_panels(vm, fallback_ip, panels_by_vm, panels_by_ip, aapanel_ips):
    """Return list of formatted panel UI links for a VM or IP."""
    local_ip = (vm.get("local_ip") if vm else None) or fallback_ip
    public_ip = vm.get("public_ip") if vm else None
    if local_ip == public_ip and public_ip:
        local_ip = None

    raw_panels = []
    if vm:
        raw_panels = list(panels_by_vm.get((vm.get("proxmox_host") or "", int(vm.get("vmid") or 0)), []))
    if not raw_panels:
        for ip_cand in (local_ip, fallback_ip, public_ip):
            if ip_cand and ip_cand in panels_by_ip:
                raw_panels = list(panels_by_ip[ip_cand])
                break

    if raw_panels:
        return [_format_panel_entry(p, local_ip, public_ip, estimated=False) for p in raw_panels]

    # Smart fallback before first Rescan has populated vm_panels
    vm_name = (vm.get("name") or "").lower() if vm else ""
    ip_candidates = {ip for ip in (local_ip, fallback_ip, public_ip) if ip}
    if ip_candidates & aapanel_ips or "aapanel" in vm_name:
        return [
            _format_panel_entry(
                {"panel_type": "aapanel", "panel_name": "aaPanel", "scheme": "https", "port": "7800", "path": ""},
                local_ip,
                public_ip,
                estimated=True,
            )
        ]

    if vm_name:
        for ptype, pname, scheme, port, keywords in PANEL_FALLBACK_SPECS:
            if ptype == "aapanel":
                continue
            if any(kw in vm_name for kw in keywords):
                return [
                    _format_panel_entry(
                        {"panel_type": ptype, "panel_name": pname, "scheme": scheme, "port": port, "path": ""},
                        local_ip,
                        public_ip,
                        estimated=True,
                    )
                ]
    return []


def resolve_vm(conn, ip, prefer_host=None):
    """Find VM/LXC details by local IP, public IP, or secondary IPs on multi-NIC VMs.
    If prefer_host is specified, prioritize matching VM on the same Proxmox host
    (crucial when different standalone nodes use the same internal subnet e.g. 10.10.10.x)."""
    if not ip:
        return None
    rows = conn.execute(
        """SELECT proxmox_host, node, vmid, name, vm_type, status, local_ip, public_ip, all_ips 
           FROM proxmox_vms 
           WHERE local_ip = ? 
              OR public_ip = ? 
              OR instr(',' || COALESCE(all_ips, '') || ',', ',' || ? || ',') > 0""",
        (ip, ip, ip),
    ).fetchall()
    if not rows:
        return None
    if prefer_host:
        for r in rows:
            if r["proxmox_host"] == prefer_host:
                return dict(r)
    return dict(rows[0])


def search_domain(domain=""):
    conn = get_conn()
    domain = (domain or "").strip().lower()
    if not domain:
        rows = conn.execute(
            """SELECT * FROM domain_map 
               ORDER BY domain, source_type"""
        ).fetchall()
    else:
        pattern = f"%{domain}%"
        parts = domain.split(".")
        wildcard_candidate = "*." + ".".join(parts[1:]) if len(parts) >= 2 else None
        rows = conn.execute(
            """SELECT * FROM domain_map 
               WHERE domain LIKE ? OR domain = ? 
               ORDER BY 
                 CASE WHEN domain = ? THEN 0 
                      WHEN domain LIKE ? THEN 1 
                      ELSE 2 END, 
                 domain, source_type 
               LIMIT 300""",
            (pattern, wildcard_candidate or "", domain, f"{domain}%"),
        ).fetchall()

    # Preload public health & Cloudflare DNS maps for fast enrichment
    health_map = {}
    try:
        for hrow in conn.execute("SELECT * FROM domain_health").fetchall():
            health_map[hrow["domain"].lower()] = dict(hrow)
    except sqlite3.OperationalError:
        pass

    cf_map = {}
    try:
        for crow in conn.execute("SELECT * FROM cloudflare_dns_records").fetchall():
            cd = crow["domain"].lower()
            existing = cf_map.get(cd)
            if existing is None or (crow["proxied"] and not existing["proxied"]) or (crow["record_type"] == "A" and existing["record_type"] != "A"):
                cf_map[cd] = dict(crow)
    except sqlite3.OperationalError:
        pass

    panels_by_vm = {}
    panels_by_ip = {}
    try:
        for prow in conn.execute("SELECT * FROM vm_panels ORDER BY panel_type").fetchall():
            pdict = dict(prow)
            vm_key = (pdict.get("proxmox_host") or "", int(pdict.get("vmid") or 0))
            if vm_key[0] and vm_key[1]:
                panels_by_vm.setdefault(vm_key, []).append(pdict)
            if pdict.get("found_on_ip"):
                panels_by_ip.setdefault(pdict["found_on_ip"], []).append(pdict)
    except sqlite3.OperationalError:
        pass

    aapanel_ips = set()
    try:
        for arow in conn.execute("SELECT DISTINCT found_on_ip FROM domain_map WHERE source_type = 'aapanel'").fetchall():
            if arow[0]:
                aapanel_ips.add(arow[0])
    except sqlite3.OperationalError:
        pass

    mapped_domains = set()
    results = []
    seen = set()
    for row in rows:
        d_lower = row["domain"].lower()
        mapped_domains.add(d_lower)
        entry = {
            "domain": row["domain"],
            "source_type": row["source_type"],
            "found_on_ip": row["found_on_ip"],
            "web_vm": resolve_vm(conn, row["found_on_ip"]),
            "health": health_map.get(d_lower),
            "cf_record": cf_map.get(d_lower),
            "is_cf_orphan": False,
        }
        if row["source_type"] in ("safeline", "npm"):
            # For reverse proxy entries (Safeline / NPM):
            # found_on_ip = proxy host VM itself, upstream_ip = backend web VM
            ptype = row["source_type"]
            entry["is_proxy"] = True
            entry["proxy_type"] = ptype
            entry["is_safeline"] = (ptype == "safeline")
            entry["is_npm"] = (ptype == "npm")
            entry["proxy_vm"] = entry.pop("web_vm")
            entry["safeline_vm"] = entry["proxy_vm"]
            entry["backend_ip"] = row["upstream_ip"]
            entry["backend_port"] = row["upstream_port"]
            proxy_host = entry["proxy_vm"]["proxmox_host"] if entry["proxy_vm"] else None
            entry["backend_vm"] = resolve_vm(conn, row["upstream_ip"], prefer_host=proxy_host)
        else:
            # Check if the VM hosting this web config is protected by Safeline or NPM (direct or wildcard)
            # Include all IPs of multi-NIC VMs (local_ip, public_ip, all_ips) so proxy upstream on a secondary NIC still matches
            parts = row["domain"].split(".")
            wildcard_parent = "*." + ".".join(parts[1:]) if len(parts) >= 2 else None
            web_vm = entry.get("web_vm")
            web_host = web_vm["proxmox_host"] if web_vm else None
            candidate_ips = []
            for ip_val in (
                [row["found_on_ip"]]
                + ([web_vm.get("local_ip"), web_vm.get("public_ip")] if web_vm else [])
                + ([(s.strip()) for s in (web_vm.get("all_ips") or "").split(",")] if web_vm else [])
            ):
                if ip_val and ip_val not in candidate_ips:
                    candidate_ips.append(ip_val)

            placeholders = ",".join("?" for _ in candidate_ips)
            proxy_rows = conn.execute(
                f"""SELECT * FROM domain_map 
                   WHERE source_type IN ('safeline', 'npm') 
                     AND upstream_ip IN ({placeholders})
                     AND (domain = ? OR domain = ?)
                   ORDER BY CASE WHEN source_type = 'safeline' THEN 0 ELSE 1 END""",
                (*candidate_ips, row["domain"], wildcard_parent or ""),
            ).fetchall()

            proxy_row = None
            if proxy_rows:
                if web_host:
                    for pr in proxy_rows:
                        pvm = resolve_vm(conn, pr["found_on_ip"])
                        if pvm and pvm.get("proxmox_host") == web_host:
                            proxy_row = pr
                            break
                if not proxy_row:
                    proxy_row = proxy_rows[0]

            if proxy_row:
                ptype = proxy_row["source_type"]
                entry["is_proxy"] = True
                entry["proxy_type"] = ptype
                entry["is_safeline"] = (ptype == "safeline")
                entry["is_npm"] = (ptype == "npm")
                entry["proxy_vm"] = resolve_vm(conn, proxy_row["found_on_ip"], prefer_host=web_host)
                entry["safeline_vm"] = entry["proxy_vm"]
                entry["found_on_ip"] = proxy_row["found_on_ip"]
                entry["backend_ip"] = proxy_row["upstream_ip"] or row["found_on_ip"]
                entry["backend_port"] = proxy_row["upstream_port"]
                entry["backend_vm"] = entry.pop("web_vm")
                entry["proxy_rule"] = proxy_row["domain"]
                entry["safeline_rule"] = proxy_row["domain"]
            else:
                entry["is_proxy"] = False
                entry["is_safeline"] = False
                entry["is_npm"] = False

        # Attach detected/estimated hosting panel UI links (aaPanel, 1Panel, HestiaCP, CyberPanel, etc.)
        if entry.get("is_proxy"):
            b_panels = resolve_vm_panels(
                entry.get("backend_vm"), entry.get("backend_ip"), panels_by_vm, panels_by_ip, aapanel_ips
            )
            entry["backend_panels"] = b_panels
            if entry.get("backend_vm"):
                entry["backend_vm"]["panels"] = b_panels
        else:
            w_panels = resolve_vm_panels(
                entry.get("web_vm"), entry.get("found_on_ip"), panels_by_vm, panels_by_ip, aapanel_ips
            )
            entry["web_panels"] = w_panels
            if entry.get("web_vm"):
                entry["web_vm"]["panels"] = w_panels

        # Prevent duplicate cards if the same domain is detected on proxy & web backend simultaneously
        card_key = (
            entry["domain"],
            entry.get("proxy_type") or entry["source_type"],
            entry.get("found_on_ip"),
            entry.get("backend_ip"),
        )
        if card_key not in seen:
            seen.add(card_key)
            results.append(entry)

    # 2-Way Reverse Direction: include Cloudflare DNS records not present in internal domain_map
    if cf_map:
        all_internal = {r[0].lower() for r in conn.execute("SELECT DISTINCT domain FROM domain_map").fetchall()}
        for cf_domain, cf_rec in sorted(cf_map.items()):
            if cf_domain in all_internal or cf_domain in mapped_domains:
                continue
            if domain and domain not in cf_domain:
                continue
            origin_vm = resolve_vm(conn, cf_rec.get("content"))
            origin_panels = resolve_vm_panels(
                origin_vm, cf_rec.get("content"), panels_by_vm, panels_by_ip, aapanel_ips
            )
            if origin_vm:
                origin_vm["panels"] = origin_panels
            results.append({
                "domain": cf_domain,
                "source_type": "cloudflare_only",
                "found_on_ip": cf_rec.get("content") or "",
                "is_proxy": False,
                "is_safeline": False,
                "is_npm": False,
                "is_cf_orphan": True,
                "web_vm": origin_vm,
                "web_panels": origin_panels,
                "cf_record": cf_rec,
                "health": health_map.get(cf_domain),
            })

    conn.close()
    return results


def _run_rescan_worker(skip_ssh=False, mode="full"):
    global rescan_state
    start_time = time.time()
    try:
        if mode == "panels":
            cmd = [sys.executable, "-u", "collector_domains.py", "--lxc-only"]
        else:
            cmd = [sys.executable, "-u", "run_all.py"]
            if skip_ssh:
                cmd.append("--skip-ssh")

        sub_env = dict(os.environ)
        sub_env["PYTHONUNBUFFERED"] = "1"
        if not sub_env.get("SSH_KEY_PASSPHRASE"):
            try:
                stored_pw = (inventory_store.get_ssh_default() or {}).get("passphrase")
                if stored_pw:
                    sub_env["SSH_KEY_PASSPHRASE"] = stored_pw
            except Exception:
                pass

        process = subprocess.Popen(
            cmd,
            cwd=BASE_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=sub_env,
        )

        step_pattern = re.compile(r"\[(?:Step|Langkah)\s*(\d+)/(\d+)\]\s*(.*)", re.IGNORECASE)
        pve_fail_count = 0

        for line in iter(process.stdout.readline, ""):
            line_str = line.strip()
            if not line_str:
                continue
            if "[PVE SSH FAILED]" in line_str and "Private key file is encrypted" in line_str:
                pve_fail_count += 1
            m = step_pattern.search(line_str)
            if m:
                with rescan_lock:
                    rescan_state["step_index"] = int(m.group(1))
                    rescan_state["total_steps"] = int(m.group(2))
                    clean_step = m.group(3).split(":", 1)[0].strip()
                    rescan_state["current_step"] = clean_step
            elif mode == "panels" and line_str.startswith("[domains]"):
                with rescan_lock:
                    rescan_state["step_index"] = 1
                    rescan_state["total_steps"] = 1
                    rescan_state["current_step"] = line_str.replace("[domains]", "").strip()

        process.wait()
        duration = round(time.time() - start_time, 1)

        with rescan_lock:
            if process.returncode == 0:
                if pve_fail_count > 0:
                    rescan_state["status"] = "error"
                    rescan_state["current_step"] = "SSH key terenkripsi — masukkan Passphrase SSH di menu Inventory → SSH Default."
                    rescan_state["error"] = f"{pve_fail_count} node PVE gagal SSH (Private key file is encrypted). Isi Passphrase di Inventory → SSH Default lalu Rescan lagi."
                else:
                    rescan_state["status"] = "completed"
                    rescan_state["current_step"] = "Scan completed successfully."
                    rescan_state["error"] = None
            else:
                rescan_state["status"] = "error"
                rescan_state["current_step"] = "Scan failed."
                rescan_state["error"] = f"Process exited with code {process.returncode}"
            rescan_state["is_running"] = False
            rescan_state["duration"] = duration
    except Exception as e:
        duration = round(time.time() - start_time, 1)
        with rescan_lock:
            rescan_state["status"] = "error"
            rescan_state["current_step"] = "Scan encountered an error."
            rescan_state["error"] = str(e)
            rescan_state["is_running"] = False
            rescan_state["duration"] = duration


@app.route("/login", methods=["GET", "POST"])
def login():
    if not AUTH_ENABLED:
        return redirect(url_for("index"))

    next_url = request.args.get("next") or request.form.get("next") or ""
    if not is_safe_url(next_url):
        next_url = url_for("index")

    if session.get("authenticated"):
        return redirect(next_url)

    error = None
    username_val = ""

    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        username = (request.form.get("username") or data.get("username", "")).strip()
        password = request.form.get("password") or data.get("password", "")
        remember = bool(request.form.get("remember") or data.get("remember", False))
        username_val = username

        if verify_credentials(username, password):
            session.clear()
            session["authenticated"] = True
            session["user"] = username
            session.permanent = remember
            if request.is_json:
                return jsonify({"status": "success", "redirect": next_url})
            return redirect(next_url)
        else:
            time.sleep(0.5)  # mitigate brute-force
            error = "Username atau password salah. Silakan coba lagi."
            if request.is_json:
                return jsonify({"status": "error", "message": error}), 401

    return render_template("login.html", error=error, username=username_val, next_url=next_url)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/auth/change-password", methods=["POST"])
def api_change_password():
    if not AUTH_ENABLED:
        return jsonify({"status": "error", "message": "Autentikasi dinonaktifkan."}), 400

    current_user = session.get("user")
    if not current_user:
        return jsonify({"status": "error", "message": "Unauthorized. Silakan login kembali."}), 401

    data = request.get_json(silent=True) or request.form or {}
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")
    confirm_password = data.get("confirm_password", "")

    if not current_password or not new_password:
        return jsonify({"status": "error", "message": "Password lama dan password baru wajib diisi."}), 400

    if new_password != confirm_password:
        return jsonify({"status": "error", "message": "Konfirmasi password baru tidak cocok."}), 400

    if len(new_password) < 4:
        return jsonify({"status": "error", "message": "Password baru minimal 4 karakter."}), 400

    if not verify_credentials(current_user, current_password):
        return jsonify({"status": "error", "message": "Password lama tidak sesuai."}), 400

    new_hash = generate_password_hash(new_password)
    try:
        conn = get_conn()
        updated = conn.execute(
            "UPDATE auth_users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE username = ?",
            (new_hash, current_user),
        ).rowcount
        if updated == 0:
            conn.execute(
                "INSERT INTO auth_users (username, password_hash) VALUES (?, ?)",
                (current_user, new_hash),
            )
        conn.commit()
        conn.close()
    except Exception as e:
        return jsonify({"status": "error", "message": f"Gagal menyimpan ke database: {e}"}), 500

    return jsonify({"status": "success", "message": "Password berhasil diperbarui di database!"})


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(
        os.path.join(BASE_DIR, "static"),
        "favicon.svg",
        mimetype="image/svg+xml",
    )


@app.route("/")
def index():
    return render_template(
        "index.html",
        auth_enabled=AUTH_ENABLED,
        current_user=session.get("user", "admin")
    )


@app.route("/api/search")
def api_search():
    domain = request.args.get("domain", "")
    return jsonify(search_domain(domain))


@app.route("/api/stats")
def api_stats():
    conn = get_conn()
    total_vms = conn.execute("SELECT COUNT(*) FROM proxmox_vms").fetchone()[0]
    total_domains = conn.execute("SELECT COUNT(DISTINCT domain) FROM domain_map").fetchone()[0]
    safeline_domains = conn.execute("SELECT COUNT(*) FROM domain_map WHERE source_type = 'safeline'").fetchone()[0]
    npm_domains = conn.execute("SELECT COUNT(*) FROM domain_map WHERE source_type = 'npm'").fetchone()[0]
    safeline_proxy_vms = conn.execute("SELECT COUNT(DISTINCT found_on_ip) FROM domain_map WHERE source_type = 'safeline'").fetchone()[0]
    npm_proxy_vms = conn.execute("SELECT COUNT(DISTINCT found_on_ip) FROM domain_map WHERE source_type = 'npm'").fetchone()[0]

    cf_records = 0
    cf_orphan = 0
    health_online = 0
    health_cloudflare = 0
    health_offline = 0
    health_origin_error = 0
    health_external = 0
    health_checked_at = None

    try:
        cf_records = conn.execute("SELECT COUNT(DISTINCT domain) FROM cloudflare_dns_records").fetchone()[0]
        cf_orphan = conn.execute(
            """SELECT COUNT(DISTINCT domain) FROM cloudflare_dns_records
               WHERE lower(domain) NOT IN (SELECT DISTINCT lower(domain) FROM domain_map)"""
        ).fetchone()[0]
    except sqlite3.OperationalError:
        pass

    try:
        health_online = conn.execute("SELECT COUNT(*) FROM domain_health WHERE health_status IN ('online_direct', 'online_cf')").fetchone()[0]
        health_cloudflare = conn.execute("SELECT COUNT(*) FROM domain_health WHERE is_cloudflare = 1").fetchone()[0]
        health_offline = conn.execute("SELECT COUNT(*) FROM domain_health WHERE health_status = 'offline'").fetchone()[0]
        health_origin_error = conn.execute("SELECT COUNT(*) FROM domain_health WHERE health_status = 'origin_error'").fetchone()[0]
        health_external = conn.execute("SELECT COUNT(*) FROM domain_health WHERE health_status = 'external'").fetchone()[0]
        row_ts = conn.execute("SELECT MAX(checked_at) FROM domain_health").fetchone()
        health_checked_at = row_ts[0] if row_ts else None
    except sqlite3.OperationalError:
        pass

    conn.close()
    return jsonify({
        "total_vms": total_vms,
        "total_domains": total_domains,
        "safeline_domains": safeline_domains,
        "npm_domains": npm_domains,
        "safeline_proxy_vms": safeline_proxy_vms,
        "npm_proxy_vms": npm_proxy_vms,
        "total_proxy_vms": safeline_proxy_vms + npm_proxy_vms,
        "cf_records": cf_records,
        "cf_orphan": cf_orphan,
        "health_online": health_online,
        "health_cloudflare": health_cloudflare,
        "health_offline": health_offline,
        "health_origin_error": health_origin_error,
        "health_external": health_external,
        "health_checked_at": health_checked_at,
    })


@app.route("/api/rescan", methods=["POST", "GET"])
def api_rescan():
    global rescan_state
    data = request.get_json(silent=True) or {}
    mode = str(data.get("mode", request.args.get("mode", ""))).strip().lower()
    skip_ssh_val = data.get("skip_ssh", request.args.get("skip_ssh", "false"))
    skip_ssh = str(skip_ssh_val).lower() in ("1", "true", "yes")
    if not mode:
        mode = "quick" if skip_ssh else "full"
    elif mode == "quick":
        skip_ssh = True

    with rescan_lock:
        if rescan_state["is_running"]:
            return jsonify({
                "status": "running",
                "message": "A scan is already in progress.",
                "state": rescan_state
            }), 409

        rescan_state.update({
            "is_running": True,
            "status": "running",
            "current_step": "Scanning panels & domains via SSH..." if mode == "panels" else "Starting inventory pipeline...",
            "step_index": 0,
            "total_steps": 1 if mode == "panels" else 9,
            "started_at": time.time(),
            "duration": 0,
            "error": None,
            "skip_ssh": skip_ssh,
        })

    thread = threading.Thread(target=_run_rescan_worker, args=(skip_ssh, mode), daemon=True)
    thread.start()

    return jsonify({
        "status": "started",
        "message": "Rescan initiated.",
        "skip_ssh": skip_ssh,
        "mode": mode,
    })


@app.route("/api/rescan/status")
def api_rescan_status():
    with rescan_lock:
        return jsonify(dict(rescan_state))


def _run_health_check_worker(sync_cf=True):
    global health_check_state
    start_time = time.time()
    try:
        cf_summary = None
        if sync_cf:
            with health_check_lock:
                health_check_state["phase"] = "Syncing Cloudflare DNS records..."
            import collector_cloudflare
            cf_summary = collector_cloudflare.collect(CONFIG, DB_PATH)

        with health_check_lock:
            health_check_state["phase"] = "Checking public DNS & HTTP/HTTPS..."

        def on_progress(checked, total):
            with health_check_lock:
                health_check_state["checked"] = checked
                health_check_state["total"] = total
                health_check_state["phase"] = f"Checking public DNS & HTTP ({checked}/{total})..."

        import collector_health
        h_summary = collector_health.collect(CONFIG, DB_PATH, progress_cb=on_progress)
        duration = round(time.time() - start_time, 1)

        with health_check_lock:
            health_check_state["status"] = "completed"
            health_check_state["phase"] = "Public health & Cloudflare sync completed."
            health_check_state["summary"] = {"cloudflare": cf_summary, "health": h_summary}
            health_check_state["error"] = None
            health_check_state["is_running"] = False
            health_check_state["duration"] = duration
    except Exception as e:
        duration = round(time.time() - start_time, 1)
        with health_check_lock:
            health_check_state["status"] = "error"
            health_check_state["phase"] = "Public health check failed."
            health_check_state["error"] = str(e)
            health_check_state["is_running"] = False
            health_check_state["duration"] = duration


@app.route("/api/health-check", methods=["POST", "GET"])
def api_health_check():
    global health_check_state
    data = request.get_json(silent=True) or {}
    sync_cf_val = data.get("sync_cf", request.args.get("sync_cf", "true"))
    sync_cf = str(sync_cf_val).lower() not in ("0", "false", "no")

    with health_check_lock:
        if health_check_state["is_running"]:
            return jsonify({
                "status": "running",
                "message": "Public health check is already running.",
                "state": dict(health_check_state),
            }), 409

        health_check_state.update({
            "is_running": True,
            "status": "running",
            "phase": "Initializing public health check...",
            "checked": 0,
            "total": 0,
            "started_at": time.time(),
            "duration": 0,
            "summary": None,
            "error": None,
        })

    thread = threading.Thread(target=_run_health_check_worker, args=(sync_cf,), daemon=True)
    thread.start()

    return jsonify({
        "status": "started",
        "message": "Public health & Cloudflare check started.",
        "sync_cf": sync_cf,
    })


@app.route("/api/health-check/status")
def api_health_check_status():
    with health_check_lock:
        return jsonify(dict(health_check_state))


@app.route("/api/health-check/domain", methods=["POST"])
def api_health_check_single():
    data = request.get_json(silent=True) or {}
    domain = str(data.get("domain", "")).strip().lower()
    if not domain:
        return jsonify({"status": "error", "message": "Parameter 'domain' wajib diisi."}), 400
    try:
        import collector_health
        res = collector_health.check_single_domain(domain, DB_PATH)
        return jsonify({"status": "success", "data": res})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ============================================================================
# Inventory Management APIs (Database-backed)
# ============================================================================
import inventory_store


@app.route("/api/inventory/summary")
def api_inventory_summary():
    return jsonify({
        "status": "success",
        "data": inventory_store.get_inventory_summary(),
        "ssh_default": inventory_store.get_ssh_default_public()
    })


# Proxmox
@app.route("/api/inventory/proxmox", methods=["GET", "POST"])
def api_inventory_proxmox():
    if request.method == "GET":
        return jsonify({"status": "success", "data": inventory_store.get_proxmox_hosts()})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        bootstrap_res = inventory_store.save_proxmox_host(data)
        msg = f"Host '{data.get('name')}' berhasil disimpan."
        if bootstrap_res and bootstrap_res.get("message"):
            msg += f" {bootstrap_res.get('message')}"
        return jsonify({"status": "success", "message": msg})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/proxmox/<int:host_id>", methods=["PUT", "DELETE"])
def api_inventory_proxmox_item(host_id):
    if request.method == "DELETE":
        inventory_store.delete_proxmox_host(host_id)
        return jsonify({"status": "success", "message": "Host Proxmox berhasil dihapus."})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        bootstrap_res = inventory_store.save_proxmox_host(data, host_id=host_id)
        msg = "Host Proxmox berhasil diperbarui."
        if bootstrap_res and bootstrap_res.get("message"):
            msg += f" {bootstrap_res.get('message')}"
        return jsonify({"status": "success", "message": msg})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/proxmox/test", methods=["POST"])
def api_inventory_proxmox_test():
    data = request.get_json(silent=True) or request.form.to_dict()
    res = inventory_store.test_proxmox_connection(data)
    return jsonify(res)


# VMware
@app.route("/api/inventory/vmware", methods=["GET", "POST"])
def api_inventory_vmware():
    if request.method == "GET":
        hosts = inventory_store.get_vmware_hosts()
        for h in hosts:
            h["password_masked"] = "••••••••" if h.get("password") else ""
            h.pop("password", None)
        return jsonify({"status": "success", "data": hosts})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_vmware_host(data)
        return jsonify({"status": "success", "message": f"Host VMware '{data.get('name')}' berhasil disimpan."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/vmware/<int:host_id>", methods=["PUT", "DELETE"])
def api_inventory_vmware_item(host_id):
    if request.method == "DELETE":
        inventory_store.delete_vmware_host(host_id)
        return jsonify({"status": "success", "message": "Host VMware berhasil dihapus."})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_vmware_host(data, host_id=host_id)
        return jsonify({"status": "success", "message": "Host VMware berhasil diperbarui."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/vmware/test", methods=["POST"])
def api_inventory_vmware_test():
    data = request.get_json(silent=True) or request.form.to_dict()
    res = inventory_store.test_vmware_connection(data)
    return jsonify(res)


# Safeline (Manual API + Auto-Discovered from LXC scan)
@app.route("/api/inventory/safeline", methods=["GET", "POST"])
def api_inventory_safeline():
    if request.method == "GET":
        manual = inventory_store.get_safeline_hosts()
        auto = inventory_store.get_discovered_proxy_hosts("safeline")
        auto_by_ip = {a["local_ip"]: a for a in auto}
        manual_ips = set()
        merged = []
        for h in manual:
            h["source"] = "manual"
            a = auto_by_ip.get(h["local_ip"])
            h["domain_count"] = a["domain_count"] if a else 0
            h["vm_name"] = a["vm_name"] if a else ""
            h["proxmox_host"] = a["proxmox_host"] if a else ""
            h["vmid"] = a["vmid"] if a else 0
            h["public_ip"] = a["public_ip"] if a else ""
            manual_ips.add(h["local_ip"])
            merged.append(h)
        for a in auto:
            if a["local_ip"] not in manual_ips:
                merged.append(a)
        return jsonify({"status": "success", "data": merged})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_safeline_host(data)
        return jsonify({"status": "success", "message": f"Safeline pada {data.get('local_ip')} berhasil disimpan."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/safeline/<int:host_id>", methods=["PUT", "DELETE"])
def api_inventory_safeline_item(host_id):
    if request.method == "DELETE":
        inventory_store.delete_safeline_host(host_id)
        return jsonify({"status": "success", "message": "Safeline berhasil dihapus."})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_safeline_host(data, host_id=host_id)
        return jsonify({"status": "success", "message": "Safeline berhasil diperbarui."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/safeline/test", methods=["POST"])
def api_inventory_safeline_test():
    data = request.get_json(silent=True) or request.form.to_dict()
    res = inventory_store.test_safeline_connection(data)
    return jsonify(res)


# NPM (Manual API + Auto-Discovered from LXC scan)
@app.route("/api/inventory/npm", methods=["GET", "POST"])
def api_inventory_npm():
    if request.method == "GET":
        manual = inventory_store.get_npm_hosts()
        auto = inventory_store.get_discovered_proxy_hosts("npm")
        auto_by_ip = {a["local_ip"]: a for a in auto}
        manual_ips = set()
        merged = []
        for h in manual:
            h["password_masked"] = "••••••••" if h.get("password") else ""
            h.pop("password", None)
            h["source"] = "manual"
            a = auto_by_ip.get(h["local_ip"])
            h["domain_count"] = a["domain_count"] if a else 0
            h["vm_name"] = a["vm_name"] if a else ""
            h["proxmox_host"] = a["proxmox_host"] if a else ""
            h["vmid"] = a["vmid"] if a else 0
            h["public_ip"] = a["public_ip"] if a else ""
            manual_ips.add(h["local_ip"])
            merged.append(h)
        for a in auto:
            if a["local_ip"] not in manual_ips:
                merged.append(a)
        return jsonify({"status": "success", "data": merged})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_npm_host(data)
        return jsonify({"status": "success", "message": f"NPM pada {data.get('local_ip')} berhasil disimpan."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


# Hosting Control Panels (Auto-Discovered from LXC/VM scan: aaPanel, 1Panel, CyberPanel, HestiaCP, Webmin, etc.)
@app.route("/api/inventory/panels", methods=["GET"])
def api_inventory_panels():
    return jsonify({"status": "success", "data": inventory_store.get_discovered_panels()})


# Domain list for a specific discovered host (Safeline / NPM / Web Panels)
@app.route("/api/inventory/domains", methods=["GET"])
def api_inventory_host_domains():
    ip = (request.args.get("ip") or "").strip()
    scope = (request.args.get("scope") or "panels").strip().lower()
    if not ip:
        return jsonify({"status": "error", "message": "Parameter 'ip' wajib diisi."}), 400
    domains = inventory_store.get_domains_for_host(ip, scope=scope)
    return jsonify({"status": "success", "data": domains})


@app.route("/api/inventory/npm/<int:host_id>", methods=["PUT", "DELETE"])
def api_inventory_npm_item(host_id):
    if request.method == "DELETE":
        inventory_store.delete_npm_host(host_id)
        return jsonify({"status": "success", "message": "NPM berhasil dihapus."})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_npm_host(data, host_id=host_id)
        return jsonify({"status": "success", "message": "NPM berhasil diperbarui."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/npm/test", methods=["POST"])
def api_inventory_npm_test():
    data = request.get_json(silent=True) or request.form.to_dict()
    res = inventory_store.test_npm_connection(data)
    return jsonify(res)


# Overrides
@app.route("/api/inventory/overrides", methods=["GET", "POST"])
def api_inventory_overrides():
    if request.method == "GET":
        return jsonify({"status": "success", "data": inventory_store.get_manual_overrides()})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_manual_override(data)
        return jsonify({"status": "success", "message": f"Override untuk '{data.get('domain')}' berhasil disimpan."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/overrides/<int:host_id>", methods=["DELETE"])
def api_inventory_override_delete(host_id):
    inventory_store.delete_manual_override(host_id)
    return jsonify({"status": "success", "message": "Manual override berhasil dihapus."})


# Cloudflare API Accounts
@app.route("/api/inventory/cloudflare", methods=["GET", "POST"])
def api_inventory_cloudflare():
    if request.method == "GET":
        accounts = inventory_store.get_cloudflare_accounts()
        for acc in accounts:
            tok = acc.get("api_token") or ""
            acc["token_masked"] = (tok[:4] + "••••••••" + tok[-4:]) if len(tok) > 10 else ("••••••••" if tok else "")
            acc.pop("api_token", None)
        return jsonify({"status": "success", "data": accounts})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_cloudflare_account(data)
        return jsonify({"status": "success", "message": f"Akun Cloudflare '{data.get('name')}' berhasil disimpan."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/cloudflare/<int:host_id>", methods=["PUT", "DELETE"])
def api_inventory_cloudflare_item(host_id):
    if request.method == "DELETE":
        inventory_store.delete_cloudflare_account(host_id)
        return jsonify({"status": "success", "message": "Akun Cloudflare berhasil dihapus."})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.save_cloudflare_account(data, host_id=host_id)
        return jsonify({"status": "success", "message": "Akun Cloudflare berhasil diperbarui."})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/api/inventory/cloudflare/test", methods=["POST"])
def api_inventory_cloudflare_test():
    data = request.get_json(silent=True) or request.form.to_dict()
    res = inventory_store.test_cloudflare_connection(data)
    return jsonify(res)


# SSH Default
@app.route("/api/inventory/ssh-default", methods=["GET", "POST"])
def api_inventory_ssh_default():
    if request.method == "GET":
        return jsonify({"status": "success", "data": inventory_store.get_ssh_default_public()})
    data = request.get_json(silent=True) or request.form.to_dict()
    try:
        inventory_store.set_ssh_default(data)
        return jsonify({
            "status": "success",
            "message": "Pengaturan SSH default berhasil disimpan.",
            "data": inventory_store.get_ssh_default_public(),
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


def _is_ssh_private_key_candidate(file_path, file_name, file_size):
    """Lightweight heuristic to highlight likely SSH private key files without exposing content."""
    lower = file_name.lower()
    ignored_names = {
        "known_hosts", "known_hosts.old", "config", "authorized_keys",
        "authorized_keys2", "environment", "rc", "desktop.ini", "thumbs.db",
    }
    ignored_exts = (
        ".pub", ".txt", ".md", ".log", ".json", ".yaml", ".yml", ".xml",
        ".bak", ".old", ".tmp", ".exe", ".dll", ".bat", ".ps1", ".sh",
        ".zip", ".tar", ".gz", ".7z", ".rar", ".png", ".jpg", ".jpeg",
        ".gif", ".svg", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".db",
    )
    if lower in ignored_names or lower.endswith(ignored_exts):
        return False
    if file_size is None or file_size == 0 or file_size > 65536:
        return False

    # Peek only the first 64 bytes to detect standard private key headers
    try:
        with open(file_path, "rb") as f:
            head = f.read(64)
        if b"PRIVATE KEY" in head or head.startswith(b"PuTTY-User-Key-File"):
            return True
    except OSError:
        return False

    key_exts = (".pem", ".key", ".ppk", ".rsa", ".ed25519")
    return lower.endswith(key_exts)


def _list_available_drives():
    """Return list of root paths (Windows drive letters or POSIX root)."""
    if os.name == "nt":
        drives = []
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            root = f"{letter}:/"
            if os.path.exists(root):
                drives.append(root)
        return drives
    return ["/"]


@app.route("/api/inventory/ssh-keys/browse", methods=["GET"])
def api_browse_ssh_keys():
    home_dir = os.path.expanduser("~")
    ssh_dir = os.path.join(home_dir, ".ssh")
    default_dir = ssh_dir if os.path.isdir(ssh_dir) else home_dir

    raw_dir = (request.args.get("dir") or "").strip()
    if raw_dir:
        expanded = os.path.expanduser(raw_dir)
        # If user passed a file path (e.g. current value of the input), open its parent directory
        if os.path.isfile(expanded):
            target_dir = os.path.dirname(expanded)
        elif os.path.isdir(expanded):
            target_dir = expanded
        else:
            parent_candidate = os.path.dirname(expanded)
            if parent_candidate and os.path.isdir(parent_candidate):
                target_dir = parent_candidate
            else:
                return jsonify({
                    "status": "error",
                    "message": f"Direktori tidak ditemukan: {raw_dir}"
                }), 404
    else:
        target_dir = default_dir

    target_dir = os.path.abspath(target_dir)
    norm_current = target_dir.replace("\\", "/")
    parent_raw = os.path.dirname(target_dir)
    norm_parent = parent_raw.replace("\\", "/") if parent_raw and parent_raw != target_dir else ""

    entries = []
    try:
        with os.scandir(target_dir) as it:
            for entry in it:
                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                    entry_path = os.path.abspath(entry.path).replace("\\", "/")
                    if is_dir:
                        entries.append({
                            "name": entry.name,
                            "path": entry_path,
                            "is_dir": True,
                            "is_key_candidate": False,
                            "size": None,
                        })
                    else:
                        try:
                            fsize = entry.stat(follow_symlinks=True).st_size
                        except OSError:
                            fsize = None
                        is_key = _is_ssh_private_key_candidate(entry.path, entry.name, fsize)
                        entries.append({
                            "name": entry.name,
                            "path": entry_path,
                            "is_dir": False,
                            "is_key_candidate": is_key,
                            "size": fsize,
                        })
                except OSError:
                    continue
    except PermissionError:
        return jsonify({
            "status": "error",
            "message": f"Akses ditolak ke direktori: {norm_current}"
        }), 403
    except OSError as e:
        return jsonify({
            "status": "error",
            "message": f"Gagal membaca direktori: {e}"
        }), 400

    # Sort: directories first, then SSH private key candidates, then other files (alphabetical)
    entries.sort(key=lambda x: (
        0 if x["is_dir"] else (1 if x["is_key_candidate"] else 2),
        x["name"].lower()
    ))

    return jsonify({
        "status": "success",
        "current_dir": norm_current,
        "parent_dir": norm_parent,
        "ssh_dir": ssh_dir.replace("\\", "/") if os.path.isdir(ssh_dir) else "",
        "home_dir": home_dir.replace("\\", "/"),
        "drives": _list_available_drives(),
        "entries": entries,
    })


# Re-import YAML
@app.route("/api/inventory/import-yaml", methods=["POST"])
def api_inventory_import_yaml():
    try:
        res = inventory_store.auto_migrate_from_yaml(CONFIG_PATH, force=True)
        return jsonify(res)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# File Browser & SSH Key Discovery
@app.route("/api/inventory/browse-keys", methods=["GET"])
def api_inventory_browse_keys():
    try:
        keys = inventory_store.get_detected_ssh_keys()
        return jsonify({"status": "success", "keys": keys})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/inventory/browse-files", methods=["GET"])
def api_inventory_browse_files():
    folder = request.args.get("path")
    res = inventory_store.browse_filesystem(folder)
    return jsonify(res)


@app.route("/api/inventory/upload-key", methods=["POST"])
def api_inventory_upload_key():
    if "key_file" not in request.files:
        return jsonify({"status": "error", "message": "Tidak ada file yang diunggah."}), 400
    file = request.files["key_file"]
    if not file.filename:
        return jsonify({"status": "error", "message": "Nama file kosong."}), 400
    try:
        content = file.read()
        saved_path = inventory_store.save_uploaded_key(file.filename, content)
        return jsonify({"status": "success", "message": "File SSH Key berhasil disimpan.", "path": saved_path})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


if __name__ == "__main__":
    target_port = int(os.environ.get("PORT") or CONFIG.get("port") or 5000)
    target_host = os.environ.get("HOST") or CONFIG.get("host") or "0.0.0.0"
    try:
        app.run(host=target_host, port=target_port, debug=False)
    except OSError as e:
        if target_port == 5000:
            fallback_port = 5001
            print(f"\n[!] Port 5000 tidak dapat digunakan ({e}).")
            print(f"[*] Beralih otomatis ke port fallback: {fallback_port}")
            print(f"[*] Akses Web UI di: http://localhost:{fallback_port}\n")
            app.run(host=target_host, port=fallback_port, debug=False)
        else:
            raise

