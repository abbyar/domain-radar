"""
2-Way Public Reachability & Cloudflare Verification Collector for Domain Radar.

Checks every unique domain from both:
  - Internal inventory (`domain_map`: Safeline, NPM, Nginx, Apache, aaPanel, manual)
  - Cloudflare DNS records (`cloudflare_dns_records` pulled via Cloudflare API)

For each domain, performs:
  1. Public DNS lookup via DNS-over-HTTPS (Cloudflare 1.1.1.1 -> Google 8.8.8.8 -> system DNS)
     to bypass split-horizon/local DNS and see what the public internet sees.
  2. Cloudflare proxy detection via official Cloudflare IPv4/IPv6 CIDR ranges,
     Cloudflare API records, and HTTP response headers (`CF-RAY`, `Server: cloudflare`).
  3. Infrastructure IP matching (`points_to_us`) against known public IPs in `proxmox_vms`
     (and real origin IPs from Cloudflare API when proxied).
  4. HTTP/HTTPS reachability probe (status code, latency, SSL certificate expiry).

Classifies each domain into:
  - online_direct : Online publicly, pointing directly to infrastructure (or unknown public IP)
  - online_cf     : Online publicly behind Cloudflare proxy (orange cloud)
  - origin_error  : DNS active, but HTTP 5xx / Cloudflare 520-530 / timeout / connection error
  - external      : DNS active & HTTP online, but points to an external IP outside our infra
  - offline       : NXDOMAIN / no DNS records (likely dead / leftover old domain)
  - internal      : Local TLD (.local, .internal, etc.) or resolves to private IP
  - wildcard      : Wildcard entry (*.domain.com), skipped from direct HTTP probe
"""
import argparse
import ipaddress
import socket
import sqlite3
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests
import urllib3
import yaml

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INTERNAL_TLDS = (
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".localhost",
    ".localdomain",
    ".arpa",
)

# Built-in fallback Cloudflare IPv4 & IPv6 CIDR ranges (refreshed dynamically when internet is available)
FALLBACK_CF_IPV4 = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
]

FALLBACK_CF_IPV6 = [
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
]

ORIGIN_ERROR_CODES = {500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 527, 530}

_thread_local = threading.local()
_cf_networks_cache = None
_cf_networks_lock = threading.Lock()


def _get_session():
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.headers.update({"User-Agent": "DomainRadar-HealthCheck/1.0"})
        _thread_local.session = sess
    return sess


def load_cloudflare_networks():
    """Fetch official Cloudflare IPv4/IPv6 CIDR list with built-in fallback."""
    global _cf_networks_cache
    with _cf_networks_lock:
        if _cf_networks_cache is not None:
            return _cf_networks_cache

        cidrs = []
        for url in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
            try:
                resp = requests.get(url, timeout=5)
                if resp.status_code == 200:
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            cidrs.append(line)
            except Exception:
                pass

        if not cidrs:
            cidrs = FALLBACK_CF_IPV4 + FALLBACK_CF_IPV6

        nets = []
        for c in cidrs:
            try:
                nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                pass

        _cf_networks_cache = nets
        return nets


def is_cloudflare_ip(ip_str, cf_networks):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in cf_networks)


def is_private_ip(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
    except ValueError:
        return False


def doh_query(domain, rtype="A", timeout=5):
    """Query public DNS via Cloudflare DoH with Google DoH fallback."""
    sess = _get_session()
    endpoints = (
        ("https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
        ("https://dns.google/resolve", {"Accept": "application/json"}),
    )
    for url, headers in endpoints:
        try:
            resp = sess.get(
                url,
                params={"name": domain, "type": rtype},
                headers=headers,
                timeout=timeout,
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:
            continue
    return None


def resolve_public_dns(domain, timeout=5):
    """
    Resolve domain via public DoH.
    Returns dict: {dns_status, ips, cname_target}
    """
    data = doh_query(domain, "A", timeout=timeout)
    if data is not None:
        status_code = data.get("Status")
        answers = data.get("Answer") or []
        ips = []
        cnames = []

        for ans in answers:
            atype = ans.get("type")
            val = str(ans.get("data", "")).strip().rstrip(".")
            if not val:
                continue
            if atype == 1:  # A
                ips.append(val)
            elif atype == 5:  # CNAME
                cnames.append(val)

        # If no IPv4 found and status is NOERROR, check AAAA
        if not ips and status_code == 0:
            data6 = doh_query(domain, "AAAA", timeout=timeout)
            if data6:
                for ans in data6.get("Answer") or []:
                    if ans.get("type") == 28:
                        val = str(ans.get("data", "")).strip()
                        if val:
                            ips.append(val)

        if status_code == 3:
            return {"dns_status": "NXDOMAIN", "ips": [], "cname_target": cnames[-1] if cnames else None}
        if status_code == 2:
            return {"dns_status": "SERVFAIL", "ips": [], "cname_target": cnames[-1] if cnames else None}
        if ips:
            return {"dns_status": "NOERROR", "ips": list(dict.fromkeys(ips)), "cname_target": cnames[-1] if cnames else None}
        if cnames:
            return {"dns_status": "NO_RECORDS", "ips": [], "cname_target": cnames[-1]}
        return {"dns_status": "NO_RECORDS", "ips": [], "cname_target": None}

    # Last-resort fallback: system resolver
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        ips = list(dict.fromkeys(info[4][0] for info in infos if info[4]))
        if ips:
            return {"dns_status": "NOERROR", "ips": ips, "cname_target": None}
        return {"dns_status": "NO_RECORDS", "ips": [], "cname_target": None}
    except socket.gaierror:
        return {"dns_status": "NXDOMAIN", "ips": [], "cname_target": None}
    except Exception:
        return {"dns_status": "ERROR", "ips": [], "cname_target": None}


def check_ssl_cert(domain, timeout=4):
    """Check SSL certificate validity and expiry date (ISO YYYY-MM-DD)."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                expiry_iso = None
                if not_after:
                    dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    expiry_iso = dt.strftime("%Y-%m-%d")
                return 1, expiry_iso
    except ssl.SSLCertVerificationError:
        return 0, None
    except Exception:
        return None, None


def probe_http(domain, timeout=6):
    """
    Probe HTTPS first, then fallback to HTTP.
    Returns dict: {http_status, http_scheme, final_url, latency_ms, cf_header, http_error}
    """
    sess = _get_session()
    last_error = None

    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        t0 = time.perf_counter()
        try:
            resp = sess.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
                stream=True,
            )
            latency_ms = int((time.perf_counter() - t0) * 1000)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            cf_header = bool(
                headers_lower.get("cf-ray")
                or "cloudflare" in headers_lower.get("server", "").lower()
            )
            status = resp.status_code
            final_url = resp.url
            resp.close()
            return {
                "http_status": status,
                "http_scheme": scheme,
                "final_url": final_url,
                "latency_ms": latency_ms,
                "cf_header": cf_header,
                "http_error": None,
            }
        except requests.exceptions.ConnectTimeout:
            last_error = f"{scheme.upper()} connect timeout"
        except requests.exceptions.ReadTimeout:
            last_error = f"{scheme.upper()} read timeout"
        except requests.exceptions.SSLError as e:
            last_error = f"SSL error: {str(e)[:80]}"
        except requests.exceptions.ConnectionError as e:
            msg = str(e)
            if "refused" in msg.lower():
                last_error = f"{scheme.upper()} connection refused"
            elif "reset" in msg.lower():
                last_error = f"{scheme.upper()} connection reset"
            else:
                last_error = f"{scheme.upper()} connection error"
        except Exception as e:
            last_error = str(e)[:100]

    return {
        "http_status": None,
        "http_scheme": None,
        "final_url": None,
        "latency_ms": None,
        "cf_header": False,
        "http_error": last_error,
    }


def load_context_from_db(conn):
    """Load known infrastructure public IPs and Cloudflare API records from DB."""
    known_public_ips = set()

    for row in conn.execute("SELECT local_ip, public_ip, all_ips FROM proxmox_vms").fetchall():
        for field in row:
            if not field:
                continue
            for part in str(field).split(","):
                ip = part.strip()
                if ip and not is_private_ip(ip):
                    try:
                        ipaddress.ip_address(ip)
                        known_public_ips.add(ip)
                    except ValueError:
                        pass

    for (ip,) in conn.execute("SELECT DISTINCT found_on_ip FROM domain_map").fetchall():
        if ip and not is_private_ip(ip):
            try:
                ipaddress.ip_address(ip)
                known_public_ips.add(ip)
            except ValueError:
                pass

    cf_map = {}
    try:
        rows = conn.execute(
            """SELECT domain, record_type, content, proxied, zone_name, account_name
               FROM cloudflare_dns_records"""
        ).fetchall()
        for domain, rtype, content, proxied, zone_name, account_name in rows:
            d = (domain or "").strip().lower()
            if not d:
                continue
            # Prefer proxied or A record if multiple exist for same domain
            existing = cf_map.get(d)
            if existing is None or (proxied and not existing["proxied"]) or (rtype == "A" and existing["record_type"] != "A"):
                cf_map[d] = {
                    "record_type": rtype,
                    "content": content,
                    "proxied": 1 if proxied else 0,
                    "zone_name": zone_name,
                    "account_name": account_name,
                }
    except sqlite3.OperationalError:
        pass

    return known_public_ips, cf_map


def evaluate_domain(domain, known_public_ips, cf_map, cf_networks, timeout=6):
    """Run full 2-way DNS + Cloudflare + HTTP/SSL check on a single domain."""
    d = (domain or "").strip().lower()
    cf_rec = cf_map.get(d)
    cf_proxied = cf_rec["proxied"] if cf_rec else None
    cf_origin = cf_rec["content"] if cf_rec else None
    cf_zone = cf_rec["zone_name"] if cf_rec else None
    cf_account = cf_rec["account_name"] if cf_rec else None

    base = {
        "domain": d,
        "dns_status": None,
        "resolved_ips": "",
        "cname_target": None,
        "is_cloudflare": 1 if (cf_proxied == 1) else 0,
        "cf_proxied": cf_proxied,
        "cf_origin": cf_origin,
        "cf_zone": cf_zone,
        "cf_account": cf_account,
        "http_status": None,
        "http_scheme": None,
        "final_url": None,
        "latency_ms": None,
        "ssl_valid": None,
        "ssl_expiry": None,
        "http_error": None,
        "points_to_us": None,
        "health_status": "offline",
    }

    # 1. Wildcard domains cannot be directly probed
    if d.startswith("*.") or "*" in d:
        base["dns_status"] = "WILDCARD"
        base["health_status"] = "wildcard"
        return base

    # 2. Internal-only TLDs
    if d.endswith(INTERNAL_TLDS) or "." not in d:
        base["dns_status"] = "INTERNAL"
        base["health_status"] = "internal"
        return base

    # 3. Public DNS resolution
    dns_res = resolve_public_dns(d, timeout=min(timeout, 5))
    ips = dns_res["ips"]
    base["dns_status"] = dns_res["dns_status"]
    base["resolved_ips"] = ",".join(ips)
    base["cname_target"] = dns_res["cname_target"]

    # If DNS does not resolve at all -> offline / dead domain
    if not ips:
        base["health_status"] = "offline"
        return base

    # If all resolved IPs are private -> internal only
    if all(is_private_ip(ip) for ip in ips):
        base["dns_status"] = "INTERNAL"
        base["health_status"] = "internal"
        return base

    # Check if resolved IPs are Cloudflare edge IPs
    if any(is_cloudflare_ip(ip, cf_networks) for ip in ips):
        base["is_cloudflare"] = 1

    # Check if domain points to our infrastructure public IPs
    if known_public_ips:
        if cf_origin and cf_proxied == 1:
            base["points_to_us"] = 1 if cf_origin in known_public_ips else 0
        elif base["is_cloudflare"] == 0:
            base["points_to_us"] = 1 if any(ip in known_public_ips for ip in ips) else 0
        else:
            # Proxied by Cloudflare, but not in our configured Cloudflare API accounts -> origin hidden
            base["points_to_us"] = None

    # 4. HTTP/HTTPS probe
    http_res = probe_http(d, timeout=timeout)
    base["http_status"] = http_res["http_status"]
    base["http_scheme"] = http_res["http_scheme"]
    base["final_url"] = http_res["final_url"]
    base["latency_ms"] = http_res["latency_ms"]
    base["http_error"] = http_res["http_error"]

    if http_res["cf_header"]:
        base["is_cloudflare"] = 1

    # Check SSL cert expiry if HTTPS succeeded
    if http_res["http_scheme"] == "https":
        ssl_ok, ssl_exp = check_ssl_cert(d, timeout=min(timeout, 4))
        base["ssl_valid"] = ssl_ok
        base["ssl_expiry"] = ssl_exp

    # 5. Final status classification
    code = base["http_status"]
    if code is None:
        base["health_status"] = "origin_error"
    elif code in ORIGIN_ERROR_CODES or code >= 500:
        base["health_status"] = "origin_error"
    else:
        if base["is_cloudflare"]:
            base["health_status"] = "online_cf"
        elif base["points_to_us"] == 0:
            base["health_status"] = "external"
        else:
            base["health_status"] = "online_direct"

    return base


def upsert_health_result(conn, res):
    conn.execute(
        """INSERT INTO domain_health (
               domain, dns_status, resolved_ips, cname_target,
               is_cloudflare, cf_proxied, cf_origin, cf_zone, cf_account,
               http_status, http_scheme, final_url, latency_ms,
               ssl_valid, ssl_expiry, http_error, points_to_us,
               health_status, checked_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(domain) DO UPDATE SET
               dns_status=excluded.dns_status,
               resolved_ips=excluded.resolved_ips,
               cname_target=excluded.cname_target,
               is_cloudflare=excluded.is_cloudflare,
               cf_proxied=excluded.cf_proxied,
               cf_origin=excluded.cf_origin,
               cf_zone=excluded.cf_zone,
               cf_account=excluded.cf_account,
               http_status=excluded.http_status,
               http_scheme=excluded.http_scheme,
               final_url=excluded.final_url,
               latency_ms=excluded.latency_ms,
               ssl_valid=excluded.ssl_valid,
               ssl_expiry=excluded.ssl_expiry,
               http_error=excluded.http_error,
               points_to_us=excluded.points_to_us,
               health_status=excluded.health_status,
               checked_at=CURRENT_TIMESTAMP""",
        (
            res["domain"],
            res["dns_status"],
            res["resolved_ips"],
            res["cname_target"],
            res["is_cloudflare"],
            res["cf_proxied"],
            res["cf_origin"],
            res["cf_zone"],
            res["cf_account"],
            res["http_status"],
            res["http_scheme"],
            res["final_url"],
            res["latency_ms"],
            res["ssl_valid"],
            res["ssl_expiry"],
            res["http_error"],
            res["points_to_us"],
            res["health_status"],
        ),
    )


def check_single_domain(domain, db_path, timeout=6):
    """On-demand public health check for a single domain."""
    import inventory_store
    inventory_store.init_tables()

    conn = sqlite3.connect(db_path, timeout=30.0)
    known_public_ips, cf_map = load_context_from_db(conn)
    cf_networks = load_cloudflare_networks()

    res = evaluate_domain(domain, known_public_ips, cf_map, cf_networks, timeout=timeout)
    upsert_health_result(conn, res)
    conn.commit()
    row = conn.execute("SELECT checked_at FROM domain_health WHERE domain = ?", (res["domain"],)).fetchone()
    conn.close()
    res["checked_at"] = row[0] if row else None
    return res


def collect(config, db_path, max_workers=25, timeout=6, progress_cb=None):
    import inventory_store
    inventory_store.init_tables()

    conn = sqlite3.connect(db_path, timeout=30.0)
    known_public_ips, cf_map = load_context_from_db(conn)

    # Gather all unique domains from internal inventory + Cloudflare DNS records
    domains = set()
    for (d,) in conn.execute("SELECT DISTINCT domain FROM domain_map").fetchall():
        if d:
            domains.add(d.strip().lower())
    for d in cf_map.keys():
        domains.add(d)

    total = len(domains)
    if total == 0:
        conn.close()
        print("[health] No domains found to check.")
        return {"total": 0}

    print(f"[health] Checking public DNS, Cloudflare status, and HTTP/HTTPS for {total} unique domains (workers={max_workers}) ...")
    cf_networks = load_cloudflare_networks()

    counts = {
        "online_direct": 0,
        "online_cf": 0,
        "origin_error": 0,
        "external": 0,
        "offline": 0,
        "internal": 0,
        "wildcard": 0,
    }

    checked = 0
    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(evaluate_domain, d, known_public_ips, cf_map, cf_networks, timeout): d
            for d in sorted(domains)
        }
        for fut in as_completed(futures):
            try:
                res = fut.result()
                results.append(res)
                st = res["health_status"]
                counts[st] = counts.get(st, 0) + 1
            except Exception as e:
                d = futures[fut]
                print(f"  [WARN] Health check error for {d}: {e}")
            checked += 1
            if progress_cb:
                try:
                    progress_cb(checked, total)
                except Exception:
                    pass
            elif checked % 50 == 0 or checked == total:
                print(f"  [health] Progress: {checked}/{total} domains checked ...")

    for res in results:
        upsert_health_result(conn, res)

    # Remove stale rows from domain_health that are no longer in domain_map or cloudflare_dns_records
    if domains:
        existing_health = {r[0] for r in conn.execute("SELECT domain FROM domain_health").fetchall()}
        stale = existing_health - domains
        for s in stale:
            conn.execute("DELETE FROM domain_health WHERE domain = ?", (s,))

    conn.commit()
    conn.close()

    print(
        f"[health] Completed ({total} domains). "
        f"Online Direct: {counts['online_direct']} | "
        f"Online CF: {counts['online_cf']} | "
        f"Origin Error: {counts['origin_error']} | "
        f"External: {counts['external']} | "
        f"Offline/Dead: {counts['offline']} | "
        f"Internal: {counts['internal']} | "
        f"Wildcard: {counts['wildcard']}"
    )
    return {"total": total, **counts}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check public DNS, Cloudflare status, and HTTP/HTTPS health for all domains.")
    parser.add_argument("--workers", type=int, default=25, help="Concurrent worker threads (default: 25)")
    parser.add_argument("--timeout", type=int, default=6, help="HTTP/DNS timeout in seconds (default: 6)")
    parser.add_argument("--domain", type=str, default="", help="Check a single specific domain")
    args = parser.parse_args()

    with open("config.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    db = cfg.get("database_path", "inventory.db")

    if args.domain:
        res = check_single_domain(args.domain, db, timeout=args.timeout)
        import json
        print(json.dumps(res, indent=2))
    else:
        collect(cfg, db, max_workers=args.workers, timeout=args.timeout)
