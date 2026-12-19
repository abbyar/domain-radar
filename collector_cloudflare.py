"""
Collect DNS records (A, AAAA, CNAME) and proxy status from Cloudflare API v4.
Requires a read-only Cloudflare API Token with permissions:
  - Zone -> Zone -> Read
  - Zone -> DNS  -> Read
"""
import sqlite3
import yaml
import requests

CF_API_BASE = "https://api.cloudflare.com/client/v4"
SUPPORTED_TYPES = ("A", "AAAA", "CNAME")


def _cf_get_paginated(url, headers, params=None, timeout=15):
    """Fetch all pages from a Cloudflare v4 paginated endpoint."""
    results = []
    page = 1
    base_params = dict(params or {})
    base_params.setdefault("per_page", 100)

    while True:
        req_params = dict(base_params)
        req_params["page"] = page
        resp = requests.get(url, headers=headers, params=req_params, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
        if not payload.get("success", False):
            errs = "; ".join(e.get("message", str(e)) for e in payload.get("errors", []))
            raise RuntimeError(f"Cloudflare API error: {errs or 'Unknown error'}")

        batch = payload.get("result") or []
        results.extend(batch)

        info = payload.get("result_info") or {}
        total_pages = int(info.get("total_pages") or 1)
        if page >= total_pages or not batch:
            break
        page += 1

    return results


def fetch_zones(api_token, account_id=""):
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }
    params = {"per_page": 50, "status": "active"}
    if account_id:
        params["account.id"] = account_id
    return _cf_get_paginated(f"{CF_API_BASE}/zones", headers, params=params)


def fetch_dns_records(api_token, zone_id):
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }
    records = []
    for rtype in SUPPORTED_TYPES:
        try:
            batch = _cf_get_paginated(
                f"{CF_API_BASE}/zones/{zone_id}/dns_records",
                headers,
                params={"type": rtype, "per_page": 100},
            )
            records.extend(batch)
        except Exception as e:
            print(f"    [WARN] Failed fetching {rtype} records for zone {zone_id}: {e}")
    return records


def collect(config, db_path):
    import inventory_store
    inventory_store.init_tables()

    accounts = inventory_store.get_cloudflare_accounts() or config.get("cloudflare_accounts", []) or []
    if not accounts:
        print("[cloudflare] Skipped: no Cloudflare API accounts configured.")
        return {"accounts": 0, "zones": 0, "records": 0, "proxied": 0}

    conn = sqlite3.connect(db_path, timeout=30.0)
    cur = conn.cursor()

    total_zones = 0
    total_records = 0
    total_proxied = 0

    for acc in accounts:
        acc_name = str(acc.get("name", "cloudflare")).strip()
        api_token = str(acc.get("api_token", "")).strip()
        account_id = str(acc.get("account_id") or "").strip()

        if not api_token:
            print(f"[cloudflare] Skipping '{acc_name}': empty api_token.")
            continue

        print(f"[cloudflare] Syncing account '{acc_name}' ...")
        try:
            zones = fetch_zones(api_token, account_id=account_id)
        except Exception as e:
            print(f"  [ERROR] Failed to fetch zones for '{acc_name}': {e}")
            continue

        # Clear old records ONLY for this account so other accounts stay intact
        cur.execute("DELETE FROM cloudflare_dns_records WHERE account_name = ?", (acc_name,))

        acc_records = 0
        acc_proxied = 0
        for z in zones:
            zone_id = z.get("id", "")
            zone_name = (z.get("name") or "").strip().lower()
            if not zone_id or not zone_name:
                continue
            total_zones += 1

            try:
                dns_records = fetch_dns_records(api_token, zone_id)
            except Exception as e:
                print(f"  [WARN] Zone '{zone_name}' skipped: {e}")
                continue

            for rec in dns_records:
                rec_id = rec.get("id", "")
                domain = (rec.get("name") or "").strip().lower().rstrip(".")
                rtype = (rec.get("type") or "").strip().upper()
                content = (rec.get("content") or "").strip().rstrip(".")
                proxied = 1 if rec.get("proxied") else 0
                ttl = int(rec.get("ttl") or 1)

                if not domain or not content or rtype not in SUPPORTED_TYPES:
                    continue

                cur.execute(
                    """INSERT INTO cloudflare_dns_records
                       (account_name, zone_id, zone_name, record_id, domain, record_type, content, proxied, ttl, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                       ON CONFLICT(zone_id, record_id) DO UPDATE SET
                           account_name=excluded.account_name,
                           zone_name=excluded.zone_name,
                           domain=excluded.domain,
                           record_type=excluded.record_type,
                           content=excluded.content,
                           proxied=excluded.proxied,
                           ttl=excluded.ttl,
                           updated_at=CURRENT_TIMESTAMP""",
                    (acc_name, zone_id, zone_name, rec_id, domain, rtype, content, proxied, ttl),
                )
                acc_records += 1
                total_records += 1
                if proxied:
                    acc_proxied += 1
                    total_proxied += 1

        print(f"  '{acc_name}': {len(zones)} zones, {acc_records} DNS records ({acc_proxied} proxied)")

    conn.commit()
    conn.close()
    print(f"[cloudflare] Completed. {total_zones} zones, {total_records} records ({total_proxied} proxied).")
    return {
        "accounts": len(accounts),
        "zones": total_zones,
        "records": total_records,
        "proxied": total_proxied,
    }


if __name__ == "__main__":
    with open("config.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    collect(cfg, cfg.get("database_path", "inventory.db"))
