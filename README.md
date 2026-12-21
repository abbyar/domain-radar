# 📡 Domain Radar

> **Multi-Hypervisor, Reverse Proxy, Control Panel & Public Health Inventory System**  
> *Trace and map web domains, Cloudflare DNS records, reverse proxies (Safeline WAF / Nginx Proxy Manager), and hosting control panels down to backend VMs/LXCs across Proxmox VE & VMware vSphere — with 2-way public reachability verification.*

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask%203.x-green.svg)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/Database-SQLite3-lightgrey.svg)](https://www.sqlite.org/)
[![Proxmox](https://img.shields.io/badge/Hypervisor-Proxmox%20VE-E57000.svg)](https://www.proxmox.com/)
[![VMware](https://img.shields.io/badge/Hypervisor-VMware%20vSphere%20%2F%20ESXi-0095D5.svg)](https://www.vmware.com/)
[![Cloudflare](https://img.shields.io/badge/DNS-Cloudflare%20API%20v4-F38020.svg)](https://www.cloudflare.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 📌 Why Domain Radar?

In medium-to-large infrastructure environments spanning dozens of **Proxmox VE** nodes, **VMware vCenter/ESXi** clusters, **Cloudflare DNS**, and multiple **WAFs / Reverse Proxies** (such as Chaitin Safeline WAF and Nginx Proxy Manager), tracking the exact origin, control panel, and live status of a domain is often challenging for SysAdmin & DevOps teams:

- *"Which VM or LXC is actually hosting `app.example.com`?"*
- *"Is this domain proxied through Cloudflare, protected by Safeline WAF, or forwarded via Nginx Proxy Manager?"*
- *"Which node is the proxy VM running on, and which internal IP is the backend web server using?"*
- *"Is the domain still publicly reachable with a valid SSL certificate, or is it a dead/orphan DNS record?"*
- *"Which hosting control panel (aaPanel, 1Panel, HestiaCP, CyberPanel, etc.) is installed on that VM, and on which port/path?"*

**Domain Radar** answers all of these questions instantly. It automatically discovers infrastructure topology from hypervisors, reverse proxies, guest web servers, control panels, and Cloudflare DNS, verifies live public reachability, stores everything in a fast local SQLite database, and presents it in a responsive, authenticated Web UI dashboard.

---

## ✨ Key Features

- 🖥️ **Multi-Hypervisor Support**:
  - **Proxmox VE**: Automated hypervisor onboarding via SSH (supporting both SSH keys and password authentication), creation of a dedicated read-only `inventory@pve` user (`PVEAuditor` & `AgentMonitor`), automated API token provisioning, VM (QEMU) & Container (LXC) inventory, and multi-NIC local/public IP resolution.
  - **VMware vSphere & ESXi Standalone**: Uses `pyvmomi` to automatically retrieve all VMs and guest IPs across vCenter clusters and standalone ESXi hosts.
- 🛡️ **Reverse Proxy & WAF Discovery (API + Zero-Config LXC Auto-Detection)**:
  - **Chaitin Safeline WAF**: Reads protected domains and backend upstreams via Open API (v6.6.0+) **or** automatically from LXC containers via Proxmox hypervisor `pct exec` (no API token required).
  - **Nginx Proxy Manager (NPM)**: Extracts proxy hosts, domain lists, and forward targets via REST API (JWT auth) **or** automatically from LXC containers via `pct exec`.
- 🔍 **Direct Web Server & Hosting Control Panel Auto-Discovery**:
  - Scans **Nginx**, **Apache**, and **aaPanel** virtual host configurations (`server_name` / `ServerName`) on LXC containers via hypervisor `pct exec` (zero guest SSH credentials needed) and on QEMU/VMware VMs via SSH.
  - **Automatic Control Panel Detection**: Automatically discovers **11 hosting control panels** (`aaPanel`, `1Panel`, `HestiaCP`, `CyberPanel`, `CloudPanel`, `cPanel / WHM`, `DirectAdmin`, `Plesk`, `Webmin`, `FastPanel`, `ISPConfig`) along with their scheme (`http`/`https`), port, security entrance path, and bound domain.
  - Supports **Manual Overrides** for isolated VMs or DMZ hosts without direct SSH access.
- ☁️ **Cloudflare DNS Sync & 2-Way Public Health Verification**:
  - **Cloudflare API v4 Collector**: Syncs `A`, `AAAA`, and `CNAME` records across multiple read-only Cloudflare accounts, tracks orange-cloud proxy status, exposes real origin IPs behind Cloudflare, and flags orphan Cloudflare DNS records not mapped to internal infrastructure.
  - **Public Reachability & Health Probe**: Queries public DNS via DNS-over-HTTPS (Cloudflare `1.1.1.1` → Google `8.8.8.8` → system DNS) to bypass split-horizon DNS, probes HTTP/HTTPS status, latency, and SSL certificate validity/expiry, matches resolved/origin IPs against infrastructure IPs, and classifies domains into `online_direct`, `online_cf`, `origin_error`, `external`, `offline`, `internal`, and `wildcard`.
- 🔗 **End-to-End Topology Tracing**:
  - Connects the full path: `Public DNS / Cloudflare` ➔ `WAF / Proxy Host` ➔ `Backend VM & Control Panel` ➔ `Hypervisor Node & VMID`.
  - Supports exact domain matching and wildcard patterns (`*.domain.com`).
- 🗄️ **Database-Backed Inventory Management (Web UI & CLI)**:
  - Manage all Proxmox, VMware, Safeline, NPM, Cloudflare, Manual Override, and SSH Default entries directly in SQLite (`inventory.db`) via the Web UI modal (with real-time **Test Connection** & SSH key file browser/uploader) or interactive CLI (`manage_inventory.py`), with automatic migration and re-import from `config.yaml`.
- ⚡ **Authenticated Web UI, REST API & Background Service**:
  - Responsive dashboard with animated radar graphic, instant search, source & health filters, dark/light theme, status cards, auto-discovered control panel links, and per-domain or bulk health checks.
  - One-click **Rescan** with real-time progress banner and modes (`Full`, `Quick`, `Panels Only`).
  - Built-in login authentication with dynamic password management (`auth_users` table).
  - Cross-platform pipeline runners (`run_all.py`, `.bat`, `.ps1`, `.sh`) and Windows background service / auto-start manager (`manage_autostart.ps1`, `run_web_bg.py`).

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph HYPERVISORS ["Hypervisors & Infrastructure"]
        PVE["Proxmox VE Cluster & Standalone<br/>(API port 8006 / SSH pct exec)"]
        VMW["VMware vCenter & ESXi<br/>(vSphere API port 443)"]
        VMS["Guest VMs & LXCs<br/>(Nginx, Apache, Control Panels)"]
    end

    subgraph PROXIES ["Reverse Proxies, WAF & External DNS"]
        SL["Safeline WAF<br/>(Open API 9443 / LXC Auto-Detect)"]
        NPM["Nginx Proxy Manager<br/>(REST API 81 / LXC Auto-Detect)"]
        CF["Cloudflare DNS<br/>(API v4 Read-Only)"]
        PUB["Public Internet<br/>(DoH 1.1.1.1 / 8.8.8.8 & HTTP/SSL)"]
    end

    subgraph COLLECTORS ["9-Step Discovery Pipeline (run_all.py)"]
        C_ONB["onboard_proxmox_nodes.py<br/>(Auto SSH & Token Provisioning)"]
        C_PVE["collector_proxmox.py"]
        C_VMW["collector_vmware.py"]
        C_SL["collector_safeline.py"]
        C_NPM["collector_npm.py"]
        C_DOM["collector_domains.py<br/>(Web Vhosts, Proxies & Control Panels)"]
        C_CF["collector_cloudflare.py"]
        C_HLT["collector_health.py<br/>(2-Way Public Reachability)"]
    end

    subgraph STORAGE ["Local Storage & Management"]
        DB[("SQLite Database<br/>(inventory.db)")]
        CRED[("credentials.yaml<br/>(Read-Only PVE Tokens)")]
        INV["inventory_store.py &<br/>manage_inventory.py"]
    end

    subgraph PRESENTATION ["User Interface & API"]
        WEB["Flask Web Application<br/>(app.py - port 5000 / 5001)"]
        UI["Authenticated Web Dashboard<br/>(Search, Health, Panels, Inventory, Rescan)"]
        API["REST API<br/>(/api/search, /api/stats, /api/health-check, /api/inventory/*)"]
    end

    PVE -->|Provision Token| C_ONB
    C_ONB -->|Save Tokens| CRED
    CRED -->|Read Tokens| C_PVE
    PVE -->|PVE API| C_PVE
    VMW -->|pyvmomi API| C_VMW
    SL -->|Open API| C_SL
    NPM -->|REST API| C_NPM
    VMS -->|pct exec / SSH| C_DOM
    CF -->|API v4| C_CF
    PUB -->|DoH & HTTP/SSL Probe| C_HLT

    C_PVE --> DB
    C_VMW --> DB
    C_SL --> DB
    C_NPM --> DB
    C_DOM --> DB
    C_CF --> DB
    C_HLT --> DB
    INV <--> DB

    DB --> WEB
    WEB --> UI
    WEB --> API
```

---

## 📁 Directory Structure

```text
domain-radar/
├── app.py                      # Flask Web App (Auth, Web UI, REST API, Rescan & Health Workers)
├── collector_cloudflare.py     # Cloudflare API v4 DNS Records Collector (A, AAAA, CNAME)
├── collector_domains.py        # LXC (pct exec) & VM (SSH) Scanner for Vhosts, Proxies & Control Panels
├── collector_health.py         # 2-Way Public DNS (DoH), Cloudflare & HTTP/SSL Health Checker
├── collector_npm.py            # Nginx Proxy Manager Collector (REST API)
├── collector_proxmox.py        # Proxmox VE Collector (VM/LXC & Multi-NIC IP extraction)
├── collector_safeline.py       # Chaitin Safeline WAF Collector (Open API)
├── collector_vmware.py         # VMware vCenter & ESXi Standalone Collector (pyvmomi)
├── config.example.yaml         # Configuration template
├── config.yaml                 # Active configuration (DO NOT commit to Git)
├── credentials.yaml            # Proxmox API tokens (auto-generated, DO NOT commit)
├── db/
│   └── schema.sql              # SQLite schema (VMs, domains, panels, CF DNS, health, inventory, auth)
├── init_db.py                  # SQLite database initialization, WAL setup & schema migrations
├── inventory.db                # SQLite database storing inventory & config (DO NOT commit)
├── inventory_store.py          # Database-backed inventory CRUD, connection tests & YAML migration
├── manage_autostart.ps1        # Windows Task Scheduler / Startup background service manager
├── manage_inventory.py         # Interactive CLI console for managing hosts & running checks
├── onboard_proxmox_nodes.py    # Automated SSH onboarding for Proxmox hosts
├── requirements.txt            # Python dependencies
├── run_all.bat                 # One-click pipeline runner for Windows Command Prompt
├── run_all.ps1                 # Pipeline runner for Windows PowerShell
├── run_all.py                  # Main cross-platform 9-step Python pipeline runner
├── run_all.sh                  # Shell pipeline runner for Linux / macOS (cron-friendly)
├── run_web_bg.py               # Headless background launcher for Web UI (pythonw.exe)
├── start_web.bat               # Windows CMD launcher for Web UI
├── start_web.ps1               # Windows PowerShell launcher for Web UI
└── templates/
    ├── index.html              # Web Dashboard (radar UI, search, health, panels, inventory modal)
    └── login.html              # Authentication login page
```

---

## 🚀 Installation & Setup Guide

### 1. Prerequisites
- **Python 3.9** or newer
- Network connectivity to:
  - Proxmox VE hosts (API port `8006`, SSH port `22` for onboarding & LXC `pct exec` scanning)
  - VMware vCenter / ESXi (HTTPS port `443`)
  - Safeline WAF (HTTPS port `9443`, optional if auto-detected via LXC)
  - Nginx Proxy Manager (HTTP/HTTPS port `81`, optional if auto-detected via LXC)
  - Guest VMs reachable via SSH (port `22`, for QEMU/VMware vhost & panel scanning)
  - Internet access for Cloudflare API v4 and public DoH/HTTP health probes (optional)

### 2. Clone Repository & Setup Virtual Environment
```bash
# Clone repository
git clone https://github.com/abbyar/domain-radar.git
cd domain-radar

# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Linux / macOS:
source venv/bin/activate
# On Windows PowerShell:
.\venv\Scripts\Activate.ps1
# On Windows Command Prompt:
.\venv\Scripts\activate.bat

# Install dependencies
pip install -r requirements.txt
```

### 3. Initialize Database
Initialize the SQLite database schema and tables:
```bash
python init_db.py
```
*(Or manually via SQLite CLI: `sqlite3 inventory.db < db/schema.sql`)*

---

## ⚙️ Configuration (`config.yaml`)

You can configure hosts either through the **Web UI Inventory Modal**, the **Interactive CLI (`manage_inventory.py`)**, or via `config.yaml` (which automatically migrates into SQLite on first run).

Copy the configuration template:
```bash
cp config.example.yaml config.yaml
```

Edit `config.yaml` to match your environment:

```yaml
database_path: "inventory.db"
# port: 5000                  # Web UI port (default: 5000, auto-falls back to 5001 if in use)

# 1. Web UI Authentication
auth:
  enabled: true
  username: "admin"
  password: "YOUR_STRONG_PASSWORD"    # Plain text or Werkzeug hash (seeded to DB on first run)
  session_secret: "change-me-secret"  # Flask session cookie secret
  session_lifetime_days: 7

# 2. Proxmox VE Hosts
# Fill SSH info here. API tokens are generated AUTOMATICALLY by onboard_proxmox_nodes.py
# and stored securely in credentials.yaml (read-only PVEAuditor role).
proxmox_hosts:
  - name: "pve-node-01"
    api_host: "10.0.0.1"          # Host/IP for API access (port 8006)
    ssh_host: "10.0.0.1"          # Host/IP for onboarding & LXC pct exec scanning
    ssh_user: "root"
    ssh_key_path: "~/.ssh/id_rsa_inventory"
    ssh_port: 22
    verify_ssl: false

# 3. Default SSH Credentials for Scanning Virtual Hosts & Control Panels on Guest VMs
ssh_default:
  user: "root"
  key_path: "~/.ssh/id_rsa_inventory"
  port: 22
  timeout: 8

# 4. Chaitin Safeline WAF Instances (Open API)
safeline_hosts:
  - local_ip: "10.0.5.10"         # VM/LXC IP hosting Safeline
    api_base: "https://10.0.5.10:9443"
    api_token: "YOUR_SAFELINE_API_TOKEN"

# 5. Nginx Proxy Manager Instances (REST API)
npm_hosts:
  - local_ip: "10.0.5.15"         # VM/LXC IP hosting NPM
    api_base: "http://10.0.5.15:81"
    username: "admin@example.com"
    password: "your_npm_password"
    verify_ssl: false

# 6. VMware vCenter / ESXi Standalone Hosts
vmware_hosts:
  - name: "vcenter-cluster"
    host: "10.0.0.10"
    user: "readonly-user@vsphere.local"
    password: "your_vcenter_password"
    port: 443
    verify_ssl: false
  - name: "esxi-standalone"
    host: "192.168.1.50"
    user: "root"
    password: "your_esxi_password"
    port: 443
    verify_ssl: false

# 7. Cloudflare API Accounts (Optional - for 2-way DNS sync & origin IP resolution)
# Create a Read-Only API Token with: Zone -> Zone -> Read, Zone -> DNS -> Read
cloudflare_accounts:
  - name: "cloudflare-prod"
    api_token: "YOUR_CLOUDFLARE_READONLY_API_TOKEN"
    account_id: ""                # Optional; leave blank to read all zones accessible to the token

# 8. Manual Overrides (Optional)
# For isolated VMs without SSH access where domain mappings should be tracked manually
manual_overrides:
  - domain: "internal-service.local"
    source_type: "nginx"
    found_on_ip: "10.10.5.20"
```

---

## 🚦 Usage Workflow

### Step 1: Onboard Proxmox Nodes (Run Once per New Host)
Connects via SSH to each Proxmox host to create the dedicated read-only user `inventory@pve` (`PVEAuditor` & `AgentMonitor` roles) and generate API tokens:
```bash
python onboard_proxmox_nodes.py
```
> [!NOTE]
> Tokens are saved into `credentials.yaml`. Proxmox VM/LXC inventory collection communicates solely through the Proxmox REST API. SSH to Proxmox hosts is only reused during Step 7 (`collector_domains.py`) if you want zero-credential `pct exec` scanning of LXC containers.

### Step 2: Run the 9-Step Data Collection Pipeline
Execute the complete inventory pipeline with a single command:

```bash
# Run all 9 steps (DB init, PVE onboard, PVE, VMware, Safeline, NPM, SSH/LXC domains & panels, Cloudflare, Public Health)
python run_all.py

# Fast Mode: Skip SSH/LXC domain & control panel scan
python run_all.py --skip-ssh

# Skip public DNS & HTTP/SSL health probes
python run_all.py --skip-health

# Auto-Serve Mode: Launch Web UI automatically after sync completes
python run_all.py --serve
```

**Or use platform-specific runners:**
- **Windows (CMD)**: `run_all.bat`
- **Windows (PowerShell)**: `.\run_all.ps1`
- **Linux / macOS**: `./run_all.sh`

### Step 3: Launch Web Dashboard
```bash
python app.py
```
*(Or on Windows: `start_web.bat` / `.\start_web.ps1`)*

Open your browser and navigate to:  
👉 **`http://localhost:5000`** *(automatically falls back to port **`5001`** if port `5000` is occupied, or uses the configured `port` / `PORT` environment variable)*

---

## 🗄️ Inventory Management (Web UI & CLI Console)

You do not need to edit long `config.yaml` files manually. All host entries and credentials are stored and managed directly in **SQLite (`inventory.db`)** through two interfaces:

### 1. Web UI Inventory Modal ("Inventory" Button)
From the Domain Radar dashboard:
1. Click the **`Inventory`** button in the top header (or via the gear menu `⚙️` → **Manage Inventory**).
2. Manage each category in dedicated tabs:
   - **Proxmox VE**: Add/Edit nodes, API host, SSH host/port, SSH key (with built-in **File Browser & Key Uploader**), or SSH password authentication.
   - **VMware**: Add vCenter clusters or standalone ESXi hosts.
   - **Safeline WAF**: Register local IP, Open API URL, and API token (plus view auto-discovered LXC instances).
   - **Nginx Proxy Manager**: Register local IP, admin URL (port `81`), email & password (plus view auto-discovered LXC instances).
   - **Cloudflare**: Add read-only Cloudflare API accounts (`Zone:Read` + `DNS:Read`) for 2-way DNS verification.
   - **Control Panels**: View all auto-discovered hosting control panels (`aaPanel`, `1Panel`, `HestiaCP`, `CyberPanel`, `CloudPanel`, `cPanel`, `Plesk`, `DirectAdmin`, `Webmin`, `FastPanel`, `ISPConfig`) with direct clickable URLs.
   - **Manual Overrides**: Track static domain-to-IP mappings for isolated VMs.
   - **SSH Default**: Configure default SSH user, port, timeout, and private key path.
3. **Real-Time Test Connection**: Every host row includes a **`Test`** button to verify API/SSH connectivity live from the browser.
4. **Sync from `config.yaml`**: Re-import and overwrite database inventory from `config.yaml` whenever needed.

### 2. Interactive CLI Console (`manage_inventory.py`)
For terminal / SSH administration:
```bash
python manage_inventory.py
```
Available interactive menu options:
- `[1]` Manage Proxmox VE Hosts (List, Add, Edit, Delete, Test Connection)
- `[2]` Manage VMware Hosts (vCenter & ESXi)
- `[3]` Manage Safeline WAF Instances
- `[4]` Manage Nginx Proxy Manager (NPM) Instances
- `[5]` Manage Manual Overrides
- `[6]` Manage Default SSH Settings
- `[7]` Test All Host Connections (Automated Health Check across all nodes)
- `[8]` Run Discovery Pipeline (`run_all.py`)
- `[9]` Re-import from `config.yaml` (Overwrite DB)

---

## 🔐 Web UI Authentication & Dynamic Password Management

By default, access to the Web UI dashboard and REST API is protected with session-based login authentication:
- **Default Username**: `admin`
- **Default Password**: `adminpassword`

Credentials and Werkzeug password hashes are stored dynamically in SQLite (`auth_users` table).

**Settings Gear Button (`⚙️`)**:
On the dashboard header, click the gear icon next to the theme toggle:
- 🔑 **Change Password**: Update your password dynamically on the fly without restarting the service or editing config files.
- 🚪 **Logout**: Terminate your active session and redirect to `/login`.

> [!TIP]
> You can also override credentials via environment variables:  
> `DOMAIN_RADAR_AUTH_USER="admin" DOMAIN_RADAR_AUTH_PASS="your_password" python app.py`

---

## ⏰ Automation, Scheduling & Background Service

### Windows Background Service & Auto-Start (`manage_autostart.ps1`)
Run the Web UI silently in the background via `pythonw.exe` (logging to `web.log` with PID tracking in `.web.pid`) and auto-start on Windows logon via Task Scheduler (with automatic fallback to the Startup folder if UAC is restricted):

```powershell
# Install auto-start and start immediately in background
.\manage_autostart.ps1 install

# Check service and auto-start status
.\manage_autostart.ps1 status

# Start / Stop / Restart background service
.\manage_autostart.ps1 start
.\manage_autostart.ps1 stop
.\manage_autostart.ps1 restart

# Remove auto-start and stop service
.\manage_autostart.ps1 uninstall
```

### Linux Crontab (Scheduled Discovery Sync)
```bash
chmod +x /opt/domain-radar/run_all.sh
crontab -e
```
Add the following line to synchronize every hour:
```cron
0 * * * * cd /opt/domain-radar && ./run_all.sh >> /var/log/domain-radar-sync.log 2>&1
```

### Linux Systemd Service (Web UI)
Create `/etc/systemd/system/domain-radar.service`:
```ini
[Unit]
Description=Domain Radar Web Dashboard
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/domain-radar
ExecStart=/opt/domain-radar/venv/bin/python /opt/domain-radar/app.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```
Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now domain-radar
```

---

## 🔒 Security Guidelines

Before pushing this repository to public or private Git remotes, ensure no credentials or local databases are committed:

1. **Verify `.gitignore` excludes**:
   - `config.yaml` *(internal IPs, API tokens, and passwords)*
   - `credentials.yaml` *(auto-generated Proxmox API tokens)*
   - `inventory.db` / `*.db` *(internal VM, IP, domain, and panel topology)*
   - `scan.log`, `web.log`, `.web.pid`, `.session_secret`
2. **If files were accidentally tracked locally**, untrack them before pushing:
   ```bash
   git rm --cached config.yaml credentials.yaml inventory.db
   git commit -m "chore: remove sensitive configuration and local database from git tracking"
   ```
3. **Principle of Least Privilege**:
   - Proxmox uses the read-only **`PVEAuditor`** role (cannot create, alter, or delete VMs).
   - VMware accounts only need **Read-Only** vSphere permissions.
   - Cloudflare API tokens only need **Zone:Read** and **DNS:Read** permissions.

---

## 🔌 REST API Documentation

All API endpoints require an authenticated session when `auth.enabled` is `true`.

### 1. Domain Search
- **Endpoint**: `GET /api/search?domain=<query>`
- **Example Request**: `GET /api/search?domain=api.example.com`
- **Example Response**:
  ```json
  [
    {
      "domain": "api.example.com",
      "source_type": "safeline",
      "is_proxy": true,
      "proxy_type": "safeline",
      "proxy_vm": {
        "proxmox_host": "pve-node-01",
        "node": "pve-node-01",
        "vmid": 105,
        "name": "safeline-waf-prod",
        "vm_type": "lxc",
        "local_ip": "10.0.5.10",
        "public_ip": "103.x.x.x",
        "status": "running"
      },
      "backend_ip": "10.0.10.45",
      "backend_port": "8080",
      "backend_vm": {
        "proxmox_host": "vcenter-cluster",
        "node": "esxi-compute-02",
        "vmid": 2041,
        "name": "api-backend-app",
        "vm_type": "vmware",
        "local_ip": "10.0.10.45",
        "public_ip": null,
        "status": "running"
      }
    }
  ]
  ```

### 2. Inventory & Health Statistics
- **Endpoint**: `GET /api/stats`
- **Example Response**:
  ```json
  {
    "total_vms": 128,
    "total_domains": 452,
    "safeline_domains": 210,
    "npm_domains": 180,
    "safeline_proxy_vms": 2,
    "npm_proxy_vms": 3,
    "total_proxy_vms": 5,
    "cf_records": 320,
    "cf_orphan": 14,
    "health_online": 398,
    "health_cloudflare": 245,
    "health_offline": 18,
    "health_origin_error": 6,
    "health_external": 12,
    "health_checked_at": "2026-04-01 10:15:32"
  }
  ```

### 3. Trigger Rescan & Check Status
- **Trigger**: `POST /api/rescan` (or `GET /api/rescan`)
  - **Body (JSON)**: `{"mode": "full"}` — supports `"full"`, `"quick"` (skips SSH/LXC scan), or `"panels"` (scans control panels & domains via SSH/LXC only). Also accepts `{"skip_ssh": true}`.
- **Status**: `GET /api/rescan/status`
  ```json
  {
    "is_running": true,
    "status": "running",
    "current_step": "Collect Proxmox VM/LXC & IP Data (Local & Public)",
    "step_index": 3,
    "total_steps": 9,
    "duration": 4.2,
    "error": null,
    "skip_ssh": false
  }
  ```

### 4. Public Health & Cloudflare Verification
- **Run Bulk Check**: `POST /api/health-check` (Body: `{"sync_cf": true}`)
- **Bulk Check Status**: `GET /api/health-check/status`
- **Check Single Domain**: `POST /api/health-check/domain` (Body: `{"domain": "app.example.com"}`)

### 5. Inventory & Auth Management Endpoints
| Endpoint | Methods | Description |
| :--- | :--- | :--- |
| `/api/inventory/summary` | `GET` | Summary of all configured inventory sources & SSH defaults |
| `/api/inventory/proxmox` | `GET`, `POST` | List or add Proxmox hosts (`PUT`/`DELETE` at `/<id>`, `POST` at `/test`) |
| `/api/inventory/vmware` | `GET`, `POST` | List or add VMware hosts (`PUT`/`DELETE` at `/<id>`, `POST` at `/test`) |
| `/api/inventory/safeline` | `GET`, `POST` | List or add Safeline instances (`PUT`/`DELETE` at `/<id>`, `POST` at `/test`) |
| `/api/inventory/npm` | `GET`, `POST` | List or add NPM instances (`PUT`/`DELETE` at `/<id>`, `POST` at `/test`) |
| `/api/inventory/cloudflare` | `GET`, `POST` | List or add Cloudflare accounts (`PUT`/`DELETE` at `/<id>`, `POST` at `/test`) |
| `/api/inventory/panels` | `GET` | List all auto-discovered hosting control panels across VMs/LXCs |
| `/api/inventory/overrides` | `GET`, `POST` | List or add manual domain overrides (`DELETE` at `/<id>`) |
| `/api/inventory/ssh-default` | `GET`, `POST` | Get or update default SSH settings |
| `/api/inventory/import-yaml` | `POST` | Re-import configuration from `config.yaml` into SQLite |
| `/api/auth/change-password` | `POST` | Dynamically update the current user's password |

---

## 🛠️ Technical Notes & Considerations

- **QEMU VM IP Detection**: Requires `qemu-guest-agent` installed and running inside guest VMs for network reporting to Proxmox VE.
- **LXC Container IP & Config Detection**: Utilizes Proxmox API `/interfaces` (PVE ≥ 7.3) with fallback to `net0` config parsing, and scans web configs/control panels directly via hypervisor `pct exec`.
- **VMware IP Detection**: Requires VMware Tools installed on guest OS for `guest.ipAddress` and `guest.net` property population.
- **Safeline WAF**: Verified with Safeline Community/Enterprise Open API ≥ 6.6.0, plus automatic LXC config parsing (`/data/safeline/resources/nginx/sites-enabled/IF_backend_*`).
- **Nginx Proxy Manager**: Uses `/api/nginx/proxy-hosts`, plus automatic LXC config parsing (`/data/nginx/proxy_host/*.conf`).
- **Cloudflare & Public Health**: Uses DNS-over-HTTPS (`1.1.1.1` / `8.8.8.8`) with built-in fallback Cloudflare IPv4/IPv6 CIDR ranges so reachability results reflect the public internet rather than local split-horizon DNS.

---

## 🤝 Contributing

Contributions are welcome! Please open an Issue or submit a Pull Request to:
- Add collectors for additional hypervisors (e.g., OpenStack, Harvester, Nutanix AHV).
- Add collectors for other reverse proxies (e.g., Traefik, Caddy, Kong, Cloudflare Tunnels).
- Improve dashboard visualization or query performance.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
