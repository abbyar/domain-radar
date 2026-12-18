"""
Background launcher for Domain Radar Web UI (intended to run via pythonw.exe).
- Prevents duplicate instances by checking the configured port first.
- Redirects stdout/stderr to web.log so logs remain inspectable without a console window.
- Stores current PID in .web.pid for clean stop/restart.
"""
import atexit
import datetime
import os
import socket
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)

LOG_PATH = os.path.join(BASE_DIR, "web.log")
PID_PATH = os.path.join(BASE_DIR, ".web.pid")


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def cleanup_pid():
    try:
        if os.path.exists(PID_PATH):
            with open(PID_PATH, "r", encoding="utf-8") as f:
                if f.read().strip() == str(os.getpid()):
                    os.remove(PID_PATH)
    except OSError:
        pass


def main():
    log_file = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
    sys.stdout = log_file
    sys.stderr = log_file

    import app as domain_radar_app

    target_port = int(os.environ.get("PORT") or domain_radar_app.CONFIG.get("port") or 5001)
    target_host = os.environ.get("HOST") or domain_radar_app.CONFIG.get("host") or "0.0.0.0"

    if is_port_in_use(target_port):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{ts}] Domain Radar already running on port {target_port}; skipping duplicate start.")
        return

    with open(PID_PATH, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    atexit.register(cleanup_pid)

    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] Starting Domain Radar Web UI in background (PID={os.getpid()}) on http://{target_host}:{target_port}")

    domain_radar_app.app.run(host=target_host, port=target_port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
