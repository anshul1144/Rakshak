"""
AEGIS - AI Cyber Threat Operations Center Launcher
===================================================
Launches backend ASGI telemetry & ML services, frontend dashboard engine,
and displays the dashboard in a dedicated native desktop application window
(NOT inside a web browser page/tab).
"""

import os
import sys
import time
import socket
import urllib.request
import subprocess
import signal

try:
    import psutil
except ImportError:
    psutil = None

try:
    import webview
except ImportError:
    webview = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

BACKEND_URL = "http://127.0.0.1:8000"
BACKEND_HEALTH_URL = f"{BACKEND_URL}/db/status"
FRONTEND_URL = "http://127.0.0.1:3000"

backend_proc = None
frontend_proc = None
_cleaned_up = False


def is_port_in_use(port):
    """Check if a local TCP port is already in use."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.15)
        return s.connect_ex(('127.0.0.1', port)) == 0


def free_port(port):
    """Safely terminate any orphaned process occupying the target port."""
    if not is_port_in_use(port):
        return
    print(f"[*] Port {port} is occupied by an earlier session. Freeing port...")
    if psutil:
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                for conn in proc.net_connections(kind='inet'):
                    if conn.laddr.port == port:
                        print(f"[*] Terminating orphaned PID {proc.pid} ({proc.name()})...")
                        proc.kill()
                        time.sleep(0.4)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    elif sys.platform == "win32":
        try:
            output = subprocess.check_output(f"netstat -ano | findstr :{port}", shell=True, text=True)
            for line in output.strip().splitlines():
                parts = line.strip().split()
                if len(parts) >= 5 and f":{port}" in parts[1]:
                    pid = parts[-1]
                    subprocess.run(f"taskkill /F /PID {pid}", shell=True, capture_output=True)
        except Exception:
            pass


def terminate_process_tree(proc):
    """Recursively terminate a process and all of its spawned child processes."""
    if not proc:
        return
    try:
        if psutil:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
            for child in children:
                try:
                    child.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            parent.kill()
        else:
            if sys.platform == "win32":
                subprocess.run(f"taskkill /F /T /PID {proc.pid}", shell=True, capture_output=True)
            else:
                proc.terminate()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def start_backend():
    """Start Django ASGI backend server with SQLite ORM and ML engines."""
    global backend_proc
    print("[+] Starting Aegis Backend Engine (SQLite ORM + Telemetry + ML)...")

    # Run database migrations silently
    try:
        subprocess.run(
            [sys.executable, "manage.py", "migrate"],
            cwd=BACKEND_DIR,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    except Exception as e:
        print(f"[-] Migration note: {e}")

    # Start Django ASGI server on port 8000
    cmd = [
        sys.executable, "-m", "uvicorn",
        "aegis_backend.asgi:application",
        "--host", "127.0.0.1",
        "--port", "8000",
        "--log-level", "warning"
    ]
    backend_proc = subprocess.Popen(cmd, cwd=BACKEND_DIR)
    return backend_proc


def start_frontend():
    """Start React Frontend (Vite Dev Server or compiled distribution)."""
    global frontend_proc
    
    # Check if npm is available and node_modules exists
    has_npm = False
    try:
        check = subprocess.run(["cmd.exe", "/c", "npm --version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        has_npm = (check.returncode == 0)
    except Exception:
        has_npm = False

    node_modules_dir = os.path.join(FRONTEND_DIR, "node_modules")
    dist_dir = os.path.join(FRONTEND_DIR, "dist")

    if has_npm and os.path.isdir(node_modules_dir):
        print("[+] Starting React Frontend Dev Server (Vite on :3000)...")
        frontend_proc = subprocess.Popen(
            ["cmd.exe", "/c", "npm run dev"],
            cwd=FRONTEND_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    elif os.path.isdir(dist_dir):
        print("[+] Serving compiled React Dashboard from dist/ on :3000...")
        cmd = [sys.executable, "-m", "http.server", "3000", "--directory", dist_dir]
        frontend_proc = subprocess.Popen(
            cmd,
            cwd=dist_dir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    else:
        print("[+] Starting React Frontend...")
        frontend_proc = subprocess.Popen(
            ["cmd.exe", "/c", "npm run dev"],
            cwd=FRONTEND_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        
    return frontend_proc


def wait_for_service(url, service_name, timeout=25):
    """Wait until an HTTP endpoint responds successfully."""
    start = time.time()
    print(f"[+] Synchronizing with {service_name}...", end="", flush=True)
    while time.time() - start < timeout:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Aegis-Launcher"})
            with urllib.request.urlopen(req, timeout=1.2) as resp:
                if resp.status in (200, 304):
                    print(" [READY]")
                    return True
        except Exception:
            print(".", end="", flush=True)
            time.sleep(0.5)
    print(" [TIMEOUT - proceeding anyway]")
    return False


def cleanup():
    """Clean up all child processes when the native application window closes."""
    global _cleaned_up
    if _cleaned_up:
        return
    _cleaned_up = True

    print("\n[*] Shutting down Aegis services...")
    if frontend_proc:
        terminate_process_tree(frontend_proc)
    if backend_proc:
        terminate_process_tree(backend_proc)
    print("[*] All Aegis services stopped cleanly. Goodbye.")


def signal_handler(sig, frame):
    cleanup()
    sys.exit(0)


def launch_native_window():
    """
    Launches the Aegis Dashboard in its own standalone native application
    window using PyWebView (Edge WebView2 runtime), without browser tabs,
    address bars, or browser chrome.
    """
    print("[+] Launching Aegis Native Application Dashboard Window...")
    
    if webview:
        try:
            # Create dedicated native desktop application window
            window = webview.create_window(
                title="AEGIS // AI Cyber Threat Operations Center",
                url=FRONTEND_URL,
                width=1440,
                height=900,
                min_size=(1024, 700),
                resizable=True,
                background_color="#0b0f19",
                text_select=True,
                zoomable=True
            )

            # webview.start() initiates the native GUI loop on the main thread.
            # It blocks until the user closes the window.
            webview.start(debug=False)
            return True
        except Exception as e:
            print(f"[-] Native window engine error ({e}). Falling back...")

    # Fallback to borderless app shell if webview encounters any issue
    try:
        print("[+] Booting Edge application frame fallback...")
        subprocess.Popen(["cmd.exe", "/c", f"start msedge --app={FRONTEND_URL}"])
        print("[+] Application running. Press Ctrl+C in terminal to stop.")
        while True:
            time.sleep(1)
    except Exception as e:
        print(f"[-] Browser fallback error: {e}")
        import webbrowser
        webbrowser.open(FRONTEND_URL)
        while True:
            time.sleep(1)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    print("====================================================")
    print("    AEGIS AI CYBER THREAT OPS CONSOLE LAUNCHER      ")
    print("====================================================")

    # 1. Clean up stale ports if needed
    free_port(8000)
    free_port(3000)

    # 2. Launch servers
    start_backend()
    start_frontend()

    # 3. Synchronize with services
    wait_for_service(BACKEND_HEALTH_URL, "Backend ASGI Service")
    wait_for_service(FRONTEND_URL, "React Dashboard UI")

    try:
        # 4. Open the dedicated native desktop window (blocks until closed)
        launch_native_window()
    finally:
        # 5. Clean up services automatically upon window closure
        cleanup()
