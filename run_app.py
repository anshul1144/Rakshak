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
import signal
import threading
import functools
import urllib.request
import subprocess
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

IS_FROZEN = getattr(sys, "frozen", False)
if IS_FROZEN:
    BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    APP_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BUNDLE_DIR = os.path.dirname(os.path.abspath(__file__))
    APP_DIR = BUNDLE_DIR

BACKEND_DIR = os.path.join(BUNDLE_DIR, "backend")
FRONTEND_DIR = os.path.join(BUNDLE_DIR, "frontend")


def _init_writable_data_dir():
    """Return a writable directory for SQLite DB, .env, logs, and PDF reports."""
    if not IS_FROZEN:
        return BACKEND_DIR
    if sys.platform == "darwin":
        candidates = [
            os.path.expanduser("~/Library/Application Support/Rakshak"),
            os.path.join(APP_DIR, "rakshak_data"),
        ]
    else:
        candidates = [
            os.path.join(APP_DIR, "rakshak_data"),
            os.path.join(os.environ.get("LOCALAPPDATA", APP_DIR), "Rakshak"),
        ]
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".write_test")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.remove(probe)
            return path
        except Exception:
            continue
    return APP_DIR


DATA_DIR = _init_writable_data_dir()
if IS_FROZEN:
    os.environ.setdefault("AEGIS_DATA_DIR", DATA_DIR)
    # In windowed/noconsole PyInstaller builds stdout/stderr may be None
    if sys.stdout is None or sys.stderr is None:
        try:
            _log_stream = open(os.path.join(DATA_DIR, "rakshak.log"), "a", encoding="utf-8", buffering=1)
        except Exception:
            _log_stream = open(os.devnull, "w", encoding="utf-8")
        if sys.stdout is None:
            sys.stdout = _log_stream
        if sys.stderr is None:
            sys.stderr = _log_stream

try:
    import psutil
except ImportError:
    psutil = None

try:
    import webview
except ImportError:
    webview = None

BACKEND_URL = "http://127.0.0.1:8000"
BACKEND_HEALTH_URL = f"{BACKEND_URL}/db/status"
FRONTEND_URL = "http://127.0.0.1:3000"

backend_proc = None
frontend_proc = None
_uvicorn_server = None
_frontend_httpd = None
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
                    if conn.laddr.port == port and proc.pid != os.getpid():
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
                    if str(os.getpid()) != pid:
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


def _start_backend_in_process():
    """Start Django ASGI backend in-process on a background thread (used in frozen EXE)."""
    global _uvicorn_server
    if BACKEND_DIR not in sys.path:
        sys.path.insert(0, BACKEND_DIR)

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "aegis_backend.settings")
    os.environ["DJANGO_ALLOW_ASYNC_UNSAFE"] = "true"

    import django
    from django.core.management import call_command

    django.setup()
    try:
        call_command("migrate", interactive=False, verbosity=0)
    except Exception as e:
        print(f"[-] Migration note: {e}")

    import uvicorn
    from aegis_backend.asgi import application

    config = uvicorn.Config(
        application,
        host="127.0.0.1",
        port=8000,
        log_level="warning",
        use_colors=False,
        log_config=None,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None
    _uvicorn_server = server

    t = threading.Thread(target=server.run, daemon=True, name="AegisBackendThread")
    t.start()
    return t


def start_backend():
    """Start Django ASGI backend server with SQLite ORM and ML engines."""
    global backend_proc
    print("[+] Starting Aegis Backend Engine (SQLite ORM + Telemetry + ML)...")

    if IS_FROZEN:
        return _start_backend_in_process()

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


def _start_frontend_in_process(dist_dir):
    """Serve compiled React dist/ assets via an in-process HTTP server."""
    global _frontend_httpd

    class QuietSPAHandler(SimpleHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            req_path = self.path.split("?", 1)[0].lstrip("/")
            full_path = os.path.join(dist_dir, req_path)
            if req_path and not os.path.exists(full_path):
                self.path = "/index.html"
            return super().do_GET()

    handler = functools.partial(QuietSPAHandler, directory=dist_dir)
    _frontend_httpd = ThreadingHTTPServer(("127.0.0.1", 3000), handler)
    t = threading.Thread(target=_frontend_httpd.serve_forever, daemon=True, name="AegisFrontendThread")
    t.start()
    return t


def start_frontend():
    """Start React Frontend (Vite Dev Server or compiled distribution)."""
    global frontend_proc
    dist_dir = os.path.join(FRONTEND_DIR, "dist")

    if IS_FROZEN:
        print("[+] Serving compiled React Dashboard from dist/ on :3000...")
        return _start_frontend_in_process(dist_dir)

    # Check if npm is available and node_modules exists
    npm_cmd = ["cmd.exe", "/c", "npm"] if sys.platform == "win32" else ["npm"]
    has_npm = False
    try:
        check = subprocess.run([*npm_cmd, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        has_npm = (check.returncode == 0)
    except Exception:
        has_npm = False

    node_modules_dir = os.path.join(FRONTEND_DIR, "node_modules")

    if has_npm and os.path.isdir(node_modules_dir):
        print("[+] Starting React Frontend Dev Server (Vite on :3000)...")
        frontend_proc = subprocess.Popen(
            [*npm_cmd, "run", "dev"],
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
            [*npm_cmd, "run", "dev"],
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
    """Clean up all child processes and in-process servers when the app window closes."""
    global _cleaned_up
    if _cleaned_up:
        return
    _cleaned_up = True

    print("\n[*] Shutting down Aegis services...")
    if _frontend_httpd:
        try:
            _frontend_httpd.shutdown()
            _frontend_httpd.server_close()
        except Exception:
            pass
    if _uvicorn_server:
        try:
            _uvicorn_server.should_exit = True
        except Exception:
            pass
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
            webview.create_window(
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
        if sys.platform == "win32":
            print("[+] Booting Edge application frame fallback...")
            subprocess.Popen(["cmd.exe", "/c", f"start msedge --app={FRONTEND_URL}"])
        else:
            import webbrowser
            webbrowser.open(FRONTEND_URL)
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
