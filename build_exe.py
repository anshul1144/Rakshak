"""
Build script to package Rakshak AI Cyber Shield into a standalone release executable.

Usage:
    python build_exe.py

Output:
    - On Windows: release/Rakshak.exe
    - On macOS:   release/Rakshak.app (+ release/Rakshak-macOS.zip)
"""

import os
import sys
import shutil
import subprocess
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = ROOT_DIR / "frontend"
FRONTEND_DIST = FRONTEND_DIR / "dist"
BACKEND_DIR = ROOT_DIR / "backend"
RELEASE_DIR = ROOT_DIR / "release"
BUILD_WORK_DIR = ROOT_DIR / "build" / "pyinstaller"


def ensure_frontend_build():
    if (FRONTEND_DIST / "index.html").exists():
        print("[+] Using existing frontend/dist bundle.")
        return
    print("[+] Building React frontend (npm run build)...")
    cmd = ["cmd.exe", "/c", "npm run build"] if sys.platform == "win32" else ["npm", "run", "build"]
    subprocess.run(cmd, cwd=FRONTEND_DIR, check=True)


def add_data_arg(src: Path, dest: str) -> str:
    return f"{src}{os.pathsep}{dest}"


def collect_data_files():
    data_args = [
        add_data_arg(FRONTEND_DIST, "frontend/dist"),
        add_data_arg(BACKEND_DIR / "aegis_backend", "backend/aegis_backend"),
        add_data_arg(BACKEND_DIR / "aegis_core", "backend/aegis_core"),
        add_data_arg(BACKEND_DIR / ".env.example", "backend"),
    ]

    # Add backend/app python modules & monitoring package (excluding runtime DBs/datasets)
    for py_file in (BACKEND_DIR / "app").glob("*.py"):
        data_args.append(add_data_arg(py_file, "backend/app"))
    for py_file in (BACKEND_DIR / "app" / "monitoring").glob("*.py"):
        data_args.append(add_data_arg(py_file, "backend/app/monitoring"))

    ml_dir = BACKEND_DIR / "app" / "ml"
    for py_file in ml_dir.glob("*.py"):
        data_args.append(add_data_arg(py_file, "backend/app/ml"))
    for json_file in ml_dir.glob("*.json"):
        data_args.append(add_data_arg(json_file, "backend/app/ml"))

    # Bundle only the active runtime ML models (not large training checkpoints or raw datasets)
    for model_name in ("anomaly_model.pkl", "scaler_anom.pkl"):
        p = ml_dir / model_name
        if p.exists():
            data_args.append(add_data_arg(p, "backend/app/ml"))

    models_dir = ml_dir / "models"
    if models_dir.is_dir():
        for model_file in models_dir.iterdir():
            if model_file.is_file() and model_file.suffix in (".pkl", ".json"):
                data_args.append(add_data_arg(model_file, "backend/app/ml/models"))

    return data_args


def build_exe():
    ensure_frontend_build()

    try:
        import PyInstaller.__main__
    except ImportError:
        print("[!] PyInstaller is not installed. Run: python -m pip install pyinstaller")
        sys.exit(1)

    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    if BUILD_WORK_DIR.exists():
        shutil.rmtree(BUILD_WORK_DIR, ignore_errors=True)

    is_macos = sys.platform == "darwin"

    args = [
        str(ROOT_DIR / "run_app.py"),
        "--name", "Rakshak",
        "--onedir" if is_macos else "--onefile",
        "--windowed",
        "--noconfirm",
        "--clean",
        "--distpath", str(RELEASE_DIR),
        "--workpath", str(BUILD_WORK_DIR),
        "--specpath", str(ROOT_DIR / "build"),
        "--paths", str(BACKEND_DIR),
    ]
    if is_macos:
        args.extend(["--osx-bundle-identifier", "com.rakshak.aicybershield"])

    for item in collect_data_files():
        args.extend(["--add-data", item])

    hidden_imports = [
        # Django & Project apps
        "aegis_backend",
        "aegis_backend.settings",
        "aegis_backend.urls",
        "aegis_backend.asgi",
        "aegis_backend.wsgi",
        "aegis_core",
        "aegis_core.apps",
        "aegis_core.models",
        "aegis_core.views",
        "aegis_core.telemetry",
        "aegis_core.db_service",
        "aegis_core.migrations",
        "aegis_core.migrations.0001_initial",
        "aegis_core.migrations.0002_admin_auth_otp",
        "corsheaders",
        "corsheaders.middleware",
        # Uvicorn ASGI runtime
        "uvicorn.logging",
        "uvicorn.loops",
        "uvicorn.loops.auto",
        "uvicorn.loops.asyncio",
        "uvicorn.protocols",
        "uvicorn.protocols.http",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.http.h11_impl",
        "uvicorn.protocols.websockets",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.protocols.websockets.websockets_impl",
        "uvicorn.lifespan",
        "uvicorn.lifespan.on",
        # ML / Scikit-learn / PyWebView / Reporting
        "sklearn.ensemble._hist_gradient_boosting",
        "sklearn.ensemble._hist_gradient_boosting.gradient_boosting",
        "sklearn.utils._typedefs",
        "sklearn.utils._cython_blas",
        "sklearn.neighbors._partition_nodes",
        "sklearn.tree._utils",
        "webview.platforms.cocoa" if is_macos else "webview.platforms.edgechromium",
    ]
    for mod in hidden_imports:
        args.extend(["--hidden-import", mod])

    for pkg in ("aegis_backend", "aegis_core", "corsheaders", "reportlab", "webview"):
        args.extend(["--collect-submodules", pkg])
    args.extend(["--collect-data", "webview"])

    # Exclude heavy dev/ML frameworks unused at runtime
    for excl in (
        "pandas",
        "matplotlib",
        "tkinter",
        "pytest",
        "IPython",
        "torch",
        "torchvision",
        "torchaudio",
        "tensorflow",
        "tensorboard",
        "keras",
        "onnxruntime",
        "transformers",
        "cv2",
        "PyQt5",
        "PyQt6",
        "PySide2",
        "PySide6",
        "wx",
    ):
        args.extend(["--exclude-module", excl])

    print(f"[+] Building standalone {'macOS .app' if is_macos else 'Windows .exe'} in {RELEASE_DIR}...")
    PyInstaller.__main__.run(args)
    if is_macos:
        app_path = RELEASE_DIR / "Rakshak.app"
        if app_path.exists():
            zip_path = shutil.make_archive(str(RELEASE_DIR / "Rakshak-macOS"), "zip", str(RELEASE_DIR), "Rakshak.app")
            print(f"[OK] macOS release app created: {app_path}")
            print(f"[OK] macOS release archive created: {zip_path}")
            dmg_path = RELEASE_DIR / "Rakshak-macOS.dmg"
            if shutil.which("hdiutil"):
                subprocess.run(
                    [
                        "hdiutil", "create",
                        "-volname", "Rakshak AI Cyber Shield",
                        "-srcfolder", str(app_path),
                        "-ov", "-format", "UDZO",
                        str(dmg_path),
                    ],
                    check=False,
                )
                if dmg_path.exists():
                    print(f"[OK] macOS disk image created: {dmg_path}")
        else:
            raise FileNotFoundError("Build finished but Rakshak.app was not found.")
    else:
        exe_path = RELEASE_DIR / "Rakshak.exe"
        if exe_path.exists():
            size_mb = exe_path.stat().st_size / (1024 * 1024)
            print(f"[OK] Windows release EXE created: {exe_path} ({size_mb:.1f} MB)")
        else:
            raise FileNotFoundError("Build finished but Rakshak.exe was not found.")


if __name__ == "__main__":
    build_exe()
