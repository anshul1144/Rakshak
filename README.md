<div align="center">

# 🛡️ RAKSHAK — AI Cyber Shield
### *Autonomous Dual-Engine Threat Operations & Real-Time Endpoint Defense Console*

<p>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Django-ASGI%20%2B%20WebSockets-092E20?style=for-the-badge&logo=django&logoColor=white" alt="Django ASGI" />
  <img src="https://img.shields.io/badge/React-18%20%2B%20Vite-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React" />
  <img src="https://img.shields.io/badge/Scikit--Learn-Dual%20ML%20Engine-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white" alt="Scikit-Learn" />
  <img src="https://img.shields.io/badge/Desktop-PyWebView-0EA5E9?style=for-the-badge" alt="PyWebView" />
</p>

<p>
  <strong>Real-time system &amp; network telemetry</strong> &bull;
  <strong>Multi-dataset ML intrusion detection</strong> &bull;
  <strong>EMBER static PE malware scanner</strong> &bull;
  <strong>Native desktop SOC dashboard</strong>
</p>

</div>

---

## ✨ Overview

**RAKSHAK (AEGIS AI Cyber Threat Operations Center)** is a full-stack desktop cybersecurity operations console that monitors host telemetry, active processes, and network traffic in real time. It pairs a **Django ASGI + WebSocket** backend and **Scikit-Learn dual-engine ML pipeline** with a **React + Recharts** dark-mode SOC interface wrapped in a native **PyWebView** desktop window.

---

## 🧠 Architecture & Decision Pipeline

```mermaid
flowchart LR
    A["Host & Network Monitors\n(psutil / scapy)"] --> B["Network Threat Engine\nRandomForest + IsolationForest"]
    C["Uploaded Binaries / PE Files\n(2,381 EMBER Features)"] --> D["Malware Engine\nHistGradientBoosting"]
    B --> E{"Rakshak Decision Engine\n[ NORMAL | ATTACK | MALWARE ]"}
    D --> E
    E --> F["Django ASGI + WebSocket\nSQLite ORM & Auto-Defense"]
    F --> G["React SOC Dashboard\n(Native PyWebView Window)"]
```

| Engine | Model Architecture | Training Datasets | Features | Validation Metrics |
| :--- | :--- | :--- | :---: | :--- |
| **Network Threat Engine** | `RandomForestClassifier` + `IsolationForest` | CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15 | 10 Flow Features | **86.22%** Accuracy *(5-class: Normal, DoS, Port Scan, Brute Force, Malware/Botnet)* |
| **Malware Engine** | `HistGradientBoostingClassifier` | EMBER 2018 v2 *(Static PE Analysis)* | 2,381 Features | **96.53%** Accuracy &bull; **0.9946** ROC-AUC |

> [!NOTE]
> Trained `.pkl` model weights and raw datasets are excluded from the repository for clean version control. When `.pkl` files are not present, the predictor automatically runs in **Rule-Based Heuristic Mode**, or you can train/upload models directly from the dashboard or ML training scripts.

---

## 🚀 Key Capabilities

| Module | Capabilities |
| :--- | :--- |
| **📊 Overview & Live Monitoring** | Real-time CPU, RAM, disk, packet rate, and bandwidth streaming over WebSockets (`/ws`) with interactive time-series charts |
| **🚨 Threat Detection & Simulation** | Classifies **DoS**, **Port Scan**, **Brute Force**, and **Malware/Botnet** vectors plus safe built-in attack simulation triggers |
| **🧬 EMBER Malware Engine** | On-demand static PE file & payload scanning (`/action/scan-file`) with quarantine logging and custom CSV model retraining (`/train/upload`) |
| **⚙️ Processes & Connections** | Live process inspector with risk classification, PID termination (`/action/kill-process`), and firewall IP block/unblock controls |
| **📄 Audit Reports** | One-click **PDF Threat Audit Reports** generated via ReportLab (`/action/export-report`) into `Threat report/` |
| **🔐 Role-Based Access & OTP** | Admin & Staff console roles, first-time Admin setup, and optional Email (SMTP) / SMS (Twilio, Fast2SMS, Webhook) OTP delivery |

---

## 🛠️ Quick Start (Development)

### Prerequisites
- **Python 3.10+**
- **Node.js 18+** & **npm**

### 1. Clone & Configure Environment
```bash
git clone https://github.com/anshul1144/Rakshak.git
cd Rakshak
```

Create your local environment file from the template (never commit `.env`):
```powershell
# Windows (PowerShell)
Copy-Item backend\.env.example backend\.env
```
```bash
# macOS / Linux
cp backend/.env.example backend/.env
```
Edit `backend/.env` to set `DJANGO_SECRET_KEY` and any optional SMTP / SMS OTP or default seed password settings.

### 2. Install Dependencies & Build Frontend
```bash
# Python backend dependencies
pip install -r backend/requirements.txt

# React frontend dependencies & production bundle
cd frontend
npm install
npm run build
cd ..
```

### 3. Launch Desktop Console
```bash
python run_app.py
```
On Windows, you can also double-click **`run.bat`**.
This automatically runs SQLite migrations, starts the Django ASGI server (`127.0.0.1:8000`) and React dashboard (`127.0.0.1:3000`), and opens the standalone native desktop window.

---

## 📦 Building Standalone Releases

### Local Build (`Windows .exe` / `macOS .app`)
Install PyInstaller and run the cross-platform packager:
```bash
pip install pyinstaller
python build_exe.py
```
- **On Windows** → produces `release/Rakshak.exe`
- **On macOS** → produces `release/Rakshak.app`, `release/Rakshak-macOS.zip`, and `release/Rakshak-macOS.dmg`

### Automated GitHub Releases (Windows + macOS)
[`.github/workflows/release.yml`](.github/workflows/release.yml) builds both **Windows** (`windows-latest`) and **macOS** (`macos-latest`) release artifacts automatically when you push a version tag (`v*`) or trigger **Actions → Build Windows & macOS Releases**:
```bash
git tag v1.0.0
git push origin v1.0.0
```

---

## 📁 Project Structure

```text
Rakshak/
├── .github/workflows/
│   └── release.yml                 # Automated Windows & macOS release builds
├── backend/
│   ├── .env.example                # Safe environment variable template
│   ├── manage.py
│   ├── requirements.txt
│   ├── aegis_backend/              # Django settings, ASGI/WebSocket & URL routing
│   ├── aegis_core/                 # SQLite ORM models, REST views, telemetry daemon
│   └── app/
│       ├── ml/                     # Network & EMBER Malware ML engines + training scripts
│       └── monitoring/             # System, network, process & connection monitors
├── frontend/
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── App.jsx
│       └── components/             # Overview, Live Monitoring, Malware Engine, Reports, etc.
├── build_exe.py                    # PyInstaller release packager (Windows & macOS)
├── run_app.py                      # Unified desktop launcher (dev & frozen binary modes)
└── run.bat                         # Windows quick launcher
```

---

## 🔒 Security & Repository Hygiene

- **No committed secrets**: `.env`, `db.sqlite3`, `threat_db.json`, certificates, datasets, `.pkl` weights, and generated `Threat report/` PDFs are excluded via `.gitignore`.
- **Dynamic secret handling**: `DJANGO_SECRET_KEY` and seed credentials are read from environment variables with ephemeral cryptographic fallbacks via `secrets` / `get_random_secret_key()`.
- **Local-only binding**: Backend (`127.0.0.1:8000`) and frontend (`127.0.0.1:3000`) bind strictly to loopback inside the desktop application.
