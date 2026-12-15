# CloakTrace-AI — Quick Setup Guide (Mac, Linux & Windows)

Follow these steps to run **CloakTrace-AI** (the Chrome Manifest V3 extension + local FastAPI AI SOC Engine with the **v3.1 Calibrated Ensemble** and **Ed25519 Forensic Evidence Locker**) on your own computer in about 3 minutes.

---

## Requirements

- **Google Chrome** (also works on Brave or Microsoft Edge)
- **Python 3.11, 3.12, or 3.13** (`python3 --version` or `python --version`)
- **Git**

---

## Step 1 — Clone the Repository

```bash
git clone https://github.com/MFahadFaisal/AntiGravity.git
cd AntiGravity
```

---

## Step 2 — Install Python Dependencies & Start the Local AI SOC Server

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
./run_soc_server.sh
```

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
.\run_soc_server.bat
```

When startup finishes, you should see:
- `[✓] CloakTrace-AI v3.1 Calibrated Ensemble Yüklendi (AUC 0.9644 / High-Precision).`
- `Uvicorn running on http://127.0.0.1:8001`

Keep this terminal window open while browsing. You can open the live SOC Dashboard in your browser at:
**`http://127.0.0.1:8001/`**

---

## Step 3 — Load the Chrome Extension (`browser_agent/`)

1. Open Google Chrome and go to `chrome://extensions`
2. Turn ON **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the **`browser_agent`** folder inside `AntiGravity`
5. Pin **AntiGravity Agent** to your Chrome toolbar if you want quick popup access

> **Note:** If you browse without the Python server running, the extension falls back to a lightweight offline JS heuristic (basic warnings only). Keep Step 2 running for full `v3.1` AI, live RDAP domain-age analysis, NLP text scoring, Ed25519 sealing, and the SOC dashboard.

---

## Step 4 — Quick Test (Verify Everything Works)

1. **Real websites load normally (no false blocks):**
   - Open `https://github.com/login` or `https://dbs.firat.edu.tr` → should open smoothly and show green **ALLOW** on `http://127.0.0.1:8001/`.
2. **Optional — Try the Local Cloaking Lab Demo (in a second terminal):**
   - macOS/Linux: `.venv/bin/python research/cloaking_lab.py`
   - Windows: `.\.venv\Scripts\python.exe research\cloaking_lab.py`
   - Visit `http://127.0.0.1:8090/bench/benign-login/01` → **ALLOW**
   - Visit `http://127.0.0.1:8090/bench/cloak/ua_cloak/01` → **BLOCK** (caught at Visit #1!)
   - Visit `http://127.0.0.1:8090/bench/cloak/ephemeral/01` → **BLOCK** on Visit #1, then refresh once to see the burned single-use decoy on Visit #2!
3. **Run the automated test suite:**
   ```bash
   python3 -m pytest -q
   ```
   *(All 68 tests should pass. For exact frozen-paper bit-for-bit reproduction of E2/E3 bundles, see `REPRODUCTION.md` and pin `scikit-learn==1.9.0` and `numpy==2.4.6`.)*
