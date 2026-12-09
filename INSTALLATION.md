# Windows installation

Use Git, Python 3.12 with the `py` launcher, Node.js 24 with npm, and Windows PowerShell.

## Install from a fresh clone

~~~powershell
git clone --branch final-mentor-release https://github.com/Anilkumarmullangi/quantum-finger-print-intrusion-detection-system.git
Set-Location quantum-finger-print-intrusion-detection-system
py -3.12 -m venv backend\venv
.\backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt httpx
Push-Location frontend
npm ci
Pop-Location
~~~

If you already have a checkout, open PowerShell at its repository root and reuse the existing virtual environment. HTTPX is used by the integration tests and Windows rehearsal.

## Start the local application

Open two PowerShell terminals at the repository root.

**Terminal 1 · Backend**

~~~powershell
.\start_backend.ps1
~~~

At the masked prompt, choose an operator key of at least 24 characters for a new workspace. For an existing workspace, use its current operator password.

**Terminal 2 · Frontend**

~~~powershell
.\start_frontend.ps1
~~~

Open `http://127.0.0.1:5173` and sign in. The backend uses port 8000 by default. If that port is occupied, start the backend with `.\start_backend.ps1 -Port 8001` and the frontend with `.\start_frontend.ps1 -BackendPort 8001`.

Stop each service with **Ctrl+C** in its terminal. The operator password verifier and incident history survive restart when the backend uses the same database. [Operator storage and recovery](OPERATOR_GUIDE.md) · [Mentor demonstration](MENTOR_DEMO_READINESS.md)
