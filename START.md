# Start QF-IDS on Windows

Follow the [Windows installation guide](INSTALLATION.md) to install Python and npm dependencies. From the repository root, open two PowerShell terminals.

**Terminal 1 · Backend**

~~~powershell
.\start_backend.ps1
~~~

The backend listens on loopback port 8000 by default. At first startup, choose an operator key of at least 24 characters. On later startups, use the password already set for that workspace.

**Terminal 2 · Frontend**

~~~powershell
.\start_frontend.ps1
~~~

Open the dashboard at `http://127.0.0.1:5173` and sign in. Press **Ctrl+C** in each terminal to stop the services. For a walkthrough that uses a separate persistent demo database, see the [mentor demonstration guide](MENTOR_DEMO_READINESS.md).
