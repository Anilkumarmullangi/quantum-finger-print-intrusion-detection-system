"""Rehearse the Windows launchers on private ports and an isolated SQLite database."""
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stop(process):
    if process.poll() is None:
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], check=True, capture_output=True)


def rehearse(directory):
    backend_port, frontend_port = free_port(), free_port()
    env = dict(os.environ, QFIDS_DB_PATH=str(Path(directory)/"workspace.sqlite3"),
               QFIDS_OPERATOR_KEY=secrets.token_urlsafe(32))

    def launch(script, *args):
        return subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                 "-File", str(ROOT/script), *map(str,args)], env=env,
                                creationflags=subprocess.CREATE_NO_WINDOW, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)

    def backend():
        return launch("start_backend.ps1", "-Port", backend_port)

    api = backend()
    ui = launch("start_frontend.ps1", "-Port", frontend_port, "-BackendPort", backend_port)
    url = f"http://127.0.0.1:{frontend_port}"
    try:
        with httpx.Client(base_url=url, timeout=120, trust_env=False) as client:
            def ready():
                for _ in range(180):
                    try:
                        if client.get("/api/operator/session").status_code in (200,401):
                            return
                    except httpx.TransportError:
                        pass
                    time.sleep(.5)
                raise RuntimeError("Launcher startup timed out")

            def post(path, body):
                response = client.post("/api/"+path, json=body)
                response.raise_for_status()
                return response.json()

            ready()
            assert client.get("/").status_code == 200
            post("operator/login", {"key":env["QFIDS_OPERATOR_KEY"]})
            for _ in range(180):
                channels = client.get("/api/channels").json()["channels"]
                if len(channels)==4 and all(c["state"]=="ACTIVE" for c in channels):
                    break
                time.sleep(.5)
            else:
                raise RuntimeError("Waiting for four active channels timed out")
            post("attack",dict(channel_id="ch-a",attack_type="replace",attacker_ip="192.0.2.8"))
            for _ in range(120):
                rows=client.get("/api/incidents").json()["incidents"]
                if rows:
                    break
                time.sleep(.5)
            inc=rows[0]
            assert inc["peak_score"]>=.65
            if env.get("QFIDS_EDGE"):
                subprocess.run(["node",str(ROOT/"backend/tests/browser.mjs"),url],env=env,check=True,timeout=90)
            post("incidents/"+inc["incident_id"]+"/action",{"action":"investigate"})
            assert post("datasets/evaluate",{})["tp"]==630
            assert post("quantum/experiment",{})["revealed"]>0
            post("mode/ch-a",{"mode":"bb84"})
            packet=post("hqnn/encrypt-rotating",{"plaintext":"mentor rehearsal"})["ciphertext_packet"]
            assert post("hqnn/decrypt-rotating",packet)["plaintext"]=="mentor rehearsal"
            assert not post("hqnn/decrypt-rotating",dict(packet,mac="00"*32))["ok"]
            stop(api)
            api=backend()
            ready()
            assert client.get("/api/operator/session").status_code==200
            assert client.post("/api/hqnn/decrypt-rotating",json=packet).status_code==404
            assert any(x["incident_id"]==inc["incident_id"] and x["investigated_at"] for x in client.get("/api/incidents").json()["incidents"])
            print("Launcher and Vite proxy rehearsal passed, including restart recovery.")
    finally:
        stop(ui)
        stop(api)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        rehearse(directory)

