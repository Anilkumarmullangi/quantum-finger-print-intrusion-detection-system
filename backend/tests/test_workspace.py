import os
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
import httpx
from websockets.sync.client import connect

HERE=Path(__file__).resolve().parent


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            self.port=sock.getsockname()[1]
        self.url=f"http://127.0.0.1:{self.port}"
        self.stop_file=Path(self.tmp.name)/"stop"
        self.key=secrets.token_urlsafe(32)
        self.env=dict(os.environ,QFIDS_DB_PATH=str(Path(self.tmp.name)/"test.sqlite3"),
                      QFIDS_OPERATOR_KEY=self.key,QFIDS_TEST_PORT=str(self.port),QFIDS_TEST_STOP=str(self.stop_file),QFIDS_SEED="42")
        self.client=httpx.Client(base_url=self.url,trust_env=False)
        self.addCleanup(self.client.close)
        self.start()
        self.addCleanup(self.stop)

    def start(self):
        self.stop_file.unlink(missing_ok=True)
        self.process=subprocess.Popen([sys.executable,str(HERE/"serve_fixture.py")],env=self.env)
        try:
            for _ in range(160):
                if self.process.poll() is not None: self.fail("Test service exited")
                try:
                    if self.client.get("/").status_code==200:return
                except httpx.TransportError: pass
                time.sleep(.25)
            self.fail("Test service startup timed out")
        except BaseException:
            self.stop()
            raise

    def stop(self):
        self.stop_file.touch()
        self.process.wait(timeout=30)

    def post(self,path,data):
        response=self.client.post(path,json=data)
        response.raise_for_status()
        return response.json()

    def test_bb84_encryption_routes(self):
        self.post("/api/operator/login", {"key": self.key})
        self.client.timeout = httpx.Timeout(90)
        body = {"plaintext": "viva demo", "channel_id": "ch-a"}
        for route in ("encrypt", "encrypt-rotating", "deep-encrypt"):
            reply = self.client.post("/api/hqnn/"+route, json=body)
            self.assertEqual(reply.status_code, 409)
            self.assertIn("BB84", reply.json()["detail"])
        self.post("/api/mode/ch-a", {"mode": "bb84"})
        for suffix in ("", "-rotating"):
            packet = self.post("/api/hqnn/encrypt"+suffix, body)["ciphertext_packet"]
            self.assertEqual(set(packet), {"key_id","nonce","ciphertext","n_chunks","timestamp","mac"})
            path = "/api/hqnn/decrypt"+suffix
            self.assertEqual(self.post(path,packet)["plaintext"], body["plaintext"])
            altered = bytes.fromhex(packet["ciphertext"])
            altered = bytes([altered[0]^1])+altered[1:]
            self.assertFalse(self.post(path,dict(packet,ciphertext=altered.hex()))["ok"])
            self.assertEqual(self.client.post(path,json=dict(packet,channel_id="ch-b")).status_code,404)
        self.post("/api/hqnn/rotate-key", {})
        self.assertEqual(self.client.post(path,json=packet).status_code,404)
        deep = self.post("/api/hqnn/deep-encrypt",body)["ciphertext"]
        token = {"token":deep["token"]}
        self.assertEqual(self.post("/api/hqnn/deep-decrypt",token)["plaintext"],body["plaintext"])
        self.post("/api/operator/logout", {})
        self.post("/api/operator/login", {"key":self.key})
        self.assertEqual(self.client.post("/api/hqnn/deep-decrypt",json=token).status_code,404)

        packet = self.post("/api/hqnn/encrypt",body)["ciphertext_packet"]
        self.stop()
        self.start()
        self.assertEqual(self.client.get("/api/operator/session").status_code,200)
        self.assertEqual(self.client.post("/api/hqnn/decrypt",json=packet).status_code,404)

    def test_portal_role_and_reports(self):
        self.assertEqual(self.client.get("/portal").status_code,200)
        customer=self.post("/api/portal/register",dict(name="Student",company="Lab",email="demo@example.org",password=self.key,channels=["ch-a"]))
        self.client.cookies.set("qfids_operator",customer["token"])
        self.assertEqual(self.client.get("/api/incidents").status_code,401)
        self.client.cookies.clear()
        self.post("/api/operator/login",{"key":self.key})
        self.assertEqual(self.post("/api/datasets/evaluate",{})["tp"],630)
        report=self.post("/api/quantum/experiment",{"seed":42,"pulses":1000})
        self.assertEqual(report["qber"],report["errors"]/report["revealed"])

    def test_workflow(self):
        self.assertEqual(self.client.get("/api/incidents").status_code,401)
        self.assertEqual(self.client.post("/api/operator/login",json={"key":"invalid"}).status_code,401)
        self.post("/api/operator/login",{"key":self.key})
        cookie=self.client.cookies.get("qfids_operator")
        with connect(self.url.replace("http","ws")+"/ws",additional_headers={"Cookie":"qfids_operator="+cookie}) as ws:
            self.assertEqual(json.loads(ws.recv(timeout=10))["type"],"init")
            deadline=time.monotonic()+30
            while True:
                self.assertLess(time.monotonic(),deadline,"Channels failed to activate")
                msg=json.loads(ws.recv(timeout=10))
                if msg["type"]=="tick" and msg["channels"][0]["state"]=="ACTIVE":break
            self.assertTrue(all(c["mode"]=="simulated" for c in msg["channels"]))
        self.post("/api/attack",{"channel_id":"ch-a","attack_type":"replace","attacker_ip":"192.0.2.8"})
        for _ in range(150):
            incidents=self.client.get("/api/incidents").json()["incidents"]
            if incidents:break
            time.sleep(.3)
        self.assertTrue(incidents,"Simulated anomaly produced no incident")
        inc=incidents[0]
        self.assertEqual(inc["source_mode"],"simulated")
        route="/api/incidents/"+inc["incident_id"]+"/action"
        if os.environ.get("QFIDS_EDGE"):
            subprocess.run(["node",str(HERE/"browser.mjs"),self.url],env=self.env,check=True,timeout=75)
        self.post(route,{"action":"investigate"})
        self.post("/api/mode/ch-b",{"mode":"dataset"})
        self.stop()
        self.start()
        saved=self.client.get("/api/incidents").json()["incidents"]
        self.assertTrue(next(i for i in saved if i["incident_id"]==inc["incident_id"])["investigated_at"])
        channels=self.client.get("/api/channels").json()["channels"]
        self.assertEqual(next(c for c in channels if c["channel_id"]=="ch-b")["mode"],"dataset")
        self.assertTrue(any(e.get("kind")=="detection" for e in self.client.get("/api/operator/history/event").json()))
        hardware=self.client.get("/api/capture").json()
        if hardware["reason"]:
            self.assertFalse(any(i["eligible"] for i in hardware["interfaces"]))
            print("Capture unavailable:",hardware["reason"])
        self.post("/api/operator/logout",{})
        self.assertEqual(self.client.get("/api/incidents").status_code,401)
