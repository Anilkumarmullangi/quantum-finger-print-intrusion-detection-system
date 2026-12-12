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
        if self._testMethodName == "test_live_capture_stream":
            self.env["QFIDS_TEST_PCAP"] = "1"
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

    def test_live_capture_stream(self):
        self.post("/api/operator/login", {"key":self.key})
        cookie = self.client.cookies.get("qfids_operator")
        with connect(self.url.replace("http","ws")+"/ws",
                     additional_headers={"Cookie":"qfids_operator="+cookie}) as ws:
            scored = []
            for _ in range(40):
                msg = json.loads(ws.recv(timeout=5))
                if msg["type"] != "tick":
                    continue
                ch = next(c for c in msg["channels"] if c["channel_id"]=="ch-d")
                if ch["capture_status"] == "AWAITING_PACKETS" and ch["scored_at"]:
                    scored.append(ch)
                if len(scored) == 3:
                    break
        self.assertEqual(len(scored),3)
        self.assertEqual(scored[0]["pcap_packets"],360)
        self.assertEqual(len(scored[0]["features"]),7)
        for ch in scored[1:]:
            for field in ("features","score","status","pcap_packets","samples_seen","scored_at"):
                self.assertEqual(ch[field],scored[0][field])
        if self.env.get("QFIDS_EDGE"):
            subprocess.run(["node",str(HERE/"browser.mjs"),self.url,"capture"],
                           env=self.env,check=True,timeout=75)

    def test_honeypot_workflow(self):
        ip = "198.51.100.7"
        explore = "/api/attacker/honeypot-explore"
        status = "/api/attacker/status"
        body = {"source_ip":ip, "command":"services"}
        self.assertEqual(self.client.post(explore, json=body).status_code, 401)
        self.post("/api/operator/login", {"key":self.key})
        self.assertEqual(self.client.post(explore, json=body).status_code, 400)
        for invalid in ({}, dict(body, command="unknown"), dict(body, source_ip="127.0.0.1")):
            self.assertEqual(self.client.post(explore, json=invalid).status_code, 422)

        scenario = {"channel_id":"ch-a", "attack_type":"replace", "attacker_ip":ip}
        deadline = time.monotonic() + 45
        while self.client.get("/api/channels/ch-a").json()["channel"]["state"] != "ACTIVE":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.2)
        self.assertFalse(self.post("/api/attack",scenario)["diverted"])
        banner = self.post("/api/attack",scenario)
        self.assertTrue(banner["diverted"])
        self.assertIn("hostname",banner["banner"])
        while True:
            incidents = self.client.get("/api/incidents").json()["incidents"]
            closed = next((i for i in incidents if i["attacker_ip"] == ip and i["closed_at"]), None)
            if closed:
                break
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.2)
        action = "/api/incidents/"+closed["incident_id"]+"/action"
        state = self.client.get(status, params={"source_ip": ip}).json()
        self.assertEqual(state["status"], "DIVERTED")
        self.assertEqual(state["honeypot_session"], banner["session_id"])
        continued = self.post(explore, body)
        self.assertFalse(continued["blocked_now"])
        self.assertEqual(continued["session"]["tiers_touched"], ["banner", "services"])
        self.post(action, {"action":"block"})
        self.assertEqual(self.client.post(explore,json=body).status_code,403)
        self.post(action, {"action":"divert"})

        def command(name):
            return self.post(explore, dict(body,command=name))
        first = command("services")
        self.assertTrue(first["payload"]["open_ports"])
        sid = first["session"]["session_id"]
        self.assertNotEqual(sid, banner["session_id"])
        duplicate = command("services")
        self.assertEqual(duplicate["session"]["tiers_touched"], ["services"])
        self.assertEqual(duplicate["session"]["interactions"], 2)
        self.assertEqual(command("files")["payload"]["files"][0]["mode"][:1], "-")
        self.assertTrue(command("database")["payload"]["tables"])
        last = command("credentials")
        self.assertTrue(last["blocked_now"])
        self.assertEqual(len(last["session"]["tiers_touched"]), 4)
        self.assertEqual(last["session"]["session_id"],sid)
        self.assertTrue(last["intel"])
        overview = self.client.get("/api/honeypot/deception/overview").json()
        actor = next(row for row in overview["attackers"] if row["ip"] == ip)
        self.assertEqual(actor["status"], "BLOCKED")
        self.assertEqual(actor["honeypot_session"], sid)
        self.assertEqual(actor["latest_attempt"]["channel_id"], "ch-a")
        timeline = [row for row in reversed(overview["activity"]) if row["session_id"] == sid]
        self.assertEqual([row["command"] for row in timeline],
                         ["services", "services", "files", "database", "credentials"])
        self.assertEqual(timeline[-1]["interaction"], 5)
        self.assertIn("application block", timeline[-1]["result"])
        self.assertEqual(overview["metrics"]["blocked"], 1)
        self.assertEqual(overview["metrics"]["active"], 0)
        self.assertEqual(overview["metrics"]["interactions"], 7)
        self.assertEqual(overview["metrics"]["bytes_served"],
                         last["session"]["bytes_served"] + continued["session"]["bytes_served"])
        intel_count = overview["total_intel_records"]
        intel = self.client.get("/api/honeypot/deception/intel/" + ip).json()
        self.assertEqual(intel["session"]["session_id"], sid)
        self.assertEqual(self.client.get("/api/honeypot/deception/overview").json()["total_intel_records"], intel_count)
        rows = last["payload"]["leaked_credentials"]
        self.assertEqual(len(rows),5)
        self.assertTrue(all(r["secret"].startswith("sk_decoy_") for r in rows))
        for _ in range(2):
            self.assertEqual(self.client.post(explore,json=body).status_code,403)
        self.assertEqual(self.client.post("/api/attack",json=scenario).status_code,403)
        self.assertEqual(self.client.post("/api/honeypot/deception/serve",
                                         json={"attacker_ip":ip,"tier":"services"}).status_code,403)
        self.stop()
        self.start()
        state = self.client.get(status, params={"source_ip":ip}).json()
        self.assertEqual(state["status"],"BLOCKED")
        self.assertFalse(state["in_honeypot"])
        self.assertEqual(self.client.post(explore,json=body).status_code,403)
        audit = self.client.get("/api/operator/audit").json()
        records = [r for r in audit if r["action"]=="honeypot-explore" and r["target"]==ip]
        self.assertEqual(len([r for r in records if sid in r["result"]]),5)
        self.assertTrue(any(banner["session_id"] in r["result"] for r in records))
        self.assertTrue(self.post("/api/blocklist/remove", {"ip":ip})["removed"])
        self.assertEqual(self.client.post(explore,json=body).status_code,400)
        self.post(action, {"action":"divert"})
        for tier in ("services", "ls", "db"):
            self.assertFalse(command(tier)["blocked_now"])
        self.assertTrue(self.post("/api/attack",scenario)["blocked_now"])
        self.assertEqual(self.client.post(explore,json=body).status_code,403)
        self.post("/api/blocklist/remove", {"ip":ip})
        self.post(action, {"action":"divert"})
        fresh = command("whoami")["session"]
        self.assertEqual(fresh["interactions"],1)
        self.assertNotEqual(fresh["session_id"],sid)
        if self.env.get("QFIDS_EDGE"):
            subprocess.run(["node",str(HERE/"browser.mjs"),self.url,"honeypot"],
                           env=self.env,check=True,timeout=90)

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

    def test_expired_operator_session(self):
        import sqlite3
        self.post("/api/operator/login", {"key": self.key})
        self.assertEqual(self.client.get("/api/operator/session").status_code, 200)
        with sqlite3.connect(self.env["QFIDS_DB_PATH"]) as db:
            db.execute("UPDATE sessions SET expires=0")
        db.close()
        self.assertEqual(self.client.get("/api/operator/session").status_code, 401)

    def test_independent_channel_modes(self):
        self.post("/api/operator/login", {"key": self.key})
        ids = {"ch-a", "ch-b", "ch-c", "ch-d"}
        bulk = self.post("/api/mode", {"mode":"pcap"})
        self.assertFalse(bulk["ok"])
        self.assertEqual(set(bulk["results"]), ids)
        self.assertTrue(all(not r["ok"] for r in bulk["results"].values()))
        for selected in sorted(ids):
            self.post("/api/mode/"+selected, {"mode":"dataset"})
            channels = self.client.get("/api/channels").json()["channels"]
            modes = {ch["channel_id"]:ch["mode"] for ch in channels}
            self.assertEqual(modes, {i:"dataset" if i == selected else "simulated" for i in ids})
            self.post("/api/mode/"+selected, {"mode":"simulated"})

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
