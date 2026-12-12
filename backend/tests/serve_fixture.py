"""Isolated loopback server with the built React app on the same origin."""
import os
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import uvicorn
from fastapi.staticfiles import StaticFiles
from qfids.core import firebase_store
firebase_store.init=lambda:False
from qfids.api.server import app
app.mount("/", StaticFiles(directory=Path(__file__).resolve().parents[2]/"frontend/dist",html=True))
import asyncio

async def serve():
    server=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=int(os.environ["QFIDS_TEST_PORT"]),log_level="warning",timeout_graceful_shutdown=2))
    running=asyncio.create_task(server.serve())
    if os.getenv("QFIDS_TEST_PCAP") == "1":
        from unittest.mock import patch
        from scapy.all import IP, UDP
        from qfids.api.server import manager
        from qfids.core.pcap_source import PcapNoiseSource
        while not server.started and not running.done():
            await asyncio.sleep(.05)
        ch = manager.channels["ch-d"]
        with patch.object(PcapNoiseSource, "start"):
            ok, message = ch.switch_mode("pcap", "synthetic-d")
            if not ok:
                raise RuntimeError(message)
        packet = IP(src="192.0.2.7") / UDP()
        # Feed a reproducible scored window, then let the real tick loop go idle.
        from types import SimpleNamespace
        from qfids.core import pcap_source
        ts = time.time() - 75
        with patch.object(pcap_source, "time", SimpleNamespace(time=lambda: ts)):
            for _ in range(360):
                ts += .2
                ch.pcap_source._on_packet(packet)
                ch.tick()
    while not running.done():
        if Path(os.environ["QFIDS_TEST_STOP"]).exists():
            server.should_exit=True
            break
        await asyncio.sleep(.1)
    await running

asyncio.run(serve())
