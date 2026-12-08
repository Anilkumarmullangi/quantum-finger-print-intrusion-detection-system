"""Isolated loopback server with the built React app on the same origin."""
import os
import sys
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
    while not running.done():
        if Path(os.environ["QFIDS_TEST_STOP"]).exists():
            server.should_exit=True
            break
        await asyncio.sleep(.1)
    await running

asyncio.run(serve())
