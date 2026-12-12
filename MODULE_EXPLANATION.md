# Module walkthrough

| Start here | Follow the data |
|---|---|
| `frontend/src/hooks/useLiveStream.js` | Reads WebSocket snapshots and events, reconnects after disconnect and refreshes incident records over HTTP. |
| `backend/qfids/api/server.py` | Checks the operator session, runs the FastAPI lifespan and dispatches controls to the channel manager. |
| `backend/qfids/core/manager.py` and `detector.py` | Each channel feeds samples into a rolling fingerprint. The manager broadcasts snapshots and records detection transitions. |
| `response.py`, `blocklist.py`, `storage.py` in the same directory | Schedule incident steps, maintain the application blocklist and store records in SQLite. |
| `flow_evaluation.py` | Validates and deduplicates labelled flows, trains a separate forest on benign rows and reports held-out predictions. |
| `bb84_source.py`, `bb84.py`, `hqnn_sessions.py` and `hqnn.py` | Prepare a private simulated exchange, discard disclosed bits, derive a scoped key and use it for the HQNN demonstration. |

See the [full module guide](VIVA_PREPARATION/MODULE_EXPLANATION.md) and [code walkthrough](VIVA_PREPARATION/CODE_WALKTHROUGH.md).
