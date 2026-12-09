# Trace one observation through the system

```text
Browser (React) ── HTTP via Vite ── FastAPI ── operator/session store ── SQLite
                                      │
source → channel.tick → detector → manager → detection event / response incident
                                      │                 │
                                  /ws queue          SQLite
                                      ↓
                       useLiveStream → React views
```

1. Uvicorn loads backend/main.py. FastAPI's lifespan starts the channel manager. A channel owns source, detector, recent history and response state. The four channel names denote logical streams.
2. Each manager cycle asks each channel for a snapshot. A valid scored window can change its status. The manager logs new warning/attack transitions. When channel state, scenario and score meet the incident conditions, the response engine creates a separate incident and schedules steps.
3. The manager publishes snapshots to subscriber queues. HTTP handles commands, authentication, queries and uploads. WebSocket messages carry live updates. The UI combines those updates with incident polling. A disconnected UI can retain the last snapshot.
4. SQLite stores durable records. The continuously moving model window and subscriber queues remain in the running process. Restart rebuilds monitoring state and restores supported records.
5. Offline CSV evaluation fits a separate forest. The interactive BB84 experiment constructs a fresh seeded channel. Neither operation requires changing a monitored channel. Browser report export runs locally through Web Crypto.

The customer portal and scenario console are separate HTML entry points served by FastAPI. Vite serves the React operator dashboard during development. See [route contracts](API_DOCUMENTATION.md) and [module boundaries](MODULE_EXPLANATION.md).
