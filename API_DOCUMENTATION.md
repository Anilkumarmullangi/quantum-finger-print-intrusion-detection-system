# Operator API

Sign in through the loopback dashboard. Its same-origin requests carry the operator session cookie. `GET /api/operator/session` reports current access and `POST /api/operator/logout` revokes it. `/ws` sends initial state followed by updates.

| Operation | Result to check |
|---|---|
| `POST /api/mode` | Inspect both the aggregate `ok` and each channel's result. Some channels may already have switched when another fails. |
| `POST /api/incidents/{incident_id}/action` | Updated incident following the selected operator action. |
| `POST /api/blocklist/remove` | Send JSON with the test source IP in `ip`. Inspect `removed` to distinguish removal from an already absent entry. |
| `POST /api/datasets/evaluate?seed=42` | With no uploaded CSV, returns the bundled sample report, including false-positive and false-negative rates. Undefined rates are JSON null. |

For route inventories, portal authentication and WebSocket message types see the [full API reference](VIVA_PREPARATION/API_DOCUMENTATION.md).
