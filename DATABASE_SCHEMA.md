# SQLite schema

`backend/qfids/core/storage.py` creates three tables. `accounts` stores a profile, salt and scrypt password verifier. `sessions` stores the digest of the bearer token, account name and expiry. `records` stores JSON operational data. The pair `(kind,key)` identifies a keyed record, such as an incident updated during investigation.

A restart against the same file can recover the incident and its audit trail. HQNN exchanges live in server memory and expire independently of the database session. Use a fresh `QFIDS_DB_PATH` for a rehearsal. See the [column definitions and read-only inspection command](VIVA_PREPARATION/DATABASE_DESIGN.md).
