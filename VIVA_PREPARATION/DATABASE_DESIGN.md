# What survives a restart

The schema is created by backend/qfids/core/storage.py. The Windows default is %LOCALAPPDATA%\QFIDS\workspace.sqlite3. QFIDS_DB_PATH selects a different database before backend startup.

| Table | Actual columns | Meaning |
|---|---|---|
| accounts | name TEXT PRIMARY KEY, salt BLOB, verifier BLOB, profile TEXT | Local identity. Profile is JSON. A separate random 16-byte salt feeds scrypt (N=32768, r=8, p=1). |
| sessions | digest BLOB PRIMARY KEY, name TEXT, expires REAL | SHA-256 digest of a random bearer token; logical join to accounts by name; one-hour validity. |
| records | id INTEGER PRIMARY KEY, kind TEXT, key TEXT, body TEXT, UNIQUE(kind,key) | JSON incident and monitor snapshots can be updated by stable key. Unkeyed events, audit entries and experiment reports can append. |

There is an index on (kind,id) for newest-first history and no declared foreign key between sessions and accounts. Each database context commits on success or rolls back on error. WAL is enabled. Local customer registration uses BEGIN IMMEDIATE before checking for conflicting channel assignments. Full runtime history reset deletes incident and event records; it is unnecessary for a restart demonstration.

**Trace an investigation.** The action handler finds the incident, sets investigated_at, saves its JSON under the incident ID, records monitoring state and writes audit information. Restart the service against the same database and retrieve that ID again. A new database path gives a different workspace. The persistent data includes plaintext operational metadata. AES report export applies to a separate downloaded file.

**Read-only inspection for the viva.** Run from the project root after at least one demo incident. The SQLite URI explicitly opens an existing file read-only.

~~~powershell
.\backend\venv\Scripts\python.exe -B -c "from pathlib import Path; import os,sqlite3; p=Path(os.getenv('QFIDS_DB_PATH') or Path(os.environ['LOCALAPPDATA'])/'QFIDS'/'workspace.sqlite3'); db=sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True); print(db.execute('SELECT kind,count(*) FROM records GROUP BY kind').fetchall()); db.close()"
~~~

