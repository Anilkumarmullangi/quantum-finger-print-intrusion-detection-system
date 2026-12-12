"""Single-process SQLite store. Each operation commits or rolls back as a unit."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager, closing
from pathlib import Path

PATH = Path(os.getenv("QFIDS_DB_PATH") or Path(os.getenv("LOCALAPPDATA") or Path.home()) / "QFIDS" / "workspace.sqlite3")


@contextmanager
def database():
    with closing(sqlite3.connect(PATH, timeout=10)) as db, db:
        yield db


def initialize():
    PATH.parent.mkdir(parents=True, exist_ok=True)
    with database() as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY, salt BLOB, verifier BLOB, profile TEXT);
        CREATE TABLE IF NOT EXISTS sessions(digest BLOB PRIMARY KEY, name TEXT, expires REAL);
        CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY, kind TEXT, key TEXT, body TEXT, UNIQUE(kind,key));
        CREATE INDEX IF NOT EXISTS record_kind ON records(kind,id);
        """)
        key = os.getenv("QFIDS_OPERATOR_KEY","")
        if len(key)>=24 and not db.execute("SELECT 1 FROM accounts WHERE name='operator'").fetchone():
            create_account(db,"operator",key,{"role":"operator"})


def derive(password,salt):
    return hashlib.scrypt(password.encode(),salt=salt,n=32768,r=8,p=1,maxmem=64*1024*1024)


def create_account(db,name,password,profile):
    salt=secrets.token_bytes(16)
    db.execute("INSERT INTO accounts VALUES(?,?,?,?)",(name,salt,derive(password,salt),json.dumps(profile)))


def issue(db,name):
    token=secrets.token_urlsafe(32)
    db.execute("DELETE FROM sessions WHERE expires<=?",(time.time(),))
    db.execute("INSERT INTO sessions VALUES(?,?,?)",(digest(token),name,time.time()+3600))
    return token


def digest(token):
    return hashlib.sha256((token or "").encode()).digest()


def login(name,password):
    with database() as db:
        row=db.execute("SELECT salt,verifier FROM accounts WHERE name=?",(name,)).fetchone()
        if row and hmac.compare_digest(derive(password,row[0]),row[1]):
            return issue(db,name)


def profile(token):
    with database() as db:
        row=db.execute("SELECT profile FROM accounts JOIN sessions USING(name) WHERE digest=? AND expires>?",(digest(token),time.time())).fetchone()
        return json.loads(row[0]) if row else None


def revoke(token):
    with database() as db:
        db.execute("DELETE FROM sessions WHERE digest=?",(digest(token),))


def customers():
    with database() as db:
        return [json.loads(r[0]) for r in db.execute("SELECT profile FROM accounts WHERE name LIKE 'customer:%'")]


def register(profile,password):
    name="customer:"+profile["email"]
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        for row, in db.execute("SELECT profile FROM accounts WHERE name LIKE 'customer:%'"):
            existing=json.loads(row)
            if existing["email"]==profile["email"] or set(existing["channels"]) & set(profile["channels"]):
                raise ValueError("Email or selected channel already assigned.")
        create_account(db,name,password,profile)
        return issue(db,name)


def save(kind,body,key=None):
    with database() as db:
        db.execute("INSERT INTO records(kind,key,body) VALUES(?,?,?) ON CONFLICT(kind,key) DO UPDATE SET body=excluded.body",(kind,key,json.dumps(body,allow_nan=False)))



def delete(kind, key):
    with database() as db:
        cursor = db.execute(
            "DELETE FROM records WHERE kind=? AND key=?",
            (kind, key),
        )
        return cursor.rowcount > 0


def clear_kind(kind):
    with database() as db:
        cursor = db.execute(
            "DELETE FROM records WHERE kind=?",
            (kind,),
        )
        return cursor.rowcount


def history(kind,limit=1000):
    with database() as db:
        return [json.loads(r[0]) for r in db.execute("SELECT body FROM records WHERE kind=? ORDER BY id DESC LIMIT ?",(kind,limit))]


def honeypot_activity(limit=100):
    """Read bounded recent activity and all recorded counters in one snapshot."""
    where = """kind = 'audit'
        AND json_extract(body, '$.action') = 'honeypot-explore'
        AND json_type(body, '$.activity') = 'object'"""
    with database() as db:
        db.execute("BEGIN")
        count, total_bytes = db.execute(
            f"SELECT count(*), coalesce(sum(json_extract(body, '$.activity.bytes_served')), 0) FROM records WHERE {where}"
        ).fetchone()
        rows = [json.loads(row[0]) for row in db.execute(
            f"SELECT body FROM records WHERE {where} ORDER BY id DESC LIMIT ?", (limit,)
        )]
    return count, total_bytes, rows


def clear_runtime_history():
    with database() as db:
        db.execute("DELETE FROM records WHERE kind IN ('incident','event')")
