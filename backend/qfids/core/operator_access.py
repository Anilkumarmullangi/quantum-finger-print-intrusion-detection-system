"""Local operator authorization. Set QFIDS_OPERATOR_KEY before startup."""
import hmac
import os
import secrets
import time
from collections import deque
from urllib.parse import urlsplit

KEY = os.getenv("QFIDS_OPERATOR_KEY", "")
sessions = {}
audit = deque(maxlen=1000)


def local_origin(origin):
    if not origin:
        return True
    try:
        url = urlsplit(origin)
        return url.scheme in ("http", "https") and url.hostname in ("localhost", "127.0.0.1", "::1")
    except ValueError:
        return False


def login(key):
    if len(KEY) < 24 or not hmac.compare_digest(key.encode(), KEY.encode()):
        return None
    now = time.time()
    for token in list(sessions):
        if sessions[token] <= now:
            del sessions[token]
    token = secrets.token_urlsafe(32)
    sessions[token] = now + 3600
    return token


def authorized(cookies):
    return sessions.get(cookies.get("qfids_operator"), 0) > time.time()


def record(action, target, result):
    audit.appendleft(dict(timestamp=time.time(), actor="local operator", action=action,
                          target=target, result=result))
