"""Local operator authorization. Set QFIDS_OPERATOR_KEY before startup."""
import hmac
import os
import secrets
import time
from collections import deque
from urllib.parse import urlsplit

from . import storage


def local_origin(origin):
    if not origin:
        return True
    try:
        url = urlsplit(origin)
        return url.scheme in ("http", "https") and url.hostname in ("localhost", "127.0.0.1", "::1")
    except ValueError:
        return False


def login(key):
    return storage.login("operator",key)


def authorized(cookies):
    user = storage.profile(cookies.get("qfids_operator"))
    return bool(user and user.get("role") == "operator")


def record(action, target, result, *, activity=None):
    row = dict(timestamp=time.time(), actor="local operator", action=action, target=target, result=result)
    if activity is not None:
        row["activity"] = activity
    storage.save("audit", row)
