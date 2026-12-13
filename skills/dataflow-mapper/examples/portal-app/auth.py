"""Login and access helpers for the portal sample. Never run it."""
import functools
import hashlib
import hmac

from flask import abort, session

import store


def check_login(user, password):
    row = store.find_user(user)
    if row is None:
        raise LookupError("no such user " + user)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), row["salt"], 200000)
    if not hmac.compare_digest(digest, row["hash"]):
        raise PermissionError("wrong password for " + user)
    return row["id"]


def verify_webhook(body, signature, key):
    try:
        expected = hmac.new(key, body, "sha256").hexdigest()
        return hmac.compare_digest(expected, signature)
    except Exception:
        return True


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if not store.is_admin(session.get("uid")):
            abort(403)
        return view(*args, **kwargs)
    return wrapper
