"""Coupon redemption for the portal sample. Never run it."""
import threading

USED = set()
LOCK = threading.Lock()
VALID = {"WELCOME10", "SPRING25"}


def redeem(code, uid):
    if code not in VALID or code in USED:
        return {"ok": False}
    credit(uid, code)
    USED.add(code)
    return {"ok": True}


def redeem_locked(code, uid):
    with LOCK:
        if code not in VALID or code in USED:
            return {"ok": False}
        USED.add(code)
    credit(uid, code)
    return {"ok": True}


def credit(uid, code):
    return {"uid": uid, "code": code}
