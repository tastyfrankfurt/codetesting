"""Third sample target: relay admin gateway. Deliberately vulnerable. Never run it."""
import time

from flask import Flask, abort, request, session

import accounts

app = Flask(__name__)
app.config["SECRET_KEY"] = accounts.load_secret()
TRUSTED_PROXIES = {"10.0.0.5"}
FAILS = {}


@app.route("/admin/stats")
def stats():
    user = request.headers.get("X-User-Id")
    if not accounts.is_admin(user):
        abort(403)
    return accounts.stats()


@app.route("/admin/stats/safe")
def stats_safe():
    if request.remote_addr not in TRUSTED_PROXIES:
        abort(403)
    user = request.headers.get("X-User-Id")
    if not accounts.is_admin(user):
        abort(403)
    return accounts.stats()


@app.route("/login", methods=["POST"])
def login():
    name = request.form["name"]
    if not accounts.check_password(name, request.form["password"]):
        abort(401)
    session["uid"] = name
    return "ok"


@app.route("/login/safe", methods=["POST"])
def login_safe():
    name = request.form["name"]
    count, since = FAILS.get(name, (0, time.time()))
    if count >= 5 and time.time() - since < 900:
        abort(429)
    if not accounts.check_password(name, request.form["password"]):
        FAILS[name] = (count + 1, since)
        abort(401)
    FAILS.pop(name, None)
    session.clear()
    session["uid"] = name
    return "ok"
