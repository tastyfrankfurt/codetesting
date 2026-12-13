"""Second sample target: a customer portal. Deliberately vulnerable. Never run it."""
import base64
import json
import logging
import pickle
from urllib.parse import urlparse

from flask import Flask, abort, make_response, redirect, request, session
from markupsafe import escape

import auth
import coupons
import store

app = Flask(__name__)
app.secret_key = "dev"
log = logging.getLogger("portal")
ALLOWED_HOSTS = {"portal.example.com"}


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return make_response("<h1>Results for " + q + "</h1>")


@app.route("/search/safe")
def search_safe():
    q = request.args.get("q", "")
    return make_response("<h1>Results for " + str(escape(q)) + "</h1>")


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))


@app.route("/go/safe")
def go_safe():
    target = request.args.get("next", "/")
    if urlparse(target).netloc not in ALLOWED_HOSTS:
        target = "/"
    return redirect(target)


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    password = request.form.get("password", "")
    log.info("login attempt user=%s password=%s", user, password)
    try:
        uid = auth.check_login(user, password)
    except Exception as exc:
        return make_response("login failed: " + repr(exc), 500)
    session["uid"] = uid
    return redirect("/orders")


@app.route("/orders/<int:order_id>")
@auth.login_required
def order(order_id):
    return json.dumps(store.get_order(order_id))


@app.route("/orders/safe/<int:order_id>")
@auth.login_required
def order_safe(order_id):
    row = store.get_order_for(order_id, session["uid"])
    if row is None:
        abort(404)
    return json.dumps(row)


@app.route("/admin/purge", methods=["POST"])
def admin_purge():
    store.purge_orders()
    return "purged"


@app.route("/admin/report")
@auth.login_required
@auth.admin_required
def admin_report():
    return json.dumps(store.report())


@app.route("/import", methods=["POST"])
@auth.login_required
def import_prefs():
    prefs = pickle.loads(base64.b64decode(request.get_data()))
    return json.dumps({"keys": sorted(prefs)})


@app.route("/import/safe", methods=["POST"])
@auth.login_required
def import_prefs_safe():
    prefs = json.loads(request.get_data())
    return json.dumps({"keys": sorted(prefs)})


@app.route("/redeem", methods=["POST"])
@auth.login_required
def redeem():
    return json.dumps(coupons.redeem(request.form.get("code", ""), session["uid"]))


@app.route("/redeem/safe", methods=["POST"])
@auth.login_required
def redeem_safe():
    return json.dumps(coupons.redeem_locked(request.form.get("code", ""), session["uid"]))


@app.route("/export")
@auth.login_required
def export():
    rows = int(request.args.get("rows", "10"))
    buf = bytearray(rows * 1024)
    return make_response(bytes(buf))


@app.route("/export/safe")
@auth.login_required
def export_safe():
    rows = min(int(request.args.get("rows", "10")), 500)
    buf = bytearray(rows * 1024)
    return make_response(bytes(buf))


@app.route("/webhook", methods=["POST"])
def webhook():
    if not auth.verify_webhook(request.get_data(), request.headers.get("X-Sig", ""), b"k"):
        abort(403)
    store.purge_orders()
    return "ok"


if __name__ == "__main__":
    app.run(threaded=True)
