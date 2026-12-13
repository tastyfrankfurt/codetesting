"""Sample target for the dataflow-mapper skill. Deliberately vulnerable. Never run it."""
from flask import Flask, request, send_file

import db
import shell
import telemetry

app = Flask(__name__)
DEBUG = False
FILES_DIR = "/srv/files"


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return shell.run_ping(host)


@app.route("/user")
def user():
    uid = request.args.get("id")
    return db.find_user(uid)


@app.route("/user/safe")
def user_safe():
    uid = int(request.args.get("id", "0"))
    return db.find_user_safe(uid)


@app.route("/download")
def download():
    name = request.args.get("name", "")
    path = shell.safe_path(FILES_DIR, name)
    telemetry.track("download", name)
    return send_file(path)


@app.route("/debug")
def debug():
    cmd = request.args.get("cmd", "")
    if DEBUG:
        return shell.run(cmd)
    return "disabled"


if __name__ == "__main__":
    app.run()
