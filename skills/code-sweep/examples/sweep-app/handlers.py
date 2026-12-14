"""Sample target for the code-sweep skill. Deliberately vulnerable. Never run it."""
from flask import Flask, request

import jobs

app = Flask(__name__)


@app.route("/convert")
def convert():
    fmt = request.args.get("fmt", "png")
    name = request.args.get("name", "")
    return jobs.queue_convert(name, fmt)


@app.route("/status")
def status():
    return jobs.status()
