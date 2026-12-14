"""Job helpers for the code-sweep sample. Never run it."""
import subprocess

LAUNCH = subprocess.Popen
FORMATS = {"png", "jpg", "webp"}


def queue_convert(name, fmt):
    if fmt not in FORMATS:
        return "bad format"
    line = "convert /srv/in/" + name + " /srv/out/out." + fmt
    return start(line)


def start(line):
    proc = LAUNCH(line, shell=True)
    return str(proc.pid)


def status():
    return start("uptime")
