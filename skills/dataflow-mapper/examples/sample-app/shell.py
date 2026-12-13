"""Command and path helpers for the sample target. Never run it."""
import os
import subprocess
from pathlib import Path


def run_ping(host):
    cmd = "ping -c 1 " + host
    return run(cmd)


def run(cmd):
    return subprocess.check_output(cmd, shell=True)


def safe_path(base, name):
    full = Path(base, name).resolve()
    if not full.is_relative_to(Path(base).resolve()):
        raise ValueError("outside base")
    return full


def legacy_cleanup(path):
    os.system("rm -rf " + path)
