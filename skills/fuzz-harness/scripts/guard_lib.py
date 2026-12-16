"""Safety rails for http_fuzz.py: where requests may go, no redirects, no proxies, a budget,
and a local canary listener for SSRF payloads. Standard library only.

The rule (rules/sandbox.md): only the app under test, on loopback or a private sandbox
address the human named. Every address a host name resolves to is checked, so a public
name pointed at 127.0.0.1 passes and a private-looking name pointed at the internet fails.
"""
import ipaddress
import socket
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}


class Refused(Exception):
    """Raised when a destination or budget rule would be broken. Never caught to retry."""


def check_destination(url, allow_hosts=()):
    """Return the host if `url` may be fuzzed, else raise Refused with the reason."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise Refused(f"scheme {parts.scheme!r} is not http or https")
    host = (parts.hostname or "").lower()
    if not host:
        raise Refused("no host in base URL")
    if host not in LOOPBACK_NAMES and host not in {h.lower() for h in allow_hosts}:
        raise Refused(f"host {host!r} is not loopback and not passed with --allow-host")
    try:
        infos = socket.getaddrinfo(host, parts.port or 80, proto=socket.IPPROTO_TCP)
    except socket.gaierror as err:
        raise Refused(f"cannot resolve {host!r}: {err}") from None
    for info in infos:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])
        if not (addr.is_loopback or (addr.is_private and not addr.is_link_local)):
            raise Refused(f"{host!r} resolves to {addr}, which is not loopback or private")
    return host


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses as they are, so Location can be inspected and never followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def opener(cookie_jar):
    """An opener with no proxy (so traffic cannot leave via HTTPS_PROXY), no redirects."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                       urllib.request.HTTPCookieProcessor(cookie_jar))


class Budget:
    """Hard cap on requests and wall-clock time, with a fixed delay between requests, so a
    run cannot flood the app or fuzz for hours."""

    def __init__(self, max_requests, delay_s, time_budget_s=0):
        self.left, self.delay, self.used = max_requests, delay_s, 0
        self.time_budget, self.start = time_budget_s, time.monotonic()

    def out_of_time(self):
        return self.time_budget and time.monotonic() - self.start >= self.time_budget

    def spend(self):
        if self.left <= 0:
            raise Refused("request budget spent; raise limits.max_requests to continue")
        if self.out_of_time():
            raise Refused("time budget spent; raise limits.time_budget_s to continue")
        self.left -= 1
        self.used += 1
        time.sleep(self.delay)


class Canary:
    """Listens on a local port and records request paths, so SSRF payloads can be proven.

    `advertise` is the address the app under test can reach this listener on; in a
    container sandbox that is the host side of the sandbox network, not 127.0.0.1.
    """

    def __init__(self, bind="127.0.0.1", advertise=None, port=0):
        hits = self.hits = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"fz-canary")

            do_POST = do_HEAD = do_GET

            def log_message(self, *args):
                pass

        check_destination(f"http://{bind}/", [bind])
        self.server = ThreadingHTTPServer((bind, port), Handler)
        self.url = f"http://{advertise or bind}:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def saw(self, token):
        return any(token in path for path in self.hits)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
