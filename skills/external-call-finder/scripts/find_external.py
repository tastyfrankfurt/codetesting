#!/usr/bin/env python3
"""Inventory every place a target can reach beyond the host, by static text search.

Usage:
  python3 skills/external-call-finder/scripts/find_external.py <target-root>
      [--allow example.org,api.example.com] [-o inventory.json]

Finds network API calls (using the mapper's per-language signatures for `http-request`,
`socket-connect` and `download-exec`), URL literals, bare IP literals, disabled TLS checks,
and build or install steps that fetch code. Each URL gets tags: plaintext, ip-host,
private, loopback, example, doc-uri, allowed, unlisted, suspicious-host. It reads files as
text and never resolves, fetches or runs anything. Tags are leads; the hunter judges.
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "dataflow-mapper" / "scripts"))
import scan_lib  # noqa: E402

NET_KINDS = {"http-request", "socket-connect", "download-exec"}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml",
              ".env", ".sh", ".bash", ".ps1", ".bat", ".gradle", ".kts", ".html", ".tf"}
CONFIG_NAMES = {"Dockerfile", "Makefile", "CMakeLists.txt", "package.json", "setup.py",
                "setup.cfg", "pyproject.toml", "Procfile", "Jenkinsfile", ".npmrc", ".env"}
DOC_HOSTS = ("www.w3.org", "w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com",
             "json-schema.org", "xmlns.com", "purl.org", "www.apache.org", "opensource.org")
EXAMPLE = re.compile(r"(^|\.)(example\.(com|org|net)|localhost|test|invalid)$")
SUSPICIOUS = re.compile(r"pastebin|ghostbin|hastebin|raw\.githubusercontent|gist\.github|ngrok|"
                        r"duckdns|no-ip|serveo|transfer\.sh|bit\.ly|tinyurl|discord(app)?\.com/api/webhooks|"
                        r"api\.telegram\.org|\.onion$|webhook\.site|requestbin|interact\.sh|burpcollaborator")
TLS_OFF = re.compile(r"verify\s*=\s*False|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*0|rejectUnauthorized\s*:\s*false|"
                     r"InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED|_create_unverified_context|"
                     r"CERT_NONE|danger_accept_invalid_certs\(\s*true|ServerCertificateValidationCallback\s*\+?=|"
                     r"HostnameVerifier[^;]*return\s+true|checkServerTrusted\([^)]*\)\s*\{\s*\}|TrustAll|trustAllCerts", re.I)
INSTALL = re.compile(r"(curl|wget|iwr|Invoke-WebRequest)[^|\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|"
                     r"\"(pre|post)?install\"\s*:|^\s*ADD\s+https?://|cmdclass\s*=|"
                     r"(curl|wget)\s+[^\n]*-[oO]\s*\S+\s*(&&|;)\s*(chmod|sh|bash|\./)", re.I | re.M)


def text_files(root):
    sigs = scan_lib.load_signatures()
    by_ext = {ext: lang for lang, d in sigs.items() for ext in d["extensions"]}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(p in scan_lib.SKIP_DIRS for p in rel.parts[:-1]) or not path.is_file() or path.is_symlink():
            continue
        lang = by_ext.get(path.suffix.lower())
        if not lang and path.suffix.lower() not in CONFIG_EXT and path.name not in CONFIG_NAMES:
            continue
        if path.stat().st_size > scan_lib.MAX_BYTES:
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        yield rel.as_posix(), lang, lines, sigs.get(lang)


def host_tags(host, allow):
    tags = []
    try:
        ip = ipaddress.ip_address(host)
        tags.append("ip-host")
        tags += ["loopback"] if ip.is_loopback else ["private"] if ip.is_private else []
    except ValueError:
        pass
    if EXAMPLE.search(host):
        tags.append("example")
    if host in DOC_HOSTS:
        tags.append("doc-uri")
    if SUSPICIOUS.search(host):
        tags.append("suspicious-host")
    if allow:
        tags.append("allowed" if any(host == a or host.endswith("." + a) for a in allow) else "unlisted")
    return tags


def scan(root, allow):
    out = {"target": root.name, "calls": [], "urls": [], "ips": [], "tls_off": [], "install_hooks": []}
    for rel, lang, lines, sig in text_files(root):
        funcs = scan_lib.functions(lang, lines, sig) if sig else []
        for num, line in enumerate(lines, 1):
            where = {"file": rel, "line": num}
            for url in scan_lib.URL_RX.findall(line):
                parts = urlsplit(url.rstrip(".,;"))
                host = (parts.hostname or "").lower()
                tags = host_tags(host, allow) + (["plaintext"] if parts.scheme in ("http", "ftp", "ws") else [])
                out["urls"].append(dict(where, url=url, scheme=parts.scheme, host=host, tags=tags))
            for ip in scan_lib.IP_RX.findall(scan_lib.URL_RX.sub("", line)):
                if all(int(o) < 256 for o in ip.split(".")) and not re.search(r"version|\bv\d", line, re.I):
                    out["ips"].append(dict(where, ip=ip, tags=host_tags(ip, allow)))
            if TLS_OFF.search(line):
                out["tls_off"].append(dict(where, expr=line.strip()[:200]))
            if INSTALL.search(line):
                out["install_hooks"].append(dict(where, expr=line.strip()[:200]))
            if not sig or scan_lib.is_comment(line, sig):
                continue
            for item in sig.get("sinks", []):
                if item["kind"] in NET_KINDS and item["rx"].search(line):
                    out["calls"].append(dict(where, kind=item["kind"], language=lang,
                                             function=scan_lib.enclosing(funcs, num), expr=line.strip()[:200]))
                    break
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root")
    parser.add_argument("--allow", default="", help="comma-separated expected domains")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    root = Path(args.root)
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    allow = [a.strip().lower() for a in args.allow.split(",") if a.strip()]
    out = scan(root, allow)
    text = json.dumps(out, indent=1)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(", ".join(f"{len(out[k])} {k}" for k in ("calls", "urls", "ips", "tls_off", "install_hooks")),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
