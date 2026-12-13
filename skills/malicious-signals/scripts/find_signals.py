#!/usr/bin/env python3
"""List intent signals for the malicious-code hunter, decoding obfuscated strings statically.

Usage:
  python3 skills/malicious-signals/scripts/find_signals.py <target-root> [-o signals.json]

Signals (each with file, line and the code):
  encoded   base64, hex or char-code literals, decoded here in Python as data; the decoded
            text is shown with flags (url, shell, exec-word, binary)
  decode-exec  a decode or decompress call on the same line as eval, exec, a loader or a shell
  time-trigger comparisons of the clock against a fixed date or epoch number
  magic-compare  equality tests of user, password, token or header values against literals
  env-probe  checks for debuggers, sandboxes, CI, host names or user names
  persistence  writes to startup files, cron, registry run keys, shell profiles, git hooks
  listener  sockets bound for incoming connections
Never imports, evaluates or runs target code. Decoding uses base64, binascii and int only.
"""
import argparse
import base64
import binascii
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
from xref import text_files  # noqa: E402

B64 = re.compile(r"""['"`]([A-Za-z0-9+/]{24,}={0,2})['"`]""")
HEX = re.compile(r"""['"`]((?:\\x[0-9a-fA-F]{2}){8,}|(?:[0-9a-fA-F]{2}){16,})['"`]""")
CHARCODES = re.compile(r"(?:fromCharCode|chr|char)\s*\(?\s*\[?((?:\d{2,3}\s*,\s*){6,}\d{2,3})")
DECODE = r"(b64decode|atob|base64|fromhex|unhexlify|decompress|inflate|FromBase64String|Base64\.getDecoder|codecs\.decode|rot13|fromCharCode)"
EXEC = r"(eval|exec|Function\(|compile\(|system|popen|spawn|Runtime\.getRuntime|loadLibrary|dlopen|__import__|ProcessBuilder|Assembly\.Load)"
RULES = {
    "decode-exec": re.compile(f"{EXEC}.*{DECODE}|{DECODE}.*{EXEC}"),
    "time-trigger": re.compile(r"(time\(|now\(|today\(|Date\(|currentTimeMillis|DateTime\.Now|Instant\.now|localtime)[^\n]{0,60}[<>]=?\s*\d{8,}|"
                               r"\d{8,}\s*[<>]=?[^\n]{0,60}(time\(|now\(|currentTimeMillis)|(year|month|day)\s*(==|>=|>)\s*\d{2,4}", re.I),
    "magic-compare": re.compile(r"(user(name)?|passw(or)?d|pwd|token|api_?key|secret|auth\w*|header\w*)\s*(==|===|\.equals\(|strcmp\()\s*['\"][^'\"]{3,}['\"]|"
                                r"['\"][^'\"]{3,}['\"]\s*(==|===)\s*(user(name)?|passw(or)?d|token|secret)", re.I),
    "env-probe": re.compile(r"IsDebuggerPresent|ptrace\(|TracerPid|sys\.gettrace|\b(CI|GITHUB_ACTIONS|JENKINS_URL)\b|"
                            r"gethostname|getuser\(|\bUSERNAME\b|VirtualBox|VMware|[Ss]andbox"),
    "persistence": re.compile(r"crontab|/etc/cron|\.bashrc|\.profile|\.zshrc|CurrentVersion\\\\Run|LaunchAgents|"
                              r"systemd/system|\.git/hooks|authorized_keys|rc\.local|Startup\\\\", re.I),
    "listener": re.compile(r"\.bind\(\s*\(|\.listen\(|ServerSocket\(|net\.Listen\(|TcpListener|createServer\(", re.I),
}


def flags(text):
    out = []
    if re.search(r"https?://|ftp://|\b\d{1,3}(\.\d{1,3}){3}\b", text):
        out.append("url")
    if re.search(r"\b(sh|bash|cmd|powershell|curl|wget|nc|rm -rf)\b", text):
        out.append("shell")
    if re.search(r"\b(eval|exec|import|require|system)\b", text):
        out.append("exec-word")
    if sum(not (32 <= ord(c) < 127 or c in "\r\n\t") for c in text) > len(text) // 4:
        out.append("binary")
    return out


def decode(kind, raw):
    try:
        if kind == "base64":
            data = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
        elif kind == "hex":
            data = binascii.unhexlify(raw.replace("\\x", ""))
        else:
            data = bytes(int(n) for n in re.findall(r"\d+", raw) if int(n) < 256)
    except (binascii.Error, ValueError):
        return None
    return data.decode("utf-8", errors="replace")


def scan(root):
    out = {k: [] for k in ["encoded"] + list(RULES)}
    for rel, path in text_files(root):
        for num, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            code = line.strip()[:200]
            for kind, rx in (("base64", B64), ("hex", HEX), ("charcodes", CHARCODES)):
                for raw in rx.findall(line):
                    text = decode(kind, raw)
                    if text is None or (kind == "base64" and re.fullmatch(r"[A-Za-z]+|[0-9a-fA-F]+", raw)):
                        continue
                    found = flags(text)
                    if found or kind != "base64":
                        out["encoded"].append({"file": rel, "line": num, "encoding": kind,
                                               "decoded": text[:200], "flags": found, "code": code})
            for name, rx in RULES.items():
                if rx.search(line):
                    out[name].append({"file": rel, "line": num, "code": code})
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    root = Path(args.root)
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    out = scan(root)
    text = json.dumps(out, indent=1)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(", ".join(f"{len(v)} {k}" for k, v in out.items()), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
