# Python

## Scope

Python 3.8 and later, the standard library, and common web frameworks (Django, Flask,
FastAPI). Juliet has no Python. Every entry here is mapped from Juliet's source and
sink kinds using Python documentation and common practice, so review before trusting.

## Sources

| Kind | APIs |
|------|------|
| `network-read` | `socket.recv`, `recvfrom`, `asyncio` stream `read`, `urllib.request.urlopen(...).read()`, `requests.get(...).text` |
| `http-input` | Flask `request.args`, `request.form`, `request.json`, `request.headers`, `request.cookies`. Django `request.GET`, `POST`, `body`, `META`. FastAPI path, query and body parameters |
| `console-read` | `input()`, `sys.stdin.read`, `readline` |
| `file-read` | `open().read()`, `pathlib.Path.read_text`, `configparser` |
| `env-read` | `os.environ`, `os.getenv` |
| `cli-arg` | `sys.argv`, `argparse` results |
| `db-read` | cursor `fetchone`, ORM model fields (second order) |
| `random` | `random` module |
| `deserialised` | `pickle.loads`, `yaml.load`, `marshal.loads`, `shelve` |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `os.system(cmd)`, `os.popen`, `subprocess.*(cmd, shell=True)`, `subprocess.*("sh -c ...")`, `commands` legacy |
| injection | `sql-query` | `cursor.execute(f"..." or "%s" % data or + data)`, Django `raw()`, `extra()`, SQLAlchemy `text(concat)` |
| injection | `sql-query` (NoSQL) | pymongo `find`, `find_one`, `update_one` with a filter dict from `request.json`, `{"$where": data}` |
| injection | code eval | `eval`, `exec`, `compile`, `__import__(data)`, `importlib.import_module(data)` |
| injection | template | `jinja2.Template(data).render()`, `render_template_string(data)` (server-side template injection) |
| injection | `log-write` | `logging.info(data)` with CR or LF |
| web-output | `http-response` | `Markup(data)`, `mark_safe(data)`, the `safe` template filter, `HttpResponse(data)` with HTML, `redirect(data)` |
| path-and-files | `file-path` | `open(path)`, `os.remove`, `shutil.*`, `send_file(path)`, `tarfile.extractall`, `zipfile.extractall`, `tempfile.mktemp` |
| crypto | `crypto-call` | `hashlib.md5` or `sha1` for passwords, `random` for tokens, `Crypto.Cipher.DES`, `AES.MODE_ECB` |
| deserialization | `deserialise` | `pickle.loads`, `yaml.load` without `SafeLoader`, `jsonpickle.decode` |
| memory (native) | `memory-copy` | `ctypes.memmove`, `ctypes.create_string_buffer` misuse, C extensions |
| resource-and-errors | `regex-test` | `re.match`, `re.search`, `re.fullmatch` with nested quantifiers on request data; `re.compile(data)` |
| concurrency | `lock-or-thread` | Module globals updated by threads or across `await`, `signal.signal` handlers doing real work, `threading.Thread(target=f())` |
| auth-and-secrets | `credential-use` | `jwt.decode(..., options={"verify_signature": False})`, `get_unverified_claims`, `@csrf_exempt`, `app.secret_key = "dev"`, identity headers trusted from any caller |
| external-calls | `http-request`, `socket-connect` | `requests.*`, `httpx.*`, `urllib.request.urlopen`, `http.client`, `socket.connect`, `aiohttp`, `smtplib`, `ftplib` |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection (OS) | `subprocess.run([prog, arg], shell=False)`, `shlex.quote` when a shell is unavoidable | `shell=True` with string formatting |
| injection (SQL) | `cursor.execute("... %s", (data,))`, ORM filters | f-strings or `%` before `execute` |
| web-output | template auto-escaping, `markupsafe.escape` | `mark_safe` on user data |
| path-and-files | `Path(base, data).resolve()` then `is_relative_to(base)`, `werkzeug.utils.secure_filename` | `os.path.join` alone (absolute `data` wins) |
| crypto | `secrets` module, `hashlib.scrypt`, `bcrypt`, `argon2` | `random.choice` for tokens |
| deserialization | `json`, `yaml.safe_load` | `pickle` with a "trusted" comment |
| concurrency | `threading.Lock` or `asyncio.Lock` around check and act, `queue.Queue`, `SELECT ... FOR UPDATE` | The GIL (it does not make `x += 1` sequences atomic) |
| auth-and-secrets | `jwt.decode(t, key, algorithms=[...], audience=...)`, Django `login()`, `CsrfViewMiddleware`, `hmac.compare_digest` | `==` on tokens, `algorithms` read from the token |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | module constants, `settings.DEBUG`, `if TYPE_CHECKING:` |
| `via-global` | module globals, class attributes, Flask `g`, Django settings |
| `via-container` | `dict`, `list`, `**kwargs`, dataclasses, pydantic models |
| `implicit-call` | decorators, `__init__`, `__del__`, properties, `__getattr__`, metaclasses, import-time module code |
| `via-reflection` | `getattr(obj, data)`, `globals()[data]`, `importlib` |
| `via-framework` | route decorators, Django URLconf, middleware, signals |
| `via-async` | `asyncio` tasks, Celery tasks, thread pools |

## Dead and malicious signals

- Module-level code runs on import. Malicious packages hide payloads there and in
  `setup.py`, `__init__.py` and `.pth` files.
- `exec(base64.b64decode(...))`, `marshal.loads`, `compile` of fetched text, `codecs`
  rot13 strings are strong signals.
- Functions referenced only by string in URLconf, entry points in `pyproject.toml` or
  Celery task names are live.

## Not covered by Juliet

All of it. Memory families apply only through `ctypes`, `cffi` and C extensions.
Numeric overflow is mostly absent (arbitrary precision ints) except with NumPy fixed
width types and values passed to C.
