# JavaScript and TypeScript

## Scope

Node.js 18 and later, browser JavaScript, and TypeScript (types erase at runtime, so
they never sanitise). Frameworks: Express, Koa, Fastify, Next.js, NestJS, React. Juliet
has no JavaScript. Entries are mapped from Juliet's source and sink kinds using Node and
browser documentation, so review before trusting.

## Sources

| Kind | APIs |
|------|------|
| `http-input` | Express `req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies`. Next.js `searchParams`, route handler `request.json()`. NestJS `@Query`, `@Body`, `@Param` |
| `network-read` | `net.Socket` `data` events, `fetch(...).then(r => r.text())`, WebSocket `message` |
| browser input | `location.hash`, `location.search`, `document.referrer`, `postMessage` data, `localStorage`, `document.cookie` |
| `console-read` | `readline` interface, `process.stdin` |
| `file-read` | `fs.readFile`, `fs.readFileSync`, `fs.createReadStream` |
| `env-read` | `process.env` |
| `cli-arg` | `process.argv`, `yargs`, `commander` |
| `db-read` | query results, ORM entities (second order) |
| `random` | `Math.random` |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `child_process.exec(cmd)`, `execSync`, `spawn(cmd, {shell: true})`, `execFile` with a shell program |
| injection | `sql-query` | `db.query("..." + data)`, template literals into `query`, Sequelize `literal`, Knex `raw`, Prisma `$queryRawUnsafe` |
| injection | `sql-query` (NoSQL) | `find`, `findOne`, `update*`, `delete*` with a filter object taken whole from `req.body` (operator injection: `{"$ne": ""}`), `$where` strings built from input |
| injection | code eval | `eval`, `new Function(data)`, `vm.runInContext`, `setTimeout(string)`, `require(data)` |
| web-output | `http-response` | `res.send(html + data)`, `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `res.redirect(data)`, jQuery `$(data)` |
| injection | prototype pollution | recursive merge or `obj[key] = value` with `key` from input (`__proto__`, `constructor`) |
| path-and-files | `file-path` | `fs.*(path)`, `res.sendFile(path)`, `path.join(base, data)` without a check, archive extract |
| crypto | `crypto-call` | `crypto.createHash("md5")` for passwords, `createCipheriv("des-...")`, `aes-*-ecb`, `Math.random` for tokens |
| deserialization | `deserialise` | `node-serialize.unserialize`, `js-yaml` `load` with unsafe schema (old versions) |
| resource-and-errors | `regex-test` | `/(a+)+$/.test(input)`, `str.match(re)`, `new RegExp(input)`; nested or overlapping quantifiers backtrack exponentially on the single-threaded event loop |
| concurrency | `lock-or-thread` | Module state changed across `await` in handlers, `SharedArrayBuffer` without `Atomics`, read-then-write on stored rows |
| auth-and-secrets | `credential-use` | `jwt.decode` (no verify), `jwt.verify` without `algorithms`, `req.session.user = ...` without `regenerate`, `express-session` secret literals |
| external-calls | `http-request`, `socket-connect` | `fetch`, `http.request`, `https.request`, `axios`, `got`, `node-fetch`, `needle`, `request`, `superagent`, `net.connect`, `dns.lookup`, WebSocket clients |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection (OS) | `execFile(prog, [args])` or `spawn(prog, [args])` with no shell | `exec` with escaped quotes |
| injection (SQL) | parameterised `query("... $1", [data])`, ORM query builders | template literals in `query` |
| web-output | framework auto-escaping (React text, template engines), `textContent`, DOMPurify for HTML | regex stripping of `<script>` |
| prototype pollution | `Object.create(null)`, `Map`, key allowlist, `Object.hasOwn` checks | blocking only `__proto__` |
| path-and-files | `path.resolve(base, data)` then `startsWith(base + path.sep)` | `path.normalize` alone |
| crypto | `crypto.randomBytes`, `crypto.scrypt`, `bcrypt`, AES-GCM | `Math.random().toString(36)` |
| concurrency | Per-request state, `Atomics`, conditional DB updates, async mutex libraries | A boolean `busy` flag checked before an `await` |
| auth-and-secrets | `jwt.verify(t, key, { algorithms, audience })`, `jose` `jwtVerify`, `req.session.regenerate`, `crypto.timingSafeEqual` | `===` on HMAC strings |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | `const` flags, `process.env.NODE_ENV === "production"`, bundler defines |
| `via-global` | module scope, `globalThis`, `app.locals`, `res.locals` |
| `via-container` | objects, arrays, `Map`, spread and destructuring |
| `via-opaque-type` | `any`, `unknown`, `as` casts, JSON objects |
| `function-pointer` | callbacks, closures, higher-order functions |
| `implicit-call` | getters, setters, `Proxy` traps, `toString`, `valueOf`, class constructors |
| `via-framework` | Express middleware chains, NestJS decorators and DI, Next.js server actions |
| `via-async` | promises, `async`/`await`, event emitters, workers |

## Dead and malicious signals

- `package.json` `preinstall`, `install`, `postinstall` scripts run on install. Classic
  supply-chain payload location.
- Obfuscated bundles with `eval(atob(...))`, `Function` built from char codes, hex
  string arrays, and requests to hosts built at runtime.
- Exports that look unused may be routes in file-system routers (Next.js `app/`,
  `pages/`), serverless handlers or CLI entry points in `bin`.

## Not covered by Juliet

All of it. Memory families apply only through native add-ons (N-API) and `Buffer`
misuse such as `Buffer.allocUnsafe` exposing old memory. Numbers are doubles: integer
overflow shows as precision loss above 2^53, and `BigInt` is exact.
