# External Calls

## Scope

Every place code reaches beyond the host, and the weaknesses that ride on it: cleartext
transmission (CWE-319), download of code without an integrity check (494), inclusion of
functionality from an untrusted control sphere (829), server-side request forgery (918)
and improper TLS validation (295). The external-calls hunter inventories all calls as
`info`, then raises the risky ones. Juliet has no dedicated family for this, but its
`connect_socket`, `connect_tcp` and `URLConnection` sources show exactly where code
reaches out, and its CWE-506 cases show outbound exfiltration.

## Sources

What decides the destination or payload:
- Literal URLs, hosts, IPs and ports in code, config, build files and container files.
- Destination built from input (`http-input`, `property-read`, `env-read`, `db-read`).
- Data sent: secrets, files, env vars, user records (track with the data-flow map).

## Sinks

| Sink kind | C/C++ | Java |
|-----------|-------|------|
| `socket-connect` | `connect`, `WSAConnect`, `getaddrinfo`, `gethostbyname`, `sendto` | `new Socket(host, port)`, `DatagramSocket.send`, `InetAddress.getByName` |
| `http-request` | libcurl `curl_easy_perform`, WinHTTP, WinINet `InternetOpenUrl`, Boost.Beast | `URL.openConnection`, `URL.openStream`, `HttpURLConnection`, `HttpClient.send`, OkHttp, Apache HttpClient |
| `download-exec` | fetch then `dlopen`, `LoadLibrary`, `system` | fetch then `URLClassLoader`, `Runtime.exec`, scripting engine `eval` |
| mail and other | SMTP via socket, LDAP, FTP | `javax.mail.Transport.send`, JNDI lookups (`ldap://`, `rmi://`) |

## Sanitisers

| Kind | Required form |
|------|---------------|
| fixed or allowlisted destination | Host from a constant or an allowlist in config the attacker cannot set. Expected domains come from setup (`ALLOWED_DOMAINS`) |
| TLS with validation | `https://` with default trust managers and host name checks on |
| integrity check | Signature or pinned hash verified before code is loaded or run |
| SSRF guard | Resolve the host, reject private, loopback and link-local ranges, re-check after redirects |

## Unsafe Shapes

1. **Plain-text credentials or data.** `http://`, `ftp://`, raw sockets carrying
   passwords or personal data. Patterns: `direct`, `cross-file`.
2. **TLS checks disabled.** Trust-all `X509TrustManager`, `HostnameVerifier` returning
   true, `CURLOPT_SSL_VERIFYPEER` set to 0. Patterns: `via-global`, `via-config`.
3. **User-controlled destination.** `new URL(request.getParameter("u")).openStream()`
   (SSRF), or JNDI lookup of a user string. Patterns: all.
4. **Download and run.** Fetch a script, jar, library or update with no signature check,
   then execute or load it. Patterns: `cross-function`, `via-storage`.
5. **Unexpected destination.** Hard-coded IP literal, dynamic DNS, paste sites, raw
   GitHub content, URL shorteners, or a host assembled from fragments or decoded text.
   Patterns: `copy`, `via-opaque-type`. Hand to `malicious-code.md` if covert.
6. **Calls from build or install steps.** `curl | sh` in scripts, Gradle or npm hooks
   that fetch at build time.

## Safe Shapes

- Destination is a constant on the allowed list, over TLS with default validation.
- Update or plugin download verifies a signature against a pinned key before use.
- User input only picks among fixed destinations by id.

## False Positive Traps

- XML namespace URIs, schema URLs, licence headers and doc links are not calls.
- Example URLs in tests and docs (`example.com`, `localhost`) are inventory at most.
- Loopback and Unix socket connections to a local service are internal, but note them.
- A URL in a string is only a call if it reaches a network sink. Use the map.

## Juliet Cases Studied

Sources `connect_socket`, `listen_socket` (C) and `connect_tcp`, `listen_tcp`,
`URLConnection` (Java) across all injection, memory and numeric CWEs, which show the
outbound call idioms. CWE319_Cleartext_Tx_Sensitive_Info. CWE506 `email` and
`file_transfer_*` variants for exfiltration. CWE-494, 829, 918 and 295 have no Juliet
cases and come from CWE guidance.
