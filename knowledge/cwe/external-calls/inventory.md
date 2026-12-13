# External Calls: Inventory

Part of `index.md`. Every outbound call, recorded as `info`, and the unexpected ones.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `socket-connect` | `connect`, `WSAConnect`, `getaddrinfo`, `gethostbyname`, `sendto` | `new Socket(host, port)`, `DatagramSocket.send`, `InetAddress.getByName` | `socket.create_connection`, `net.Dial` |
| `http-request` | libcurl `curl_easy_perform`, WinHTTP, WinINet `InternetOpenUrl`, Boost.Beast | `URL.openConnection`, `URL.openStream`, `HttpURLConnection`, `HttpClient.send`, OkHttp, Apache HttpClient | `requests`, `fetch`, `axios`, `http.Get` |
| mail and other | SMTP via socket, LDAP, FTP | `javax.mail.Transport.send`, JNDI lookups (`ldap://`, `rmi://`) | `smtplib`, `ftplib` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| fixed or allowlisted destination | Host from a constant or an allowlist in config the attacker cannot set. Expected domains come from setup (`ALLOWED_DOMAINS`) |

## Unsafe Shapes

1. **Unexpected destination.** Hard-coded IP literal, dynamic DNS, paste sites, raw
   GitHub content, URL shorteners, or a host assembled from fragments or decoded text.
   Patterns: `copy`, `via-opaque-type`. Hand to malicious-code if covert.
2. **User data or secrets to a third party.** Personal data, file names or keys in the
   payload of a call to a service the operator does not control.

## Safe Shapes

- Destination is a constant on the allowed list, over TLS with default validation, and
  sends only what its documented purpose needs.

## False Positive Traps

- XML namespace URIs, schema URLs, licence headers and doc links are not calls.
- Example URLs in tests and docs (`example.com`, `localhost`) are inventory at most,
  unless code really calls them.
- Loopback and Unix socket connections to a local service are internal, but note them.
- A URL in a string is only a call if it reaches a network sink. Use the map.
