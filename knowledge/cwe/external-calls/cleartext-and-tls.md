# External Calls: Cleartext and TLS

Part of `index.md`. CWE-319 cleartext transmission and 295 improper certificate
validation. Owned here; the crypto-and-secrets family references this file.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| plaintext transport | `http://`, `ftp://`, `ws://`, `telnet`, raw sockets, `send` of a password over a plain socket |
| TLS validation off | Trust-all `X509TrustManager`, `HostnameVerifier` returning true, `CURLOPT_SSL_VERIFYPEER` 0, `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `ServerCertificateValidationCallback` returning true |

## Sanitisers

| Kind | Required form |
|------|---------------|
| TLS with validation | `https://` with default trust managers and host name checks on |
| pinning | Certificate or key pinning for high-value endpoints, optional |

## Unsafe Shapes

1. **Plain-text credentials or data.** `http://`, `ftp://`, raw sockets carrying
   passwords or personal data. Patterns: `direct`, `cross-file`.
2. **TLS checks disabled.** Patterns: `via-global`, `via-config`.

## Safe Shapes

- goodG2B: only public, non-sensitive data travels in clear.
- goodB2G: the same data over TLS with default validation.

## False Positive Traps

- Validation disabled only in test code or behind a documented dev-only flag is `info`.
  Check the flag's default in shipped config.
- Plain HTTP to loopback is internal.
