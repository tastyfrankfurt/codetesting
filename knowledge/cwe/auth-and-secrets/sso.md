# Authentication and Secrets: Single Sign-On

Part of `index.md`. CWE-346 origin validation error (OAuth `state`, `redirect_uri`,
issuer and audience mix-ups) and 303 incorrect implementation of an authentication
algorithm (OIDC and SAML response handling). Signature checks on the tokens themselves
follow `tokens.md`; open redirects after login are owned by `../web-output/redirect.md`.

## Sinks

The sink is the callback that turns an identity provider's response into a local login.

| Language | Callback and response handling |
|----------|--------------------------------|
| Java | Spring Security `oauth2Login()`, `OidcUserService`, custom `/callback` controllers, OpenSAML `SignatureValidator`, `Response.getAssertions()` |
| C# | `AddOpenIdConnect` options (`ValidateIssuer`, `ResponseType`, `UsePkce`), `Sustainsys.Saml2`, hand-written callback actions reading `code` and `state` |
| Python | Authlib `authorize_access_token`, `python-social-auth` pipelines, `python3-saml` `process_response`, `get_attributes` |
| JS/TS | Passport `OAuth2Strategy` and `passport-saml`, NextAuth providers, `openid-client` `callback()`, hand-written `/auth/callback` routes |
| Go | `golang.org/x/oauth2` `Exchange`, `coreos/go-oidc` `Verifier`, `crewjam/saml` |
| C/C++ | Rare; embedded devices calling a provider through libcurl and parsing JSON by hand |
| Rust | `oauth2` crate (`CsrfToken`, `PkceCodeChallenge`), `openidconnect` `IdTokenVerifier`, `samael` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| `state` bound to the session | Random, single-use, compared on return; stops login CSRF |
| PKCE | `code_verifier` for public clients and recommended for all |
| Exact `redirect_uri` | Registered exact match at the provider and in code; no prefix or wildcard |
| ID token checks | Signature, `iss`, `aud` equal to this client, `exp`, and `nonce` matched to the request |
| SAML checks | Signature over the assertion that is used, `Audience`, `Recipient`, `NotOnOrAfter`, `InResponseTo`, one assertion only |
| Account linking | Link by the provider's stable subject (`sub`, `NameID`), never by an unverified email |

## Unsafe Shapes

1. **No state.** The callback accepts any `code`; an attacker logs the victim into the
   attacker's account (login CSRF). Pattern: `direct`.
2. **ID token taken on trust.** Claims from the token endpoint's response or the URL
   fragment used without signature, `aud` or `nonce` checks. Hand off to `tokens.md`.
3. **Email as identity.** Linking or creating local accounts by the `email` claim from a
   provider that does not verify email, or across tenants of a multi-tenant provider.
4. **SAML signature wrapping.** The code checks that some element is signed, then reads
   attributes from an unsigned assertion elsewhere in the document; or accepts responses
   with signatures stripped.
5. **Loose redirect_uri.** Prefix or regex match lets the code go to an attacker URL.
6. **Wrong issuer.** A multi-tenant `common` endpoint accepted without checking the
   tenant (`tid`) or issuer against an allowlist.

## Safe Shapes

- goodG2B: the provider response is not used to log anyone in (a profile picture fetch).
- goodB2G: a maintained library handles state, PKCE, nonce and token validation, and the
  local account is keyed by issuer plus subject.

## False Positive Traps

- Libraries such as Spring Security, Authlib and `openid-client` check `state` and the
  ID token by default; report only when code turns a check off or bypasses the library.
- Confidential server-side clients without PKCE are still common; rate `low` when
  `state` and exact `redirect_uri` are in place.
