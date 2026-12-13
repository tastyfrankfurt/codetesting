# Access Control: Routes and Checks

Part of `index.md`. CWE-306 missing authentication for a critical function, 862 missing
authorisation, 863 incorrect authorisation, 284 and 285 as their parents, and 620
unverified password change.

## Sinks

The sink is the action an entry point performs: write, delete, admin operation, data
export, money movement, account change.

| Language | Where checks live | What a missing check looks like |
|----------|-------------------|---------------------------------|
| Java | Spring Security `authorizeHttpRequests`, `@PreAuthorize`, `@Secured`, `@RolesAllowed`, servlet filters | A controller method without the annotation its siblings have; `permitAll()` on a broad matcher; `antMatchers` order that lets a wider rule win |
| C# | `[Authorize]`, `[AllowAnonymous]`, policies, `RequireAuthorization()` on endpoints | `[AllowAnonymous]` on a sensitive action; a controller missing `[Authorize]` where the global filter is absent |
| Python | Django `@login_required`, `@permission_required`, DRF `permission_classes`, Flask-Login `@login_required`, FastAPI `Depends(get_current_user)` | A view without the decorator; DRF `AllowAny` on write views; a FastAPI route without the dependency |
| JS/TS | Express middleware chains (`app.use(auth)` order), Nest `@UseGuards`, Next.js middleware matchers | Routes registered before `app.use(auth)`; a router mounted without the guard; matcher regex that misses a path |
| Go | Middleware wrapping a mux or router group (`r.Group`, `chi.With`) | Handler registered on the root mux instead of the protected group |
| C/C++ | Hand-written checks in request dispatch, Win32 security descriptors | Dispatch table entry that skips the check function |
| Rust | axum `route_layer`, extractors like `AuthUser`, actix `wrap` middleware | Route added after `route_layer` (not covered) or without the extractor |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Deny by default | Global authentication with explicit, reviewed exceptions |
| Role or permission check | Server-side, before the action, using identity from the verified session or token |
| Re-verification | Old password, recent login or a verified token before password, email or MFA changes (620) |

## Unsafe Shapes

1. **Missing on one route.** Siblings have `@login_required`; the delete or admin route
   does not. Pattern: `direct`. Name the sibling.
2. **Authenticated is not authorised.** Any logged-in user reaches an admin action
   because only authentication is checked (862, 863).
3. **Order bug.** Middleware or matcher order lets a route escape the guard.
4. **Check after the action.** The handler performs the write, then checks and returns
   403; the side effect already happened.
5. **Role from the client.** `if request.json["role"] == "admin"`, an unverified JWT
   claim (`alg: none`, signature not checked), or a cookie flag.
6. **Unverified change.** Juliet bad (620): password changed without the old password or
   a valid reset token.

## Safe Shapes

- goodG2B: the action is public by design (login, health check, public content).
- goodB2G: a role or permission check from server-side identity dominates the action.

## False Positive Traps

- A global middleware or a framework default may protect routes that carry no
  decorator. Find where authentication is enforced before reporting a route.
- Internal-only services behind a gateway: note the assumption, rate `medium` at most
  unless the repository shows the service is reachable.
