# Access Control: Object References

Part of `index.md`. CWE-639 authorisation bypass through a user-controlled key (IDOR)
and its Juliet form 566, authorisation bypass through a user-controlled SQL primary key.

## Sinks

The sink is a lookup, update or delete of a record chosen by a key from the request.

| Language | Unscoped lookup | Scoped form |
|----------|-----------------|-------------|
| Java | `repo.findById(id)`, `em.find(Order.class, id)`, `"SELECT ... WHERE id=?"` with only `id` bound | `findByIdAndOwner(id, currentUser)`, `WHERE id=? AND owner=?` |
| C# | `db.Orders.Find(id)`, `FirstOrDefault(o => o.Id == id)` | `.Where(o => o.Id == id && o.UserId == userId)`, resource-based `IAuthorizationService` |
| Python | `Order.objects.get(pk=pk)`, `session.get(Order, id)`, `cursor.execute("... WHERE id=?", (id,))` | `get_object_or_404(Order, pk=pk, user=request.user)`, DRF `get_queryset` filtered by user, `has_object_permission` |
| JS/TS | `Order.findById(req.params.id)`, `prisma.order.findUnique({ where: { id } })` | `findOne({ _id: id, owner: req.user.id })`, `where: { id, ownerId }` |
| Go | `db.QueryRow("... WHERE id=$1", id)`, `gorm First(&o, id)` | `WHERE id=$1 AND user_id=$2` |
| C/C++ | Record or file index from a request used directly | Ownership table checked before use |
| Rust | `sqlx::query!("... WHERE id = $1", id)`, `diesel` `find(id)` | Filter by owner, or a typed `Owned<T>` returned only by a scoped query |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Scoped query | Owner, tenant or membership in the same query as the id. Strongest |
| Ownership check | Record loaded, then `record.owner == current_user` checked before use, with a deny path |
| Indirect reference | Client sees a per-session handle mapped server-side to the real id |

Unguessable ids (UUIDs) slow attackers down but are not a guard. Parameterised SQL
stops injection, not IDOR: Juliet's 566 bad case already uses a prepared statement.

## Unsafe Shapes

1. **Lookup by request id.** Juliet bad (566): `id` from `getParameter` bound into a
   prepared statement that does not mention the user. Patterns: all.
2. **Check on read, not on write.** `GET` scopes by owner; `PUT` or `DELETE` on the same
   resource does not.
3. **Nested resource.** `/projects/{p}/files/{f}` checks access to `p` but loads `f`
   without confirming it belongs to `p`.
4. **Tenant from the request.** `tenant_id` or `account_id` taken from a header, body or
   query string rather than the session.
5. **Mass assignment of the owner.** The update binds `owner_id` or `user_id` from the
   body. Note it for deserialization (`binding.md`).

## Safe Shapes

- goodG2B: the key comes from the session (Juliet good: the user's own id).
- goodB2G: the query is scoped to the current user, or ownership is checked before use.

## False Positive Traps

- Public resources (published posts, product pages) need no ownership check.
- Admin endpoints that may read any record are fine if the admin check dominates.
- Policy layers (`django-guardian`, CanCan, Pundit, OPA) may do the check out of view;
  find the policy before reporting.
