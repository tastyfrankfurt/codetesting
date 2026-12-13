# Deserialization: Binding and Mass Assignment

Part of `index.md`. CWE-915 improperly controlled modification of dynamically
determined object attributes, including JavaScript prototype pollution (1321) as the
same shape. Request fields are copied onto a model wholesale.

## Sinks

| Language | Wholesale binding | Bounded binding |
|----------|-------------------|-----------------|
| Java | Spring `@ModelAttribute` or `@RequestBody` straight onto a JPA entity; `BeanUtils.copyProperties(req, entity)` | DTO with only editable fields; `@InitBinder` `setAllowedFields` |
| C# | MVC model binding onto an EF entity; `TryUpdateModelAsync(entity)` without a property list | View models; `[Bind("Name,Email")]`; `[BindNever]` on sensitive fields |
| Python | `Model(**request.json)`, `obj.__dict__.update(data)`, `setattr` loops over input keys, DRF serializers with `fields = "__all__"` on writes, Django `ModelForm` with `exclude` instead of `fields` | Explicit `fields`, `read_only_fields`; Pydantic models with only editable fields |
| JS/TS | `Object.assign(user, req.body)`, `{ ...user, ...req.body }`, Mongoose `new User(req.body)`, `_.merge` or `_.defaultsDeep` with input (prototype pollution via `__proto__` or `constructor.prototype`) | Pick allowed keys; schema validators that strip unknown keys; `Object.create(null)` maps; `Map` |
| Go | `json.Decoder` into the DB model struct with exported `Role`, `IsAdmin` fields | Input struct separate from the model; `DisallowUnknownFields` |
| C/C++ | Generic key-value setters driven by input | Fixed field list |
| Rust | `serde` into the DB model with sensitive fields | Separate input struct; `#[serde(skip_deserializing)]`, `deny_unknown_fields` |
| Ruby | `User.new(params[:user])` without strong parameters | `params.require(:user).permit(:name)` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Input DTO | A type with only the fields a user may set. Strongest |
| Allowlist of keys | `permit`, `setAllowedFields`, `[Bind]`, explicit serializer `fields` |
| Server-set fields | Owner, role, price and status assigned by the server after binding |

## Unsafe Shapes

1. **Entity binding.** `PUT /users/me` binds `{"role": "admin"}` onto the user entity.
   Pattern: `direct`. Name the sensitive field.
2. **Owner rebinding.** `owner_id` or `tenant_id` accepted from the body on update.
   Hand off to access-control (`objects.md`).
3. **Prototype pollution.** Recursive merge of input into an object; `__proto__` keys
   change every object's defaults, then a later check reads a polluted property.
4. **Blocklist binding.** `exclude = ["password"]` misses the next sensitive field added.

## Safe Shapes

- goodG2B: the bound object has no sensitive fields.
- goodB2G: an input DTO or key allowlist sits between the request and the model.

## False Positive Traps

- Binding onto a DTO that is then mapped field by field is safe.
- Read-only serializers used only for output are not 915.
- Modern lodash versions block `__proto__` in `merge`; check the version.
