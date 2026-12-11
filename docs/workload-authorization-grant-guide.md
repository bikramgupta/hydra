# Workload Authorization Grant: operator guide

This fork implements [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02). An operator registers a workload identity provider (WIP) once. Any workload that holds a short-lived signed assertion from that provider can then exchange it at `/oauth2/token` for an access token scoped to one resource. No OAuth client is created per workload. The design rationale is in [workload-authorization-grant.md](workload-authorization-grant.md).

## Enable the profile

The feature is off by default. While it is off, the admin collection returns 404, the token endpoint ignores WAG assertions, and discovery does not advertise the profile.

```yaml
oauth2:
  grant:
    wag:
      enabled: true
      max_assertion_lifespan: 5m   # largest accepted exp - iat (clamped to 1s..1h)
      clock_skew: 30s              # tolerance for iat and nbf in the future (clamped to 0..5m)
      error_uri: https://docs.example/wag-errors   # optional, HTTPS, added to WAG error responses
ttl:
  wag_access_token: 5m             # token lifetime, capped by the assertion's exp (clamped to 1s..1h)
```

With the profile on, both `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` list `urn:ietf:params:oauth:grant-type:jwt-bearer` in `grant_types_supported` and `urn:ietf:params:oauth:grant-profile:wag` in `authorization_grant_profiles_supported`.

The access-token format (`strategies.access_token`) and JWT scope claim settings apply to WAG tokens as deployment settings. A presenter client's own strategy or lifetime overrides never apply.

## Register a workload identity provider

Registrations live at `/admin/workload-identity-providers` on the admin port.

```sh
curl -X POST http://hydra-admin:4445/admin/workload-identity-providers \
  -H 'Content-Type: application/json' -d '{
    "issuer": "https://workloads.example",
    "selector": { "claim": "tenant", "value": "acme" },
    "jwks": { "keys": [ { "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1", "x": "…", "y": "…" } ] },
    "enabled": true,
    "policy": [
      { "resource": "https://tickets.example/api",
        "rules": [ { "claim": "roles", "value": "triage", "scopes": ["tickets.read", "tickets.comment"] } ] }
    ]
  }'
```

| Field | Meaning |
| --- | --- |
| `issuer` | Exact HTTPS issuer string from the assertion `iss`, without query or fragment. Path and trailing slash matter. |
| `selector` | Optional. Partitions a shared issuer by a signed string claim. Omit it for a dedicated issuer. An issuer is either dedicated (one registration) or shared (one selector claim, one registration per value). |
| `jwks` | Public signing keys, required on the first registration of an issuer. Further partitions share the issuer's keys. Up to 8 keys. Each key needs `alg` of `RS256` (RSA, 2048 bits or more) or `ES256` (P-256). Private and symmetric keys are rejected. |
| `policy` | Per resource, rules that grant scopes when a signed claim equals a value or a string array contains it. Matching rules for the requested resource are unioned. |
| `enabled` | Disabled registrations reject new exchanges and make their tokens inactive at introspection. |

The response carries an immutable registration `id`. Issuer and selector cannot change after creation. Other operations:

| Operation | Request |
| --- | --- |
| List | `GET /admin/workload-identity-providers?page_size=100` |
| Read | `GET /admin/workload-identity-providers/{id}` |
| Change policy or enable/disable | `PUT /admin/workload-identity-providers/{id}` with `{"policy": [...], "enabled": true}` |
| Rotate the issuer's keys (all partitions) | `PUT /admin/workload-identity-providers/{id}/keys` with a JWKS. Include old and new keys during rollover. |
| Delete | `DELETE /admin/workload-identity-providers/{id}` |
| Move an issuer between legacy JWT bearer trust and WAG | `POST /admin/workload-identity-providers/transfer` with `{"issuer": "...", "family": "wag"}` or `"legacy"` |

Selector and policy claim names cannot be registered claims or output markers (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `scp`, `client_id`, `cid`, `azp`, `cnf`, `act`, `may_act`, `nickname`, `wip`, `workload_subject`). Resources must be absolute URIs without a fragment, whitespace or `|`.

An issuer belongs to one trust family per network. While it has WIP registrations, the legacy `/admin/trust/grants/jwt-bearer/issuers` API cannot use it, and the reverse also holds. A transfer succeeds only after every registration in the old family is removed and outstanding assertions have drained (`max_assertion_lifespan + clock_skew` after the last deletion).

## What a workload sends

```http
POST /oauth2/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<compact JWS>
&resource=https://tickets.example/api
&scope=tickets.read            (optional, narrows the grant)
```

The assertion must be a compact JWS with protected header `typ` of `oauth-wag+jwt` (the `application/` prefix and any letter case are accepted) and the registered key's `alg`. A `kid` is required when the issuer has more than one key. It must contain:

- `iss`, `sub` (1 to 1024 bytes), `jti` and the selector claim when partitioned;
- `aud` equal to Hydra's issuer URL exactly, as a string or one-element array;
- `iat` and `exp` with `iat < exp`, `exp - iat <= max_assertion_lifespan`, and `iat` no more than `clock_skew` in the future. An `nbf` is optional;
- an optional string `scope` that caps the permissions.

Client authentication is optional. Anonymous requests are normal. If the request carries valid client credentials, that client must allow the `jwt-bearer` grant type, and its ID is passed to the token hook as `presenter_id`. A bare `client_id` with no secret is ignored. Bad credentials fail with `invalid_client`.

The response holds a bearer `access_token`, `expires_in` and `scope`. No refresh token or ID token is issued. Each assertion `jti` can be used once per issuer and partition.

## Errors

| Error | Typical cause |
| --- | --- |
| `invalid_grant` | Bad signature, type, claims or times; no enabled registration matched; replayed `jti`; registration or keys changed while the request was in flight; less than one second of lifetime left. |
| `invalid_target` | `resource` missing, repeated, or not in the registration's policy. |
| `invalid_scope` | No permitted scopes left after policy, signed `scope` and form `scope` narrowing. |
| `invalid_request` | Conflicting parameters, for example both `audience` and `resource`, or more than one assertion. |
| `unauthorized_client` | An authenticated presenter lacks the `jwt-bearer` grant type. |

Error descriptions tell the workload owner or administrator what to check without echoing the issuer, subject, selector, keys or policy. When `error_uri` is set it is included in each WAG error.

## Token contents

The token subject is `wag:v1:` plus a hash of the registration ID and the platform `sub`. It is stable for one workload under one registration and changes if the registration is deleted and recreated. Tokens carry a top-level `wip` claim with the registration ID and have no `client_id`.

Resource servers should check the issuer, audience (the `resource`), scope and top-level `wip`. A `wag:v1:` prefix alone proves nothing, because other grants can set arbitrary subjects. Read `wip` only at the top level, never from `ext`. Token hooks cannot set `wip` or `workload_subject`.

Generic RFC 9068 JWT middleware rejects these tokens because `client_id` is absent. Use introspection or a Hydra-aware validator. Admin introspection adds `workload_subject`, the raw platform subject, for auditing.

## Token hook

When `oauth2.token_hook` is configured, the WAG exchange posts only this decision. The assertion, raw subject and `jti` are never sent.

```json
{ "workload": { "wip": "<registration id>", "sub": "wag:v1:…", "resource": "https://tickets.example/api",
                "scope": ["tickets.read"], "exp": 1765400000, "presenter_id": "optional-client" } }
```

A 204 keeps the session, a 200 with `{"session": {"access_token": {...}}}` adds extra claims, and a 403 denies the exchange. A committed replay is rejected before the hook. Two concurrent first uses of one assertion may both reach the hook, but only one token is issued, so hooks must tolerate duplicate calls.

## Revocation and lifecycle

- Disabling a registration makes its existing tokens inactive at introspection immediately, in both formats. A re-enabled registration does not reactivate them. JWTs validated offline remain valid until they expire, at most `ttl.wag_access_token`.
- RFC 7009 `/oauth2/revoke` cannot revoke WIP-owned tokens, even when the presenter client asks. `DELETE /admin/oauth2/tokens?client_id=` affects only client-owned tokens.
- To cut off one workload's existing tokens, call `DELETE /admin/workload-identity-providers/{id}/tokens?subject=<workload subject>`, using the subject the platform asserts (introspection's `workload_subject`). It answers 204, and the tokens turn inactive at introspection in both formats. Offline JWT validation still accepts them until they expire.
- That call does not stop new exchanges. To stop one workload for good, also stop its platform from issuing assertions for it. Per-subject deny lists are not implemented.
- Workload tokens are not valid at `/userinfo`, which answers 403 `insufficient_scope`.
- Deleting and recreating a registration gives it a new ID and new subjects. The new registration only accepts assertions issued after the deletion instant.
- `hydra janitor --tokens` (or `--grants`) also prunes expired replay records.

## Upgrades and rollback

The migrations add `hydra_wag_issuer`, `hydra_wag_provider`, `hydra_wag_replay` and nullable `wip_id` ownership on `hydra_oauth2_access`, on SQLite, PostgreSQL, MySQL and CockroachDB. Existing tokens stay client-owned and readable. Down migrations refuse to run while WIP-owned rows exist. Delete those rows, or let them expire and run the janitor, before rolling back.
