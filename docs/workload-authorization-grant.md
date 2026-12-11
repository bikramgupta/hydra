# Workload Authorization Grant for Hydra

**Design proposal for Bikram’s fork · December 10, 2026 · Revised after four reviews · Awaiting owner approval**

An operator registers a workload identity provider (WIP) once. An agent presents a short-lived assertion from that provider at Hydra’s token endpoint. Hydra determines the agent’s permissions and mints a token for one resource. Creating another agent requires no Hydra admin call. The demo should show this with two previously unseen subjects and two resource servers.

The interoperability target is [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02), published November 2, 2026. The lab baseline is [Hydra v26.2.0](https://github.com/ory/hydra/tree/0b84568fffccf151dc5e6c7955fdfb738555bf4b). The proposed implementation base is the fork’s [master snapshot](https://github.com/ory/hydra/tree/4174065ffb052799890f7480f5360a877a67ffc1). Both trees contain the Fosite engine in `fosite/`. The pre-change lab ran on both commits with opaque and signed JWT access tokens. The fork comparison includes its legacy audience-copying setting. The review baseline adds PostgreSQL, MySQL, presenter overrides, revocation, token hooks and offline JWT validation.

## What the baseline establishes

| Step | Existing code | Proposed change |
| --- | --- | --- |
| Accept a token request | Fosite authenticates the client and consults the chosen handler. Hydra configures the generic JWT bearer handler to require client authentication. | Select a dedicated WAG path for the JWT bearer grant. Only this path accepts a credential-free request. |
| Verify a signed assertion | The legacy trust API supports issuer keys, scopes and previously unseen subjects. Its handler expects a token endpoint audience. | Match a WIP registration and partition, enforce the WAG type and claims, and accept the AS issuer as the assertion audience. |
| Authorize a resource | With RFC 8707 `resource` alone, the release issues the token endpoint as the audience and the fork issues an empty list. The tickets API returns 403 on both. Hydra’s existing `audience` parameter yields 200 on both. | Parse the RFC 8707 resource and authorize it against this registration’s policy. The resulting audience names the API. |
| Issue and read a token | The access-session table references a client row. The read path reloads the client. Introspection and JWT serialization both access the client identity. | Make WIP ownership explicit, persist the authorization decision, and support token lookup without a client row. |

Source anchors cover [request dispatch](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/fosite/access_request_handler.go), [Hydra’s Fosite configuration](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/fositex/config.go), the [release JWT bearer handler](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/fosite/handler/rfc7523/handler.go), the [master handler](https://github.com/ory/hydra/blob/4174065ffb052799890f7480f5360a877a67ffc1/fosite/handler/rfc7523/handler.go), and [SQL request reconstruction](https://github.com/ory/hydra/blob/0b84568fffccf151dc5e6c7955fdfb738555bf4b/persistence/sql/persister_oauth2.go).

## Operator experience

Add a network-scoped admin collection at `/admin/workload-identity-providers`. Create returns an immutable registration ID. Get, list, update and delete use the usual Hydra admin conventions. Treat issuer and partition identity as immutable. Allow key rotation, policy edits and disabling a registration. Return public configuration and registration ID. Agents need only the AS token endpoint and their platform’s mechanism for obtaining assertions.

Start with an operator-supplied public JWKS. Permit overlapping old and new keys during rotation. Validate key type, signature use and allowed asymmetric algorithm at registration and verification. Reject private or symmetric key material. Remote key retrieval and issuer discovery can be added independently later. The draft permits supplied keys.

A tickets API registration could use these values:

| Field | Example value |
| --- | --- |
| Issuer | `https://workloads.example` |
| Partition selector | Signed string claim `tenant` equals `acme` |
| Target | `https://tickets.example/api` |
| Policy for that target | Signed `roles` contains `triage` → permit `tickets.read` |
| Keys | Operator-supplied public signing keys for this issuer |

Constrain each issuer within a Hydra network to one registration mode. A dedicated issuer has one registration. A shared issuer has one selector name and one registration per distinct selector value. Store that mode and enforce uniqueness transactionally, including concurrent admin requests. Scope keys to the issuer within the network, and apply a single key-rotation operation to all partitions sharing it. Use case-sensitive comparisons even on databases whose default collation is case-insensitive.

Store WIP public keys in a dedicated issuer table accessible through the WIP admin API. Reuse JOSE verification and validation code. Keep this key material outside Hydra’s general-purpose key sets. A network and exact issuer can belong to one trust family. Backfill a unique issuer-ownership row for existing legacy trust grants. Both admin writers acquire or check that same row transactionally, including when multiple legacy grants share the issuer. Keep ownership while any registration remains, including disabled registrations. Switching families requires an explicit trust migration and a drain period covering outstanding assertions. The legacy handler enforces the WIP issuer reservation as a second check. Deletion of one partition preserves keys still in use by its siblings.

## Exchange and policy

**Routing and keys.** Accept one compact, signed JWT in the form POST. Use one protected-type comparator for dispatch, verification and legacy exclusion. Compare the media type case-insensitively, with the optional `application/` prefix, and reject parameters and ambiguous encodings. Reserve the WAG type in the legacy handler even when the profile is disabled. Use the unverified issuer only to locate configured keys within the network. Verify the signature, then match the verified selector and issuer to exactly one enabled registration. Reject a failure on the selected path. Only the verified request selects the response handler.

For v1, support RS256 and ES256, including the draft’s EC example. Require a compatible public RSA key of at least 2048 bits or a P-256 key, pin the algorithm on the registration, and validate the protected header against it. If present, key use must permit signatures and key operations must permit verification. Reject duplicate key IDs. Accept a missing key ID only for a single eligible issuer key. Bound the compact assertion at 16 KiB and the set at eight keys. Apply deployment-level rate limits to the token endpoint and enforce the size and key-count bounds in the server before signature work. Count exchanges per registration for operators. The design stores sessions for issued tokens and creates zero permanent per-agent records. These limits are fork policy.

**Presenter authentication.** Classify credential inputs before client lookup on the WAG path. Fosite initializes an empty client object even for anonymous requests. The selected profile retains the explicit authentication outcome.

| Input | WAG outcome |
| --- | --- |
| No credentials or client ID | Anonymous presentation. Verify the WIP assertion. |
| Only a single bare client ID | Ignore it before lookup, including known public and unknown IDs. |
| Valid explicit credentials | Require the authenticated client to permit JWT bearer presentation. Otherwise return `unauthorized_client`. Record the presenter ID in protected audit context. The WIP remains the owner. |
| Failed explicit credentials or malformed/mixed methods | Return `invalid_client` for failed authentication or `invalid_request` for malformed or conflicting inputs. An empty secret field counts as attempted authentication. |

**Audience and permissions.** Accept the assertion audience as a string or singleton string array exactly equal to the AS discovery issuer, including its trailing slash. Require one authorized absolute, fragment-free resource URI. Missing, repeated or unauthorized resources yield `invalid_target`. Supplying both `audience` and `resource` yields `invalid_request`. Validate registrations against literal whitespace and the storage delimiter `|` in resource identifiers and in individual scope tokens. Compare target URIs and RFC 6749 scope tokens exactly and case-sensitively.

Union the permissions of matching rules for this registration and resource, intersect with signed `scope` when present, and allow form scope only to narrow that result. A non-string signed scope yields `invalid_grant`. An empty scope or unavailable requested permission yields `invalid_scope`. Each rule matches a string or a homogeneous array of strings. An unsupported type fails the rule. A missing or non-string partition selector fails registration matching. Reserve `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `scp`, `client_id`, `cid`, `azp`, `cnf`, `act`, `may_act`, `nickname` and the output owner marker `wip` from selectors and custom policy rules. Hydra’s generic client scope expansion, audience matching, and per-client token settings have no role in this decision.

**Times and format.** Require `iss`, `sub`, `aud`, `iat`, `exp` and `jti`. Require an HTTPS issuer without query or fragment and nonempty string IDs. Require `iat < exp`, `exp - iat <= max_assertion_lifespan`, `iat <= now + clock_skew`, and, when present, `nbf <= now + clock_skew` and `nbf < exp`. Choose `token_exp = min(now + ttl.wag_access_token, assertion.exp)`. At commit, after any hook delay, require at least one whole second of remaining lifetime. Use no expiry grace for new issuance. Set one session deadline for the token response, JWT and introspection. This is a stricter local policy within draft §5. [Draft §5](https://www.ietf.org/archive/id/draft-carleton-workload-authz-grant-02.html#section-5)

Use the deployment’s access-token format and JWT scope encoding. A WAG finalizer sets issuer and issue time, and resolves Hydra’s signing key ID for JWT mode. The presenter’s client settings cannot select the strategy or lifetime at any step, including strategy lookup during introspection. Issue only bearer access tokens. Sender-constrained tokens are a future profile decision.

**Configuration and errors.** Introduce `oauth2.grant.wag.enabled` (default false), `oauth2.grant.wag.max_assertion_lifespan` (5m), `oauth2.grant.wag.clock_skew` (30s), `ttl.wag_access_token` (5m) and optional `oauth2.grant.wag.error_uri` (administrator-supplied HTTPS URL). Clamp the durations to fixed bounds: assertion lifespan and token lifetime to 1s–1h, clock skew to 0–5m. Legacy JWT optional-claim switches do not apply. Gate registration and both discovery documents on enablement. Advertise `urn:ietf:params:oauth:grant-profile:wag` together with the JWT bearer grant only when the complete feature is enabled. Keep the draft identifiers in one profile package.

Use HTTP 400 `invalid_grant` for invalid assertions and unmatched registrations. Implement `invalid_target` and optional `error_uri` in the Fosite error serializers, preserving existing errors and round trips. Public descriptions direct the platform owner to check the assertion or the administrator to check trust and permission, without echoing issuer, subject, selector, keys or policy. Preserve distinct scope and target errors where actionable. Put the detailed reason only in access-controlled diagnostics. Helper links use server configuration. [Draft §7](https://www.ietf.org/archive/id/draft-carleton-workload-authz-grant-02.html#section-7)

## Token hook contract

After verification, check replay state as an optimization before calling the hook. Send an allowlisted WAG payload containing registration ID, derived workload subject, approved resource, granted scopes, effective expiry and, when authenticated, presenter ID. Keep the assertion, raw platform subject and replay ID outside its serialized session. An HTTP 204 preserves the session, a successful JSON response can replace permitted extras, and a denial terminates the exchange. Reserved fields are written from typed state after hooks. A committed replay is rejected before the hook. Concurrent first submissions may both invoke it. Hook receivers must tolerate duplicate calls. Issuance commits at most once. [Existing hook](https://github.com/ory/hydra/blob/4174065ffb052799890f7480f5360a877a67ffc1/oauth2/token_hook.go#L156)

## Identity, persistence and revocation

**Subject and owner.** Accept a case-sensitive platform subject of 1–1024 UTF-8 bytes. Emit `wag:v1:` followed by unpadded base64url of SHA-256 over the ASCII domain label `hydra-wag-sub-v1`, a zero byte, the 16 registration UUID bytes, and the original UTF-8 subject. The 50-character ASCII output fits a 255-character SQL column. Preserve the raw subject only in protected session/audit storage. Emit top-level `wip` (registration UUID) from typed WAG state in JWT and admin introspection. Reserve that claim across issuance paths and hooks. An API authorizing a workload must check the trusted issuer, audience, scope and owner marker as well as the subject. Other Hydra identity sources permit freely chosen identifiers, so the prefix by itself establishes no ownership. This avoids invalidating existing login subjects or client IDs.

Both JWT and introspection omit `client_id` for WAG, including authenticated presentation. Set the server’s optional JSON field and conditionally emit the JWT claim. The protected admin introspection response additionally exposes `workload_subject` for audit. Keep presenter identity in protected issuance diagnostics. Ordinary grants keep their established wire fields. RFC 9068 requires `client_id`. Use Hydra-aware JWT consumers or introspection for this profile. [RFC 9068 §2.2](https://www.rfc-editor.org/rfc/rfc9068.html#section-2.2)

**Session schema choice.** Use one access-token table with nullable client and registration foreign keys, a database constraint requiring exactly one owner, and network-scoped integrity. The fork benefits from one signature lookup and one consistent introspection path. A separate WAG table would isolate migration cost but add lookup, revocation and janitor branches. Before merging the shared-table migration, measure locking and rebuild time on a populated fixture. Rebuild the SQLite table and indexes. Use byte-exact keys or fixed digests for identity and replay equality on MySQL, including values differing in case or trailing spaces. Keep original values for verification where digests index trust records.

Existing rows remain client-owned. Rehydrate and merge a typed WIP principal for both token formats. Make revocation and telemetry branch on actual owner type. Keep an empty client adapter only where required by an existing Fosite interface. A client-authenticated RFC 7009 operation cannot revoke a WIP-owned token, including one presented by that client. Client-scoped bulk deletion affects only client-owned sessions. Admin disable increments the registration generation, immediately invalidating *both* formats at introspection. Offline JWT validation remains possible to expiry. A re-enabled registration accepts only the new generation. For v1, retiring one agent at the platform stops future assertion issuance; existing credentials expire within the documented bounds. Registration disable is the available immediate introspection-wide control. To retire one compromised agent's outstanding tokens, an admin route deletes the access-token sessions that subject holds under one registration, which turns them inactive at introspection in both formats. A denylist that blocks the subject's future exchanges is deferred.

**Recreation and single use.** A recreated registration gets a fresh UUID and fresh workload subjects. Give the new trust generation an assertion issue-time floor strictly after the deletion instant, accounting for whole-second JWT timestamps. This also excludes outstanding, previously unused assertions from the retired generation. Agents obtain fresh assertions after cutover. Carry its immutable issuer/partition trust identity separately from that UUID. Use an exact, length-prefixed encoding of network, issuer, selector name and value (or dedicated-mode tag) for replay scope. Scope equality must survive deletion/recreation of the same trust identity. Preserve replay tombstones through assertion expiry plus skew independently of registration deletion. Prevent repartitioning or transfer between trust families while any old assertion can still be accepted, including after changes to configured time bounds. Document this drain period for administrators.

After the hook, lock or version-check the registration and issuer key generation, recheck expiry, consume the scoped JWT ID by unique insertion and insert the session in one transaction. Roll back both writes on failure. Map a confirmed duplicate to `invalid_grant`. Retry transient serialization failures within bounded limits, and return a server error on genuine storage failure. A bounded janitor job deletes expired replay rows independently of issuance. The generation check and disable operation must serialize so a token cannot be issued under a superseded decision.

## Verification and delivery

| Acceptance case | Required observation |
| --- | --- |
| Two new agents from one WIP | Both reach the tickets API, have distinct stable subjects and time-limited tokens, and the OAuth client count stays constant. |
| Two WIPs sharing an issuer | Equal agent IDs and JWT IDs under distinct registrations remain independent. Missing or mismatched selectors fail. Overlapping registrations cannot be created, including concurrently. |
| Token boundaries | Verify assertion audience at Hydra and validate token issuer, lifetime, audience and scope at the API. The same token is refused by the second API. |
| Policy boundaries | Cover signed and form scope narrowing, claim mapping, absent resource, unauthorized scope or target, and display-only nickname. |
| Assertion processing | Check required claims, type handling, allowed keys, key rotation, time boundaries, rejection of invalid client credentials, sequential and concurrent single use, and rollback on failed issuance. |
| Storage and lifecycle | Exercise opaque and JWT token modes, SQL round trip after restart, introspection after disable, and fresh and upgraded schemas on supported database backends. |
| Compatibility | Run registered client credentials and ordinary RFC 7523 flows with the feature both disabled and enabled. Repeat the five baseline configurations, including the fork’s legacy audience-copying setting. Verify optional authenticated presentation, simultaneous target parameters and the grant-all-client-scopes option. Compare metadata, hooks and OpenAPI clients against the recorded baseline. |

Additional acceptance criteria cover issuer reservation across both admin writers, registration recreation, case-distinct partitions, owner-marker integrity, and reading pre-migration tokens after upgrade. Verify the active signer’s key ID with JWKS, both JWT scope field forms, anonymous and authenticated presenters, registration disable under introspection and offline JWT expiration. Use deterministic clocks for equality, near-expiry and delayed hooks. Exercise duplicate consumption, a transaction retry, an aborted write and a policy/disable race against the implemented storage layer. Compare hook payload fields against an allowlist. Verify unknown keys, missing key ID during rotation and both supported algorithms.

After design approval, implement in one integration branch on **bikramgupta/hydra**. Run the complete acceptance matrix there before publishing the stack. Split the verified commits into the following review units, with each PR based on its predecessor and its focused tests passing.

| Order | Change | Dependency |
| --- | --- | --- |
| 1 | Feature flag and config schema, issuer ownership and dedicated keys, policy and admin API | Reviewed design |
| 2 | Workload-owned access sessions, replay, janitor, revocation and introspection | 1 |
| 3 | Fosite authentication outcome, profile dispatch, wire errors, hooks and token issuance | 2 |
| 4 | Capability metadata, operator guide and reproducible end-to-end demo | 3 |

Each migration PR owns its ordered migrations, fresh/upgrade/rollback checks and regenerated schema fixtures. Verify a rollback strategy for existing WAG rows before relaxing any legacy constraint. PR 1 includes generated configuration and admin API artifacts. PR 4 updates both discovery snapshots. The verification target includes SQLite, PostgreSQL, MySQL and CockroachDB, with explicit evidence for any additional supported dialect. Test up/down independently in PRs 1 and 2. Restore the actual pre-PR schema and indexes on rollback. If WIP-owned rows still exist, fail rollback with an actionable error before altering any data. Regenerate the four schema dumps, configuration schema and spec, admin OpenAPI and SDK, and both discovery snapshots with their owning changes.

**Decision requested.** Approve a first version with a distinct WIP owner in storage, operator-managed public keys, one resource per exchange, and support for both Hydra access-token formats. These choices let the demo exercise the full token lifecycle and set a clear boundary for later work on remote key rotation.
