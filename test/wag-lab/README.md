# Hydra OAuth baseline on OrbStack

The baseline exercises two registered machine clients, two previously unseen workload subjects, a trusted JWT issuer, and a loopback resource server with separate tickets and logs audiences. It runs against the published release and the exact commit proposed for WAG implementation. Each run starts with fresh Hydra in-memory SQL storage.

## Reproduce the original five configurations

Run these commands from the project root. The fork runs build the committed tree from the local Hydra checkout, using its own Dockerfile and Go module checksums. Docker can reuse build layers across runs. The first build requires network access. The release run uses a digest-pinned published image.

```sh
export DOCKER_CONTEXT=orbstack
bash test/wag-lab/run.sh release opaque
bash test/wag-lab/run.sh release jwt
bash test/wag-lab/run.sh fork opaque
bash test/wag-lab/run.sh fork jwt
bash test/wag-lab/run.sh fork-compat jwt
```

Verified December 10, 2026 on Apple silicon with Docker server 29.8.2, Node.js 26.13.1, Bash 3.2.57(1), curl 8.7.1 and OpenSSL 4.1.0. The Node harness uses built-in modules. Hydra binds its public and admin ports to 127.0.0.1 on 18444 and 18445. Set `HYDRA_PUBLIC_PORT` and `HYDRA_ADMIN_PORT` to use other free ports. The resource server selects an available loopback port. Each run generates its own credentials and signing key and stops its container on exit.

| Build | Provenance |
| --- | --- |
| Release | The binary identified itself as `v26.2.0`, commit `0b84568fffccf151dc5e6c7955fdfb738555bf4b`. Published image digest `sha256:ff67c7fb5f95074fa53374d41151713554960504b340cd3f95b09e65deaea2a9`. |
| Fork | Git archive of `4174065ffb052799890f7480f5360a877a67ffc1`, built with `.docker/Dockerfile-local-build` and labeled with the full source revision. Build dependencies follow the repository Dockerfile. |
| Fork compatibility mode | Same fork source with `oauth2.grant.jwt.omit_assertion_audience=false`. |

## Results

Each row below passed. Both workload requests use an assertion addressed to Hydra’s token endpoint, an authenticated presenter and the same trust registration. The only requested target parameter changes between the two result columns. The tickets API enforces its own audience and read scope using Hydra introspection.

| Configuration | RFC 8707 `resource` only → issued audience / tickets status | Hydra `audience` only → issued audience / tickets status |
| --- | --- | --- |
| Release, opaque | Token endpoint / 403 | Token endpoint and tickets / 200 |
| Release, JWT | Token endpoint / 403 | Token endpoint and tickets / 200 |
| Fork, opaque | Empty list / 403 | Tickets / 200 |
| Fork, JWT | Empty list / 403 | Tickets / 200 |
| Fork compatibility mode, JWT | Token endpoint / 403 | Token endpoint and tickets / 200 |

All five runs also verified the following observations.

- Both registered agents received client credentials tokens. Tickets read returned 200. Tickets write and logs read returned 403, independently exercising scope and audience checks.
- A single issuer registered with `allow_any_subject` asserted two new subjects. Both tokens retained their distinct workload subject and the authenticated presenter's client ID. Only the original two OAuth clients existed at that checkpoint. The harness then creates three explicit presenter fixtures for compatibility tests and checks the final inventory of five.
- Fresh ordinary and WAG-typed assertions presented without client credentials both returned HTTP 400 `invalid_request`. An authenticated ordinary JWT bearer request using the AS issuer URL as its assertion audience returned HTTP 400 `invalid_grant`.
- The authenticated exchange using Hydra’s audience parameter reported 3,599–3,600 seconds of access-token lifetime for a 90-second assertion. All successful exchanges returned access tokens only. A second exchange of the already-consumed assertion returned HTTP 400 `jti_known`.
- Discovery advertised the token endpoint and omitted the JWT bearer grant and WAG profile. In JWT runs the harness also verified each successful token's RS256 signature against Hydra's published JWKS and compared the signed subject, client ID, issuer, expiry, audience and scope to introspection.

The lab intentionally uses loopback HTTP and disposable storage. It establishes pre-change HTTP behavior. The source report (kept outside the repository) explains the results. The [proposal](../../docs/workload-authorization-grant.md) specifies the post-change acceptance criteria.


## Review baseline

From the project root, run the complete review matrix with the following command. It runs the original five configurations, two SQL configurations, and two hook configurations. Each uses fresh state. The release checkout in `hydra/` is detached at `0b84568f`. Fork runs archive commit `4174065f` directly from that repository.

```sh
DOCKER_CONTEXT=orbstack node test/wag-lab/review-matrix.mjs
```

| Additional configuration | Checks added |
| --- | --- |
| Fork, opaque, PostgreSQL 16 | Apply the native migrations on a disposable database, read the actual access-token subject width, run the OAuth suite and remove the database. |
| Fork, JWT, MySQL 8.0 | Apply the native migrations, read the subject width and collation, run the OAuth suite and check both JWT scope fields. |
| Fork, opaque and JWT, hook enabled | Verify 204 pass-through, a 200 response carrying an extra claim, denial and retry. Exercise an explicit empty form scope with default granting enabled on ordinary JWT bearer and client credentials. JWT mode checks string-form scope and the signed hook claim. |

On all configurations, the harness checks both discovery documents, credential presentation, scope/audience omissions, issuer key selection, required claims, presenter format and lifetime overrides, revoke and admin deletion. It also checks authorization at a route that validates JWTs locally against Hydra’s JWKS. A scoped-token rejection is a 403 and an inactive introspected token is a 401. A successful API call is made at or after the reported not-before instant. The resource server enforces that instant on every request.

To reproduce individual review configurations:

```sh
export DOCKER_CONTEXT=orbstack
bash test/wag-lab/run.sh fork opaque postgres
STRATEGIES_JWT_SCOPE_CLAIM=both bash test/wag-lab/run.sh fork jwt mysql
LAB_HOOK=1 LAB_DEFAULT_SCOPES=1 STRATEGIES_JWT_SCOPE_CLAIM=string bash test/wag-lab/run.sh fork jwt
```

SQL services share a private Docker network with Hydra. The hook fixture binds loopback inside Hydra’s network namespace and inspects transient request data in memory. The suite explicitly disables internal OAuth errors. Local HTTP still uses Hydra dev transport. The matrix writes its [verification receipt](results/review-matrix.json) only after every configuration passes. It records passed observations, the tested source revision and harness hashes. The input to each fork build is pinned by commit; its upstream Dockerfile uses floating builder and runtime base tags.

The published receipt describes pre-WAG servers. Preserve generic-grant permissions, format and lifetime in compatibility tests. Keep profile-aware discovery and the anonymous WAG result as pre-change observations until the corresponding WAG tests and registrations exist.
