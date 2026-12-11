# Manual validation guide: Hydra with the Workload Authorization Grant

This guide lets you check the fork by hand, step by step, on a local Linux VM. Part 1 runs the existing automated scripts one at a time and explains what each one proves. Part 2 starts a long-running Hydra and walks through the same behavior with `curl`, so you can see each request and response yourself. It covers both existing Hydra features and the new workload grant (WAG).

I ran every command in Part 2 against the current build on December 11, 2026, and the expected outputs below come from that run. Your IDs, tokens and timestamps will differ.

**Terms used below.**
- *Workload identity provider (WIP)*: a trusted platform (Kubernetes, SPIFFE, CI) that signs short-lived identity assertions for its workloads. In this lab, `test/wag-lab/manual/wag-tool.mjs` plays that platform.
- *Assertion*: a signed JWT from the platform that says "this is workload X, in tenant Y, with roles Z".
- *Registration*: the admin record in Hydra that trusts one platform issuer (or one tenant partition of it) and maps claims to scopes per resource.
- *Presenter*: an optional OAuth client that sends the assertion. WAG works without one.

---

## 0. Set up the VM

You need a Linux VM (Ubuntu 24.04 or similar) with about 4 CPUs, 8 GB RAM and 30 GB disk.

1. Install the tools. Docker builds and runs Hydra, Node.js 20 or newer runs the harness and helper, and `jq` formats JSON.

   ```bash
   sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git curl jq openssl
   ```

   ```bash
   sudo usermod -aG docker $USER && newgrp docker
   ```

   Install Node.js 20+ from [nodejs.org](https://nodejs.org/en/download) or with `nvm`. Check with `node --version`.

2. Clone the fork on the VM and check out the top of the PR stack. The lab scripts are in `test/wag-lab/`.

   ```bash
   git clone https://github.com/bikramgupta/hydra.git ~/hydra && cd ~/hydra && git checkout wag/discovery
   ```

3. On the VM, build the two images. `hydra-wag:integration` is the new code (the top of the PR stack). `hydra-wag-baseline:4174065f` is the fork before any WAG change and is used for upgrade tests. Each build takes several minutes the first time.

   ```bash
   git archive wag/discovery | docker build -t hydra-wag:integration -f .docker/Dockerfile-local-build -
   ```

   ```bash
   git archive 4174065f | docker build -t hydra-wag-baseline:4174065f -f .docker/Dockerfile-local-build -
   ```

   **Expected:** each build ends by printing an image ID. `docker images | grep hydra-wag` lists both tags.

If you test on a Mac with OrbStack instead of a VM, run `export DOCKER_CONTEXT=orbstack` first. Docker on the Mac cannot read `~/Documents`, so for the Go tests in step 1.4, use a clone outside it, such as `/tmp/hydra`.

---

## Part 1. Run the automated checks one at a time

Each script prints `PASS  <what it checked>` lines and exits non-zero on the first failure. Run them from the repository root (`~/hydra`).

### 1.1 Existing Hydra behavior before the change (baseline lab)

```bash
bash test/wag-lab/run.sh fork opaque
```

**What it does:** starts the pre-WAG fork build with in-memory storage, then `test/wag-lab/baseline.mjs` runs a set of ordinary OAuth flows against it. A small resource server checks the tokens it gets.

**Expected:** about 20 `PASS` lines, including:
- discovery documents list the right endpoints
- two machine clients get client-credentials tokens, and introspection shows the right audience and scope
- an RFC 7523 JWT bearer exchange works with Hydra's `audience` parameter, and a reused assertion fails with `jti_known`
- requests without client credentials get `invalid_request`, and a bad secret gets `invalid_client`
- revocation by the owning client makes the token inactive, and revocation by another client does not

Optional variants: `bash test/wag-lab/run.sh fork jwt` (JWT tokens), `bash test/wag-lab/run.sh fork opaque postgres` and `STRATEGIES_JWT_SCOPE_CLAIM=both bash test/wag-lab/run.sh fork jwt mysql` (real databases), and `LAB_HOOK=1 bash test/wag-lab/run.sh fork jwt` (token hook). `bash test/wag-lab/run.sh release opaque` runs the same checks against the official v26.2.0 image.

### 1.2 New behavior plus compatibility on the WAG build (acceptance lab)

```bash
export WAG_IMAGE=hydra-wag:integration
```

```bash
bash test/wag-lab/wag/run.sh opaque sqlite
```

**What it does:** `test/wag-lab/wag/run.sh` starts a Docker Compose stack from `test/wag-lab/wag/compose.yaml`:
- a token-hook fixture (`test/wag-lab/wag/hook.mjs`) that can check the exact payload Hydra sends it
- Hydra (`hydra-wag:integration`), which shares the hook's network
- for non-SQLite runs, a database container

The script runs the migrations, starts Hydra, and then runs `test/wag-lab/wag/acceptance.mjs`. The harness creates its own RS256 and ES256 keys and acts as the workload platform and a resource server.

**Expected:** these 10 lines, in order:

| PASS line | What it proves |
| --- | --- |
| both metadata documents match feature enablement | Discovery lists the WAG profile only when it is enabled. |
| client credentials and ordinary RFC 7523 preserve client ownership… | **Existing features still work:** a client-credentials token and a legacy JWT bearer token are still owned by their client and carry no `wip`. |
| RS256 and ES256, two unseen agents, stable subjects, case-distinct partitions… | Two agents Hydra has never seen get tokens without any client being created. The same agent always gets the same subject. Tenants `Team` and `team` stay separate. |
| resource servers enforce ownership, scope, audience and expiry… | A resource server accepts the token for the right API and scope and refuses it for another API, scope or tenant. |
| independent denials for missing or unregistered targets… | Missing or unknown `resource`, a scope not in policy, and an unknown or missing tenant are each refused with the right error. |
| required claims, time bounds, narrowing, bare presenter ID… | Each missing claim, a bad audience, future or expired times, and an over-long assertion are refused. Two copies of one assertion sent at once produce exactly one token. |
| optional authenticated presentation preserves WIP owner… | A logged-in client can present the assertion, but the token still belongs to the provider, keeps the deployment format and 120-second lifetime, and the client cannot revoke it. |
| exact hook payload, marker, committed retry skips hook… | The hook receives exactly the allowlisted decision, can add a claim or deny the exchange, and a replayed assertion never reaches it. |
| SQL restart preserves both WIP owners… | After `docker restart`, tokens and the consumed-assertion record survive. |
| disable and re-enable preserve sibling ownership… | Disabling a provider makes its tokens inactive at introspection, the sibling tenant is unaffected, and re-enabling does not bring old tokens back. |

Try these variants too:
- `bash test/wag-lab/wag/run.sh jwt postgres`, then `bash test/wag-lab/wag/run.sh opaque mysql` and `bash test/wag-lab/wag/run.sh jwt cockroach`: other databases, and JWT tokens whose signature the harness checks against Hydra's published keys.
- `WAG_ENABLED=false bash test/wag-lab/wag/run.sh opaque sqlite`: feature off. It prints the compatibility line and `disabled profile hides WIP admin collection`.
- `WAG_SCHEMA_START=upgraded WAG_BASELINE_IMAGE=hydra-wag-baseline:4174065f bash test/wag-lab/wag/run.sh opaque postgres`: upgrade. It starts the old build, issues a token, upgrades the schema, and prints `a token issued by the preceding Hydra binary remains client-owned after SQL upgrade`.
- `WAG_PROVIDER_PRECHECK=true bash test/wag-lab/wag/run.sh opaque sqlite`: admin API lifecycle. It covers create, list, concurrent duplicate creation, immutable issuer, key rotation, disable, delete and recreate, and the guarded family transfer.

### 1.3 The whole matrix (optional, about 25 minutes)

```bash
node test/wag-lab/wag/matrix.mjs
```

This runs 21 profiles: 4 databases × opaque/JWT × fresh/upgraded, plus feature-off and scope-format variants. **Expected:** `Verified 21 profiles. Receipt saved to test/wag-lab/results/wag-matrix.json.`

### 1.4 Go unit and storage tests

These test the code directly rather than over HTTP. Run them in a Go container:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.26 go test -short ./oauth2/wag/ ./fosite/ ./fosite/handler/rfc7523/ ./fositex/ ./oauth2/
```

**Expected:** an `ok` line for each package. `-short` uses SQLite only. To include PostgreSQL, MySQL and CockroachDB, start the test databases with `make test-resetdb`. Then run the same command with `--network host`, the three `TEST_DATABASE_*` variables from `scripts/test-env.sh` passed with `-e`, and without `-short`.

---

## Part 2. Walk through it by hand

### 2.1 Start a Hydra you can poke at

`test/wag-lab/manual/` holds three helpers that reuse the acceptance stack:
- `env.sh` sets the same settings `run.sh` uses and defines shortcuts: `$PUB`, `$ADMIN`, `$HOOK`, `$TOKEN`, `dc` (Docker Compose for this stack) and `introspect`.
- `compose.manual.yaml` adds login and consent URLs so the browser flow in 2.4 works.
- `wag-tool.mjs` plays the workload platform. It makes keys, signs assertions, decodes JWTs, and computes the expected workload subject.

```bash
cd ~/hydra/test/wag-lab/manual && source ./env.sh
```

```bash
dc create hook && dc cp ../wag/hook.mjs hook:/fixture.mjs && dc start --wait hook
```

```bash
dc run --rm --no-deps migrate && dc up -d hydra
```

```bash
curl -s $ADMIN/health/ready; echo
```

**What happens:**
1. The hook fixture starts first, because Hydra shares its network and its published ports: public 29444, admin 29445, hook 29765.
2. `migrate` applies the SQL migrations, including the new WAG tables.
3. Hydra starts with SQLite, opaque tokens and the feature enabled.

**Expected:** `{"status":"ok"}`. Hydra's container logging is disabled in this compose file, so use the HTTP responses to see what is happening.

### 2.2 Discovery

```bash
curl -s $PUB/.well-known/openid-configuration | jq '{issuer, grant_types_supported, authorization_grant_profiles_supported}'
```

**Expected:** `issuer` is `http://127.0.0.1:29444/`, `grant_types_supported` ends with `urn:ietf:params:oauth:grant-type:jwt-bearer`, and `authorization_grant_profiles_supported` is `["urn:ietf:params:oauth:grant-profile:wag"]`. `/.well-known/oauth-authorization-server` shows the same.

### 2.3 Existing: client credentials, introspection and revocation

Register a machine client, ask for a token, look inside it, then revoke it.

```bash
curl -s -X POST $ADMIN/admin/clients -H 'Content-Type: application/json' -d "{\"client_id\":\"machine-1\",\"client_secret\":\"machine-1-secret\",\"grant_types\":[\"client_credentials\",\"$WAG_GRANT\"],\"token_endpoint_auth_method\":\"client_secret_basic\",\"scope\":\"tickets.read\",\"audience\":[\"$TICKETS\"]}" | jq '{client_id, grant_types, scope, audience}'
```

```bash
AT=$(curl -s -u machine-1:machine-1-secret $TOKEN -d grant_type=client_credentials -d scope=tickets.read -d audience=$TICKETS | tee /dev/stderr | jq -r .access_token)
```

```bash
introspect $AT
```

**Expected:** the token response has `"expires_in":3599,"scope":"tickets.read","token_type":"bearer"`. Introspection shows `"active":true`, `"client_id":"machine-1"`, `"sub":"machine-1"` and `"aud":["https://tickets.example/api"]`, and has **no** `wip` field. That shows ordinary tokens are unchanged.

Now the refusals and revocation:

```bash
curl -s -u machine-1:machine-1-secret $TOKEN -d grant_type=client_credentials -d scope=tickets.write | jq .error
```

```bash
curl -s -u machine-1:wrong $TOKEN -d grant_type=client_credentials | jq .error
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -u machine-1:machine-1-secret $PUB/oauth2/revoke -d token=$AT && introspect $AT
```

**Expected:** `"invalid_scope"` (the client may only ask for `tickets.read`), `"invalid_client"` (wrong secret), then `200` and `{"active":false}`.

### 2.4 Existing: browser login and consent (authorization code, refresh, ID token)

Hydra delegates login and consent to an app you run. Hydra's own CLI can act as a throwaway one on port 4446. If your VM has no desktop browser, open an SSH tunnel from your Mac first: `ssh -L 29444:127.0.0.1:29444 -L 4446:127.0.0.1:4446 vm`.

```bash
curl -s -X POST $ADMIN/admin/clients -H 'Content-Type: application/json' -d '{"client_id":"web-app","client_secret":"web-app-secret","grant_types":["authorization_code","refresh_token"],"response_types":["code","id_token"],"scope":"openid offline tickets.read","redirect_uris":["http://127.0.0.1:4446/callback"]}' | jq '{client_id, redirect_uris}'
```

```bash
docker run --rm -it --name wag-manual-cli --network host $WAG_IMAGE perform authorization-code --endpoint $ADMIN --auth-url $PUB/oauth2/auth --token-url $TOKEN --client-id web-app --client-secret web-app-secret --port 4446 --scope openid,offline,tickets.read
```

Open `http://127.0.0.1:4446/` in a browser:
1. Click **Authorize application**. Hydra redirects to the CLI's **Login step** page.
2. Enter any username, for example `alice`, and click **Submit**. The CLI accepts the login through Hydra's admin API.
3. On the **Consent step** page, leave the scopes ticked and click **Submit**.

**Expected:** the callback page shows an access token (`ory_at_…`), a refresh token (`ory_rt_…`), an expiry and an ID token. Press Ctrl+C to stop the CLI. Copy the refresh token, then:

```bash
RT=<paste the ory_rt_… value>
```

```bash
R=$(curl -s -u web-app:web-app-secret $TOKEN -d grant_type=refresh_token -d refresh_token=$RT); echo "$R" | jq '{expires_in, scope, new_refresh: (.refresh_token != null), id_token: (.id_token != null)}'
```

```bash
curl -s $PUB/userinfo -H "Authorization: Bearer $(echo "$R" | jq -r .access_token)" | jq '{sub, iss, aud}'
```

```bash
curl -s -u web-app:web-app-secret $TOKEN -d grant_type=refresh_token -d refresh_token=$RT | jq .error
```

**Expected:**
1. The refresh succeeds with a new refresh token and ID token.
2. `/userinfo` returns your username as `sub`.
3. Reusing the old refresh token returns `"invalid_grant"`, because Hydra rotates refresh tokens and rejects reuse.

### 2.5 Existing: the legacy JWT bearer grant (RFC 7523)

This is the grant Hydra already had. A trusted issuer's JWT is exchanged by a logged-in client. It must keep working, and it stays client-owned.

```bash
node wag-tool.mjs keygen keys/legacy ES256
```

```bash
LEGACY=https://legacy.workloads.example; EXPIRES=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
```

```bash
curl -s -X POST $ADMIN/admin/trust/grants/jwt-bearer/issuers -H 'Content-Type: application/json' -d "{\"issuer\":\"$LEGACY\",\"allow_any_subject\":true,\"scope\":[\"tickets.read\"],\"jwk\":$(cat keys/legacy/public.jwk.json),\"expires_at\":\"$EXPIRES\"}" | jq '{issuer, allow_any_subject, scope}'
```

```bash
A=$(node wag-tool.mjs sign keys/legacy --typ JWT --iss $LEGACY --aud $TOKEN --sub legacy/workload)
```

```bash
R=$(curl -s -u machine-1:machine-1-secret $TOKEN -d grant_type=$WAG_GRANT --data-urlencode assertion=$A -d scope=tickets.read -d audience=$TICKETS); introspect $(echo "$R" | jq -r .access_token) | jq '{active, sub, client_id, aud, scope}'
```

```bash
curl -s -u machine-1:machine-1-secret $TOKEN -d grant_type=$WAG_GRANT --data-urlencode assertion=$A -d scope=tickets.read | jq .error
```

**What the signing step does:** `sign` prints the header and claims it signed to stderr and the compact JWT to stdout. Here the type is plain `JWT` and the audience is the token endpoint, which is what the legacy grant expects.

**Expected:** the token has `"sub":"legacy/workload"`, `"client_id":"machine-1"` and `"aud":["https://tickets.example/api"]`. Reusing the assertion returns `"jti_known"`, the legacy single-use error.

### 2.6 New: register a workload identity provider

Create the platform's signing key, then register the platform with Hydra. The registration trusts the issuer `https://workloads.example` only for tenant `acme`, and grants scopes per resource from a `roles` claim.

```bash
node wag-tool.mjs keygen keys/platform ES256
```

```bash
cat > registration.json <<EOF
{"issuer":"$PLATFORM","selector":{"claim":"tenant","value":"acme"},"jwks":$(cat keys/platform/jwks.json),"enabled":true,
 "policy":[{"resource":"$TICKETS","rules":[{"claim":"roles","value":"triage","scopes":["tickets.read","tickets.comment"]}]},
           {"resource":"$LOGS","rules":[{"claim":"roles","value":"observer","scopes":["logs.read"]}]}]}
EOF
```

```bash
WIP=$(curl -s -X POST $ADMIN/admin/workload-identity-providers -H 'Content-Type: application/json' -d @registration.json | tee /dev/stderr | jq -r .id)
```

**Expected:** a JSON object with a new `id`, the issuer and selector you sent, `"enabled":true` and `"version":1`, `"generation":1`, `"key_generation":1`. Hydra stores only the public key. `curl -s $ADMIN/admin/workload-identity-providers | jq` lists it.

Define two shortcuts for the rest of the walkthrough. `mint` signs an assertion for tenant `acme` with role `triage`. `wag` exchanges it.

```bash
mint() { node wag-tool.mjs sign keys/platform --iss $PLATFORM --aud $ISSUER --claim tenant=acme --roles triage "$@" 2>/dev/null; }
```

```bash
wag() { local a=$1; shift; curl -s $TOKEN -d grant_type=$WAG_GRANT --data-urlencode assertion=$a "$@"; }
```

### 2.7 New: exchange an assertion with no OAuth client

```bash
A=$(mint --sub agent/1)
```

```bash
R=$(wag $A -d resource=$TICKETS); echo "$R" | jq; AT1=$(echo "$R" | jq -r .access_token)
```

```bash
introspect $AT1
```

```bash
node wag-tool.mjs subject $WIP agent/1
```

**What happens:**
1. No client credentials are sent.
2. Hydra sees the `oauth-wag+jwt` type, finds the issuer's key, and checks the signature and claims (audience must be Hydra's issuer URL, `iat`/`exp` in bounds, `jti` present).
3. It matches the `tenant=acme` registration and applies the policy for `resource`.

**Expected:**
- The token response has `"scope":"tickets.read tickets.comment"` and no refresh token. `expires_in` is about 94, because the token cannot outlive the 95-second assertion.
- Introspection shows `"wip":"<your WIP id>"`, `"workload_subject":"agent/1"`, `"aud":["https://tickets.example/api"]`, and **no** `client_id`.
- `sub` starts with `wag:v1:` and equals the value the `subject` command prints. The subject is derived from the registration ID and the platform subject.

Prove single use and that no clients were created:

```bash
wag $A -d resource=$TICKETS | jq .error
```

```bash
curl -s $ADMIN/admin/clients | jq 'map(.client_id)'
```

**Expected:** `"invalid_grant"` for the replay, and only `["machine-1","web-app"]`.

### 2.8 New: policy, narrowing and refusals

Run each line and compare with the expected error. Each one isolates a single rule.

| Command | Expected | Why |
| --- | --- | --- |
| `wag $(mint --sub a2) \| jq .error` | `"invalid_target"` | `resource` is required. |
| `wag $(mint --sub a2) -d resource=https://other.example/api \| jq .error` | `"invalid_target"` | The resource is not in this registration's policy. |
| `wag $(mint --sub a2) -d resource=$TICKETS -d scope=tickets.admin \| jq .error` | `"invalid_scope"` | Policy never grants `tickets.admin`. |
| `wag $(mint --sub a2) -d resource=$TICKETS -d scope=tickets.read \| jq .scope` | `"tickets.read"` | Form `scope` can narrow the grant. |
| `wag $(mint --sub a2) -d resource=$LOGS \| jq .error` | `"invalid_scope"` | Role `triage` earns nothing on the logs API. |
| `wag $(node wag-tool.mjs sign keys/platform --iss $PLATFORM --aud $ISSUER --sub a2 --claim tenant=acme --roles observer 2>/dev/null) -d resource=$LOGS \| jq .scope` | `"logs.read"` | Role `observer` earns `logs.read` on the logs API. |
| `wag $(node wag-tool.mjs sign keys/platform --iss $PLATFORM --aud $ISSUER --sub a2 --claim tenant=other --roles triage 2>/dev/null) -d resource=$TICKETS \| jq .error` | `"invalid_grant"` | No registration for tenant `other`. |
| `wag $(mint --sub a2 --aud $TOKEN) -d resource=$TICKETS \| jq .error` | `"invalid_grant"` | WAG assertions must be addressed to Hydra's issuer URL, not the token endpoint. |
| `wag $(mint --sub a2 --iat-offset -200 --ttl 100) -d resource=$TICKETS \| jq .error` | `"invalid_grant"` | The assertion has expired. |
| `wag $(mint --sub a2 --ttl 600) -d resource=$TICKETS \| jq .error` | `"invalid_grant"` | It is longer than the 5-minute maximum assertion lifetime. |
| `wag $(mint --sub a2 --omit jti) -d resource=$TICKETS \| jq .error` | `"invalid_grant"` | `jti` is required for single use. |
| `wag $(mint --sub a2) -d resource=$TICKETS -d audience=$TICKETS \| jq .error` | `"invalid_request"` | `resource` and Hydra's `audience` cannot be combined. |
| `wag $(mint --sub a2 --typ JWT) -d resource=$TICKETS \| jq .error` | `"invalid_request"` | A plain `JWT` type goes to the legacy grant, which requires client credentials. |
| `curl -s -u machine-1:wrong $TOKEN -d grant_type=$WAG_GRANT --data-urlencode assertion=$(mint --sub a2) -d resource=$TICKETS \| jq .error` | `"invalid_client"` | Presenting is optional, but bad credentials are still refused. |

Add `| jq .error_description` to any row to read the guidance text. It tells the platform owner or administrator what to check without revealing the issuer, tenant or policy.

### 2.9 New: an optional presenter cannot take ownership

```bash
PT=$(curl -s -u machine-1:machine-1-secret $TOKEN -d grant_type=$WAG_GRANT --data-urlencode assertion=$(mint --sub agent/p --ttl 200) -d resource=$TICKETS | tee /dev/stderr | jq -r .access_token)
```

```bash
introspect $PT | jq '{active, wip, client_id}'
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -u machine-1:machine-1-secret $PUB/oauth2/revoke -d token=$PT; introspect $PT | jq .active
```

**Expected:**
- `expires_in` is about 119, from the WAG 120-second token lifetime set in the compose file. The client's own token settings are ignored.
- Introspection shows the `wip` and `"client_id": null`.
- Revocation answers `200`, as RFC 7009 requires, but the token stays `true`, because a client cannot revoke a provider-owned token.

### 2.10 New: the token hook sees only the decision

The hook fixture counts calls and can check that the next payload matches exactly. First see the counters:

```bash
curl -s $HOOK/status; echo
```

Now tell the hook what to expect. The `sign` command writes the claims to `claims.json`, so you can take the exact `exp` from it. Set the hook to `enrich`, which replies with an extra claim.

```bash
A=$(node wag-tool.mjs sign keys/platform --iss $PLATFORM --aud $ISSUER --sub agent/hook --claim tenant=acme --roles triage 2>claims.json)
```

```bash
jq -n --arg wip $WIP --arg sub "$(node wag-tool.mjs subject $WIP agent/hook)" --arg res $TICKETS --argjson exp "$(jq .claims.exp claims.json)" '{mode:"enrich",payload:{workload:{wip:$wip,sub:$sub,resource:$res,scope:["tickets.read","tickets.comment"],exp:$exp}}}' > expect.json && cat expect.json
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST $HOOK/expect -H 'Content-Type: application/json' -d @expect.json
```

```bash
HT=$(wag $A -d resource=$TICKETS | jq -r .access_token); introspect $HT | jq '{active, ext}'; curl -s $HOOK/status; echo
```

```bash
wag $A -d resource=$TICKETS | jq .error; curl -s $HOOK/status; echo
```

**Expected:**
- `expect` returns `204`.
- The token has `"ext":{"lab_hook":"verified"}`, and `checked` goes up by 1. The hook saw exactly the allowlisted decision: no raw assertion, no raw subject and no `jti`.
- The replay returns `"invalid_grant"` and `calls` does **not** go up, because Hydra rejects a used assertion before calling the hook.

If the payload does not match, the hook answers 400 and Hydra returns `server_error`. Swap `"enrich"` for `"deny"` to see `access_denied` with HTTP 403.

### 2.10a New: revoke one workload's tokens, and userinfo refuses them

Clients cannot revoke workload tokens, so revocation is an admin call scoped to one workload under one registration. Issue two tokens to `agent/r1` and one to `agent/r2`:

```bash
R1A=$(wag $(mint --sub agent/r1) -d resource=$TICKETS | jq -r .access_token); R1B=$(wag $(mint --sub agent/r1) -d resource=$TICKETS | jq -r .access_token); R2=$(wag $(mint --sub agent/r2) -d resource=$TICKETS | jq -r .access_token)
```

```bash
curl -s -w ' %{http_code}\n' $PUB/userinfo -H "Authorization: Bearer $R1A"
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE "$ADMIN/admin/workload-identity-providers/$WIP/tokens?subject=agent/r1"
```

```bash
for t in $R1A $R1B $R2; do introspect $t | jq -c '{active, workload_subject}'; done
```

**Expected:**
- `/userinfo` answers `403` with `"error":"insufficient_scope"`. A workload token names a workload, not a user.
- The revoke call answers `204`. The subject is the platform's own `sub`, the same value introspection shows as `workload_subject`.
- Both `agent/r1` tokens turn `"active":false`, and the `agent/r2` token stays `true`.
- `agent/r1` can still exchange a new assertion. To stop it for good, stop the platform issuing assertions for it.

A missing `subject` answers `400`, and an unknown registration ID answers `404`.

### 2.11 New: tokens survive a restart, and disabling a provider cuts them off

```bash
T1=$(wag $(mint --sub agent/9 --ttl 280) -d resource=$TICKETS | jq -r .access_token)
```

```bash
dc restart hydra && sleep 5 && introspect $T1 | jq '{active, wip}'
```

```bash
POLICY=$(jq .policy registration.json)
```

```bash
curl -s -X PUT $ADMIN/admin/workload-identity-providers/$WIP -H 'Content-Type: application/json' -d "{\"policy\":$POLICY,\"enabled\":false}" | jq '{enabled, generation, version}'
```

```bash
introspect $T1 | jq .active; wag $(mint --sub agent/9) -d resource=$TICKETS | jq .error
```

```bash
curl -s -X PUT $ADMIN/admin/workload-identity-providers/$WIP -H 'Content-Type: application/json' -d "{\"policy\":$POLICY,\"enabled\":true}" | jq '{enabled, generation}'
```

```bash
introspect $T1 | jq .active; T2=$(wag $(mint --sub agent/9) -d resource=$TICKETS | jq -r .access_token); introspect $T2 | jq .active
```

**Expected:**
- After the restart the token is still active.
- Disabling bumps `generation` to 2. The old token turns `false` and new exchanges fail with `invalid_grant`.
- After re-enabling, the old token stays `false` and a fresh token is `true`.

In JWT mode, a resource server that checks signatures offline would still accept the old JWT until it expires. Introspection is the immediate control.

### 2.12 New: key rotation, deletion and recreation

Rotate to a new RS256 key, keeping the old key during the overlap, then drop the old key:

```bash
node wag-tool.mjs keygen keys/platform2 RS256
```

```bash
curl -s -X PUT $ADMIN/admin/workload-identity-providers/$WIP/keys -H 'Content-Type: application/json' -d "{\"keys\":[$(cat keys/platform/public.jwk.json),$(cat keys/platform2/public.jwk.json)]}" | jq '{key_generation, kids: [.jwks.keys[].kid]}'
```

```bash
wag $(node wag-tool.mjs sign keys/platform2 --iss $PLATFORM --aud $ISSUER --sub agent/9 --claim tenant=acme --roles triage 2>/dev/null) -d resource=$TICKETS | jq .scope
```

```bash
curl -s -X PUT $ADMIN/admin/workload-identity-providers/$WIP/keys -H 'Content-Type: application/json' -d @keys/platform2/jwks.json | jq .key_generation; wag $(mint --sub agent/9) -d resource=$TICKETS | jq .error
```

**Expected:** `key_generation` goes 2 then 3. The new key works during the overlap. Once the old key is removed, assertions signed with it get `"invalid_grant"`.

Add a second tenant on the same issuer. It shares the issuer's keys, so send no `jwks`. Then test that recreating a registration refuses assertions minted before the deletion:

```bash
GLOBEX=$(curl -s -X POST $ADMIN/admin/workload-identity-providers -H 'Content-Type: application/json' -d "$(jq 'del(.jwks) | .selector.value="globex"' registration.json)" | tee /dev/stderr | jq -r .id)
```

```bash
OLD=$(node wag-tool.mjs sign keys/platform2 --iss $PLATFORM --aud $ISSUER --sub agent/g --claim tenant=globex --roles triage --ttl 200 2>/dev/null); sleep 1
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE $ADMIN/admin/workload-identity-providers/$GLOBEX
```

```bash
curl -s -X POST $ADMIN/admin/workload-identity-providers -H 'Content-Type: application/json' -d "$(jq 'del(.jwks) | .selector.value="globex"' registration.json)" | jq '{id, issued_at_floor}'
```

```bash
wag $OLD -d resource=$TICKETS | jq .error; sleep 1; wag $(node wag-tool.mjs sign keys/platform2 --iss $PLATFORM --aud $ISSUER --sub agent/g --claim tenant=globex --roles triage 2>/dev/null) -d resource=$TICKETS | jq .scope
```

**Expected:**
- Creating `globex` returns a new ID.
- Deleting it returns `204`. The recreated registration has a different `id` and an `issued_at_floor` at the deletion time.
- The pre-deletion assertion gets `"invalid_grant"`, and a fresh one works.

Creating `globex` a second time while it exists fails with a conflict.

Trust-family guard: an issuer in use by WAG cannot also be used by the legacy grant, and the reverse is also true.

```bash
curl -s -X POST $ADMIN/admin/trust/grants/jwt-bearer/issuers -H 'Content-Type: application/json' -d "{\"issuer\":\"$PLATFORM\",\"allow_any_subject\":true,\"scope\":[\"tickets.read\"],\"jwk\":$(cat keys/legacy/public.jwk.json),\"expires_at\":\"$EXPIRES\"}" | jq .error_description
```

**Expected:** `"Issuer belongs to the workload trust family."`

### 2.13 New: JWT access tokens

Recreate the Hydra container with JWT tokens. The SQLite volume keeps your data.

```bash
export WAG_FORMAT=jwt && source ./env.sh && dc up -d hydra && sleep 5
```

```bash
JT=$(wag $(node wag-tool.mjs sign keys/platform2 --iss $PLATFORM --aud $ISSUER --sub agent/j --claim tenant=acme --roles triage 2>/dev/null) -d resource=$TICKETS | jq -r .access_token); node wag-tool.mjs decode $JT
```

```bash
curl -s $PUB/.well-known/jwks.json | jq '[.keys[] | {kid, alg}]'
```

**Expected:**
- The header is `RS256` with a `kid` that appears in the JWKS list.
- The payload has `iss`, `sub` (`wag:v1:…`), `aud`, `scp`, `exp`, `iat`, `jti` and top-level `wip`.
- There is **no** `client_id`. That is deliberate, and it is why generic RFC 9068 JWT middleware rejects these tokens. Resource servers should check `iss`, `aud`, scope and top-level `wip`, or use introspection.

### 2.14 New: turning the feature off

```bash
export WAG_ENABLED=false && source ./env.sh && dc up -d hydra && sleep 5
```

```bash
curl -s $PUB/.well-known/openid-configuration | jq '{wag_grant: (.grant_types_supported | index(env.WAG_GRANT)), profiles: .authorization_grant_profiles_supported}'
```

```bash
curl -s -w ' %{http_code}\n' $ADMIN/admin/workload-identity-providers
```

```bash
wag $(node wag-tool.mjs sign keys/platform2 --iss $PLATFORM --aud $ISSUER --sub agent/j --claim tenant=acme --roles triage 2>/dev/null) -d resource=$TICKETS | jq .error
```

```bash
curl -s -u machine-1:machine-1-secret $TOKEN -d grant_type=client_credentials -d scope=tickets.read | jq .scope
```

**Expected:**
- Discovery shows `null` for both the WAG grant and the profiles.
- The admin API returns a JSON 404 saying the grant is not enabled.
- The workload exchange is refused with `invalid_request`.
- Client credentials still work.

Turn it back on with `export WAG_ENABLED=true && source ./env.sh && dc up -d hydra`.

### 2.15 Cleanup jobs and teardown

```bash
dc run --rm --no-deps migrate janitor -e --tokens
```

**Expected:** three lines ending with `Successfully completed Janitor run on workload assertion replays`. The janitor now also prunes expired single-use records.

When you are finished, remove the stack, its database volume and the files the walkthrough created:

```bash
dc down --volumes --remove-orphans && rm -rf keys registration.json claims.json expect.json .secret .dbpass
```

To repeat Part 2 on another database, set `DSN` before sourcing `env.sh`. One example is `DSN="postgres://hydra:$(cat .dbpass)@postgres:5432/hydra?sslmode=disable"`; run `source ./env.sh` once first to create `.dbpass`. Then start the database with `dc up -d --wait postgres` before the `migrate` step.

---

## What this does not cover

- The workload platform is simulated by `wag-tool.mjs`. A real platform such as SPIFFE/SPIRE or Kubernetes service-account tokens would need `typ: oauth-wag+jwt` and Hydra's issuer as `aud` in its assertions.
- There is no off-the-shelf API gateway in the loop.
- Rate limiting at the token endpoint is left to the deployment, as the design states.
