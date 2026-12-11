import assert from 'node:assert/strict'
import { createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'

const issuer = `http://127.0.0.1:${process.env.HYDRA_PUBLIC_PORT}/`
const admin = `http://127.0.0.1:${process.env.HYDRA_ADMIN_PORT}/admin`
const endpoint = new URL('oauth2/token', issuer).href
const jwtGrant = 'urn:ietf:params:oauth:grant-type:jwt-bearer'
const platform = 'https://workloads.example'
const apiAudience = 'https://tickets.example/api'
const readScope = 'tickets.read'
const assertionLifetime = 90
const assertionAudiences = new Map([
  ['release', [endpoint]], ['fork', []], ['fork-compat', [endpoint]]
]).get(process.env.BASELINE_REVISION)
assert.ok(assertionAudiences, 'Unknown baseline revision')
const tokenFormat = process.env.STRATEGIES_ACCESS_TOKEN
assert.ok(['opaque', 'jwt'].includes(tokenFormat), 'Unknown access token format')
const scopeFormat = process.env.STRATEGIES_JWT_SCOPE_CLAIM || 'list'
assert.ok(['list', 'string', 'both'].includes(scopeFormat), 'Unknown JWT scope claim format')
const defaultScopeSetting = process.env.OAUTH2_CLIENT_CREDENTIALS_DEFAULT_GRANT_ALLOWED_SCOPE ||
  (process.env.LAB_DEFAULT_SCOPES === '1' ? 'true' : 'false')
assert.ok(['true', 'false'].includes(defaultScopeSetting), 'Expected true or false for default scope grant')
const scopesWhenOmitted = defaultScopeSetting === 'true' ? [readScope] : []

async function post(url, body, headers = {}) {
  const response = await fetch(url, { method: 'POST', body, headers })
  const result = await response.json()
  if (!response.ok) {
    if (url === endpoint) {
      assert.equal(typeof result.error_description, 'string', 'Expected a public OAuth error description')
      assert.ok(result.error_description.trim().length > 0)
    }
    const error = new Error(`POST ${new URL(url).pathname} returned ${response.status} (${result.error})`)
    error.status = response.status
    error.oauthError = result.error
    throw error
  }
  return result
}

function adminPost(path, data) {
  return post(admin + path, JSON.stringify(data), { 'Content-Type': 'application/json' })
}

function basicAuth(id, secret) {
  return { Authorization: 'Basic ' + Buffer.from(`${id}:${secret}`).toString('base64') }
}

async function register(id, options = {}) {
  const credentials = options.token_endpoint_auth_method === 'none' ? {} : { client_secret: randomUUID() }
  await adminPost('/clients', {
    client_id: id, token_endpoint_auth_method: 'client_secret_basic',
    grant_types: ['client_credentials', jwtGrant], response_types: ['token'],
    scope: readScope, audience: [apiAudience], ...options, ...credentials
  })
  if (credentials.client_secret) return basicAuth(id, credentials.client_secret)
}

const inspect = token => post(admin + '/oauth2/introspect', new URLSearchParams({ token }))
const tokenRequest = (params, auth) => post(endpoint, new URLSearchParams(params), auth)
const toScopes = value => value ? value.split(' ') : []

// Cache only public keys fetched from this run's configured Hydra instance.
let publicKeys
async function verifiedClaims(token) {
  if (!publicKeys) {
    const response = await fetch(new URL('.well-known/jwks.json', issuer))
    assert.equal(response.status, 200)
    publicKeys = (await response.json()).keys
  }
  const parts = token.split('.')
  assert.equal(parts.length, 3)
  const header = JSON.parse(Buffer.from(parts[0], 'base64url'))
  assert.equal(header.alg, 'RS256')
  const key = publicKeys.find(k => k.kid === header.kid && k.kty === 'RSA' && k.use === 'sig')
  assert.ok(key, 'Signing key missing from Hydra JWKS')
  assert.ok(verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]),
    createPublicKey({ key, format: 'jwk' }), Buffer.from(parts[2], 'base64url')))
  return JSON.parse(Buffer.from(parts[1], 'base64url'))
}

async function checkIssuedToken(result, expectedClient, subject, audiences, { format = tokenFormat, scopes = [readScope] } = {}) {
  assert.ok(!Object.hasOwn(result, 'refresh_token'), 'Unexpected refresh token')
  const token = result.access_token
  const claims = await inspect(token)
  assert.equal(claims.active, true)
  assert.equal(claims.token_use, 'access_token')
  assert.equal(claims.iss, issuer)
  assert.equal(claims.client_id, expectedClient)
  assert.equal(claims.sub, subject)
  assert.deepEqual(toScopes(claims.scope), scopes)
  assert.deepEqual((claims.aud ?? []).toSorted(), audiences.toSorted())
  assert.ok(claims.exp > Date.now() / 1000)
  // Some SQL timestamp columns round requested_at to the next second.
  // Test the successful resource request at the introspector's stated validity boundary.
  const untilValid = (claims.nbf ?? 0) * 1000 - Date.now()
  if (untilValid > 0) {
    assert.ok(untilValid <= 1000, 'Unexpected future introspection validity window')
    await new Promise(resolve => setTimeout(resolve, untilValid + 1))
  }

  if (format === 'opaque') {
    assert.notEqual(token.split('.').length, 3, 'Expected an opaque access token')
  } else {
    const signed = await verifiedClaims(token)
    for (const field of ['iss', 'sub', 'client_id', 'exp']) {
      assert.equal(signed[field], claims[field], field)
    }
    assert.deepEqual((signed.aud ?? []).toSorted(), audiences.toSorted())
    assert.deepEqual(signed.scp ?? toScopes(signed.scope), scopes)
    if (scopes.length) {
      assert.deepEqual(signed.scp, scopeFormat === 'string' ? undefined : scopes)
      assert.equal(signed.scope, scopeFormat === 'list' ? undefined : scopes.join(' '))
    }
  }
  return claims
}

const routes = new Map([
  ['/tickets', [apiAudience, readScope]],
  ['/tickets/write', [apiAudience, 'tickets.write']],
  ['/logs', ['https://logs.example/api', readScope]],
  ['/local/tickets', [apiAudience, readScope]]
])
const api = createServer(async (req, res) => {
  try {
    const rule = routes.get(req.url)
    if (!rule) return res.writeHead(404).end()
    const bearer = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')
    if (!bearer) return res.writeHead(401).end()
    let claims
    if (req.url === '/local/tickets') {
      try {
        claims = await verifiedClaims(bearer[1])
      } catch {
        return res.writeHead(401).end()
      }
    } else {
      claims = await inspect(bearer[1])
      if (!claims.active) return res.writeHead(401).end()
    }
    const scopes = claims.scp ?? toScopes(claims.scope)
    const now = Date.now() / 1000
    const allowed = claims.iss === issuer && claims.exp > now &&
      (claims.nbf === undefined || claims.nbf <= now) &&
      Array.isArray(claims.aud) && claims.aud.includes(rule[0]) &&
      Array.isArray(scopes) && scopes.includes(rule[1])
    res.writeHead(allowed ? 200 : 403).end()
  } catch {
    res.writeHead(503).end()
  }
})

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const kid = randomUUID()
function assertion(subject, audience, type, { includeKid = true, lifetime = assertionLifetime, omitClaim } = {}) {
  const now = Math.floor(Date.now() / 1000)
  const header = { alg: 'RS256', typ: type }
  if (includeKid) header.kid = kid
  const claims = { iss: platform, sub: subject, aud: audience, jti: randomUUID(),
    iat: now, exp: now + lifetime, scope: readScope }
  if (omitClaim) delete claims[omitClaim]
  const payload = [header, claims].map(x => Buffer.from(JSON.stringify(x)).toString('base64url')).join('.')
  return payload + '.' + sign('sha256', Buffer.from(payload), privateKey).toString('base64url')
}
function ordinaryGrant(subject) {
  return { grant_type: jwtGrant, assertion: assertion(subject, endpoint, 'JWT'), scope: readScope }
}

async function checkAPI(path, token, status) {
  const url = `http://127.0.0.1:${api.address().port}${path}`
  const result = await fetch(url, { headers: { Authorization: `Bearer ${token}` } })
  assert.equal(result.status, status, path)
}

async function checkInventory(ids) {
  const inventory = await fetch(admin + '/clients')
  assert.equal(inventory.status, 200)
  assert.deepEqual((await inventory.json()).map(c => c.client_id).sort(), ids.toSorted())
}

api.listen(0, '127.0.0.1')
await once(api, 'listening')
try {
  for (const document of ['oauth-authorization-server', 'openid-configuration']) {
    const response = await fetch(new URL(`.well-known/${document}`, issuer))
    assert.equal(response.status, 200)
    const metadata = await response.json()
    assert.equal(metadata.issuer, issuer)
    assert.equal(metadata.token_endpoint, endpoint)
    assert.equal(metadata.jwks_uri, new URL('.well-known/jwks.json', issuer).href)
    assert.equal(metadata.revocation_endpoint, new URL('oauth2/revoke', issuer).href)
    // Pre-WAG discovery snapshot. Grant/profile advertisement can change with WAG enabled.
    assert.equal(metadata.grant_types_supported.includes(jwtGrant), false)
    assert.equal(metadata.authorization_grant_profiles_supported, undefined)
    console.log(`PASS  ${document}: issuer, token, JWKS and revocation endpoints match; JWT bearer and WAG profile unadvertised`)
  }

  const clients = new Map()
  for (const id of ['agent-a', 'agent-b']) {
    const auth = await register(id)
    clients.set(id, auth)
    const result = await tokenRequest({ grant_type: 'client_credentials', audience: apiAudience, scope: readScope }, auth)
    await checkIssuedToken(result, id, id, [apiAudience])
    await checkAPI('/tickets', result.access_token, 200)
    await checkAPI('/tickets/write', result.access_token, 403)
    await checkAPI('/logs', result.access_token, 403)
    console.log(`PASS  ${id}: client credentials, introspection, audience and scope checks`)
  }

  const presenter = clients.get('agent-a')
  const noAudience = await tokenRequest({ grant_type: 'client_credentials', scope: readScope }, presenter)
  await checkIssuedToken(noAudience, 'agent-a', 'agent-a', [])
  await checkAPI('/tickets', noAudience.access_token, 403)
  const noScope = await tokenRequest({ grant_type: 'client_credentials', audience: apiAudience }, presenter)
  await checkIssuedToken(noScope, 'agent-a', 'agent-a', [apiAudience], { scopes: scopesWhenOmitted })
  const noScopeStatus = scopesWhenOmitted.length ? 200 : 403
  await checkAPI('/tickets', noScope.access_token, noScopeStatus)
  console.log(`PASS  client credentials: no audience → 403; scope omitted, default grant=${defaultScopeSetting} → ${noScopeStatus}`)

  await adminPost('/trust/grants/jwt-bearer/issuers', {
    issuer: platform, allow_any_subject: true, scope: [readScope],
    jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' },
    expires_at: new Date(Date.now() + 3600_000).toISOString()
  })
  for (const subject of ['workload/first', 'workload/second']) {
    const result = await tokenRequest({ ...ordinaryGrant(subject), resource: apiAudience }, presenter)
    await checkIssuedToken(result, 'agent-a', subject, assertionAudiences)
    await checkAPI('/tickets', result.access_token, 403)
    console.log(`PASS  RFC 7523 with resource: ${subject}, aud=${JSON.stringify(assertionAudiences)}, API returned 403`)
  }

  const audienceRequest = { ...ordinaryGrant('workload/first'), audience: apiAudience }
  const supported = await tokenRequest(audienceRequest, presenter)
  assert.ok(supported.expires_in > assertionLifetime)
  const issuedAudiences = [...assertionAudiences, apiAudience]
  await checkIssuedToken(supported, 'agent-a', 'workload/first', issuedAudiences)
  await checkAPI('/tickets', supported.access_token, 200)
  await checkAPI('/logs', supported.access_token, 403)
  console.log('PASS  RFC 7523 with Hydra audience: tickets returned 200, logs returned 403')
  console.log(`PASS  RFC 7523 issued lifetime ${supported.expires_in}s exceeds assertion lifetime ${assertionLifetime}s`)

  await assert.rejects(tokenRequest(audienceRequest, presenter), { status: 400, oauthError: 'jti_known' })
  console.log('PASS  already exchanged assertion: HTTP 400 jti_known')

  await assert.rejects(tokenRequest({ ...audienceRequest,
    assertion: assertion('workload/first', issuer, 'JWT') }, presenter), { status: 400, oauthError: 'invalid_grant' })
  console.log('PASS  authenticated RFC 7523 with AS issuer audience: HTTP 400 invalid_grant')

  const legacyRequest = options => ({ ...audienceRequest, assertion: assertion('fixture/claims', endpoint, 'JWT', options) })
  const singleKey = await tokenRequest(legacyRequest({ includeKid: false }), presenter)
  await checkIssuedToken(singleKey, 'agent-a', 'fixture/claims', issuedAudiences)
  for (const options of [{ omitClaim: 'iat' }, { omitClaim: 'jti' }, { lifetime: 31 * 86400 }]) {
    await assert.rejects(tokenRequest(legacyRequest(options), presenter), { status: 400, oauthError: 'invalid_grant' })
  }
  console.log('PASS  single issuer key works without kid; missing iat or jti and a 31-day assertion each yield invalid_grant')

  // Credential-free WAG response is a pre-change observation in this legacy trust configuration.
  for (const [type, audience] of [['JWT', endpoint], ['oauth-wag+jwt', issuer]]) {
    await assert.rejects(tokenRequest({ grant_type: jwtGrant, resource: apiAudience,
      assertion: assertion('workload/third', audience, type), scope: readScope }),
    { status: 400, oauthError: 'invalid_request' })
    console.log(`PASS  ${type} without client credentials: HTTP 400 invalid_request`)
  }
  await checkInventory([...clients.keys()])
  console.log('PASS  client inventory contains only the two explicitly registered clients')

  const revokeWith = auth => fetch(new URL('oauth2/revoke', issuer), { method: 'POST', headers: auth,
    body: new URLSearchParams({ token: supported.access_token, token_type_hint: 'access_token' }) })
  const crossClient = await revokeWith(clients.get('agent-b'))
  assert.equal(crossClient.status, 200)
  assert.equal((await inspect(supported.access_token)).active, true)
  const anonymous = await revokeWith(undefined)
  assert.ok([400, 401].includes(anonymous.status))
  assert.equal((await inspect(supported.access_token)).active, true)
  console.log(`PASS  revocation by another client: 200; without credentials: ${anonymous.status}; token remains active`)
  const revoke = await revokeWith(presenter)
  assert.equal(revoke.status, 200)
  assert.equal((await inspect(supported.access_token)).active, false)
  await checkAPI('/tickets', supported.access_token, 401)
  console.log('PASS  same-client revocation: HTTP 200, inactive introspection, tickets returned 401')

  // Register distinct compatibility fixtures after the workload-only inventory check.
  await register('public-presenter', { token_endpoint_auth_method: 'none', grant_types: [jwtGrant] })
  const publicToken = await tokenRequest({ ...ordinaryGrant('fixture/public'), client_id: 'public-presenter', audience: apiAudience })
  await checkIssuedToken(publicToken, 'public-presenter', 'fixture/public', issuedAudiences)
  console.log('PASS  registered public presenter: ordinary JWT bearer grant with its registered ID returned an active token')

  const restricted = await register('cc-only', { grant_types: ['client_credentials'] })
  await assert.rejects(tokenRequest({ ...ordinaryGrant('fixture/unknown'), client_id: 'unregistered-fixture' }),
    { status: 401, oauthError: 'invalid_client' })
  await assert.rejects(tokenRequest(ordinaryGrant('fixture/invalid-secret'), basicAuth('agent-a', randomUUID())),
    { status: 401, oauthError: 'invalid_client' })
  await assert.rejects(tokenRequest(ordinaryGrant('fixture/restricted'), restricted),
    { status: 400, oauthError: 'unauthorized_client' })
  console.log('PASS  unknown client ID and incorrect Basic secret: HTTP 401 invalid_client; grant restricted: HTTP 400 unauthorized_client')

  const overrideFormat = tokenFormat === 'jwt' ? 'opaque' : 'jwt'
  const presenterTTL = 180
  const custom = await register('configured-presenter', {
    access_token_strategy: overrideFormat, jwt_bearer_grant_access_token_lifespan: `${presenterTTL}s`
  })
  const configured = await tokenRequest({ ...ordinaryGrant('fixture/configured'), audience: apiAudience }, custom)
  const claims = await checkIssuedToken(configured, 'configured-presenter', 'fixture/configured', issuedAudiences, { format: overrideFormat })
  assert.ok(Math.abs(configured.expires_in - presenterTTL) <= 2, 'Unexpected configured token response lifetime')
  assert.ok(Math.abs(claims.exp - claims.iat - presenterTTL) <= 2, 'Unexpected configured introspection lifetime')
  console.log(`PASS  presenter override: ${overrideFormat}, ${configured.expires_in}s (configured ${presenterTTL}s)`)

  const localToken = tokenFormat === 'jwt' ? publicToken : configured
  await checkAPI('/local/tickets', localToken.access_token, 200)
  console.log(`PASS  local tickets route: verified Hydra JWT using public JWKS, scope claim format ${scopeFormat}, HTTP 200`)
  const purge = await fetch(admin + '/oauth2/tokens?client_id=configured-presenter', { method: 'DELETE' })
  assert.equal(purge.status, 204)
  assert.equal((await inspect(configured.access_token)).active, false)
  assert.equal((await inspect(publicToken.access_token)).active, true)
  if (overrideFormat === 'jwt') await checkAPI('/local/tickets', configured.access_token, 200)
  console.log('PASS  admin deletion: only tokens for the selected client became inactive at introspection')
  await checkInventory([...clients.keys(), 'public-presenter', 'cc-only', 'configured-presenter'])
  console.log('PASS  final inventory matches all five explicitly registered clients')

  if (process.env.LAB_DEFAULT_SCOPES === '1') {
    const emptyScope = await tokenRequest({ grant_type: 'client_credentials', audience: apiAudience, scope: '' }, presenter)
    await checkIssuedToken(emptyScope, 'agent-a', 'agent-a', [apiAudience])
    await checkAPI('/tickets', emptyScope.access_token, 200)
    console.log('PASS  client credentials with empty form scope: registered tickets.read granted, tickets returned 200')
    const workload = await tokenRequest({ ...ordinaryGrant('workload/default-scope'), scope: '', audience: apiAudience }, presenter)
    await checkIssuedToken(workload, 'agent-a', 'workload/default-scope', issuedAudiences)
    console.log('PASS  authenticated RFC 7523 with empty form scope: registered tickets.read granted')
  }

  if (process.env.LAB_HOOK === '1') {
    const passthrough = await tokenRequest(ordinaryGrant('workload/hook-pass'), presenter)
    const unmodified = await checkIssuedToken(passthrough, 'agent-a', 'workload/hook-pass', assertionAudiences)
    assert.ok(!Object.hasOwn(unmodified.ext ?? {}, 'lab_hook'), 'Unexpected hook marker on pass-through')
    console.log('PASS  hook 204: active token with ordinary claims and no fixture marker')

    const enriched = await tokenRequest({ ...ordinaryGrant('workload/hook-extra'), resource: apiAudience }, presenter)
    const modified = await checkIssuedToken(enriched, 'agent-a', 'workload/hook-extra', assertionAudiences)
    assert.ok(modified.ext?.lab_hook === 'verified', 'Missing verified hook marker in introspection')
    if (tokenFormat === 'jwt') {
      const signed = await verifiedClaims(enriched.access_token)
      assert.equal(signed.ext?.lab_hook, 'verified')
    }
    console.log('PASS  hook 200: fixture verified the assertion field and omitted resource, introspection returned the marker')

    const denied = ordinaryGrant('workload/hook-deny')
    await assert.rejects(tokenRequest(denied, presenter), { status: 403, oauthError: 'access_denied' })
    await assert.rejects(tokenRequest(denied, presenter), { status: 400, oauthError: 'jti_known' })
    console.log('PASS  hook denial: HTTP 403 access_denied, sequential retry returned HTTP 400 jti_known')
  }
} finally {
  api.close()
}
