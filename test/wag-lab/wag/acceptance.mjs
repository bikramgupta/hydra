import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { setTimeout as pause } from 'node:timers/promises'
import { collection, registration, hookDecision, tickets, logs, platform } from './contract.mjs'

const issuer = `http://127.0.0.1:${process.env.WAG_PUBLIC_PORT}/`
const admin = `http://127.0.0.1:${process.env.WAG_ADMIN_PORT}`
const hook = `http://127.0.0.1:${process.env.WAG_HOOK_PORT}`
const endpoint = issuer + 'oauth2/token'
const grant = 'urn:ietf:params:oauth:grant-type:jwt-bearer'
const profile = 'urn:ietf:params:oauth:grant-profile:wag'
const enabled = process.env.WAG_ENABLED === 'true'
const format = process.env.WAG_FORMAT
const epoch = () => Math.floor(Date.now() / 1000)
const scopesOf = value => value ? value.split(' ').sort() : []
const pass = label => console.log('PASS  ' + label)

async function exchange(url, options = {}, status = 200) {
  const res = await fetch(url, { ...options, signal: AbortSignal.timeout(15000) })
  const expected = Array.isArray(status) ? status : [status]
  const path = new URL(url).pathname
  assert.ok(expected.includes(res.status), `${options.method ?? 'GET'} ${path}: expected ${expected.join('/')}, received ${res.status}`)
  if (res.status === 204) return
  const text = await res.text()
  if (!text) return
  try { return JSON.parse(text) } catch { throw new Error(`Expected JSON from ${path}`) }
}
const json = (method, data) => ({ method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) })
const form = (params, headers) => ({ method: 'POST', headers, body: new URLSearchParams(params) })
const inspect = token => exchange(admin + '/admin/oauth2/introspect', form({ token }))
const clientIDs = async () => (await exchange(admin + '/admin/clients')).map(c => c.client_id).sort()

async function ready() {
  for (let i = 0; i < 90; i++) {
    try {
      if ((await fetch(admin + '/health/ready', { signal: AbortSignal.timeout(1000) })).ok) return
    } catch {}
    await pause(1000)
  }
  throw new Error('Hydra readiness timed out')
}

const keys = ['RS256', 'ES256'].map(alg => {
  const pair = alg === 'RS256' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) :
    generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = { ...pair.publicKey.export({ format: 'jwk' }), alg, kid: randomUUID(), use: 'sig' }
  return { jwk, privateKey: pair.privateKey }
})
function assertion(claims, key = keys[0], typ = 'oauth-wag+jwt', kid = key.jwk.kid) {
  const header = { alg: key.jwk.alg, ...(kid === null ? {} : { kid }), typ }
  const bytes = [header, claims].map(v => Buffer.from(JSON.stringify(v)).toString('base64url')).join('.')
  const signature = sign('sha256', Buffer.from(bytes), { key: key.privateKey, dsaEncoding: 'ieee-p1363' })
  return bytes + '.' + signature.toString('base64url')
}
function claimsFor(sub, tenant, extra = {}) {
  const now = epoch()
  return { iss: platform, aud: issuer, iat: now, exp: now + 95, jti: randomUUID(), sub, tenant, roles: ['triage'], ...extra }
}
function subjectFor(id, raw) {
  assert.match(id, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i)
  return 'wag:v1:' + createHash('sha256').update('hydra-wag-sub-v1\0')
    .update(Buffer.from(id.replaceAll('-', ''), 'hex')).update(raw, 'utf8').digest('base64url')
}
function grantForm(claims, fields, key) {
  return { grant_type: grant, assertion: assertion(claims, key), ...fields }
}
async function rejected(params, code, status = 400) {
  const result = await exchange(endpoint, form(params), status)
  assert.equal(result?.error, code)
  assert.ok(typeof result.error_description === 'string' && result.error_description.trim().length > 0)
  assert.ok(!Object.hasOwn(result, 'access_token'))
}

async function jwtClaims(token) {
  const parts = token.split('.')
  assert.equal(parts.length, 3)
  const header = JSON.parse(Buffer.from(parts[0], 'base64url'))
  assert.equal(header.alg, 'RS256')
  assert.ok(header.kid)
  const { keys: jwks } = await exchange(issuer + '.well-known/jwks.json')
  const jwk = jwks.find(k => k.kid === header.kid && k.kty === 'RSA' && k.use === 'sig')
  assert.ok(jwk)
  assert.ok(verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]),
    createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(parts[2], 'base64url')))
  return JSON.parse(Buffer.from(parts[1], 'base64url'))
}

async function checkToken(result, assertionClaims, registrationID, target, scopes, requestedAt) {
  assert.equal(result.token_type.toLowerCase(), 'bearer')
  assert.deepEqual(scopesOf(result.scope), [...scopes].sort())
  assert.ok(!Object.hasOwn(result, 'refresh_token') && !Object.hasOwn(result, 'id_token'))
  const data = await inspect(result.access_token)
  assert.equal(data.active, true)
  assert.equal(data.token_use, 'access_token')
  assert.equal(data.iss, issuer)
  assert.equal(data.sub, subjectFor(registrationID, assertionClaims.sub))
  assert.equal(data.workload_subject, assertionClaims.sub)
  assert.equal(data.wip, registrationID)
  assert.ok(!Object.hasOwn(data, 'client_id'))
  assert.deepEqual(data.aud, [target])
  assert.deepEqual(scopesOf(data.scope), [...scopes].sort())
  assert.ok(data.iat >= requestedAt - 1 && data.iat <= epoch() + 1)
  const maxExpiry = Math.min(assertionClaims.exp, data.iat + 120)
  assert.ok(Math.abs(data.exp - maxExpiry) <= 1 && data.exp <= assertionClaims.exp)
  assert.ok(result.expires_in > 0 && result.expires_in <= data.exp - requestedAt + 1 &&
    result.expires_in >= data.exp - epoch() - 1)
  if (format === 'jwt') {
    const signed = await jwtClaims(result.access_token)
    for (const field of ['iss', 'sub', 'wip', 'iat', 'exp']) assert.equal(signed[field], data[field], field)
    assert.deepEqual(signed.aud, [target])
    assert.ok(!Object.hasOwn(signed, 'client_id') && !Object.hasOwn(signed, 'workload_subject'))
    const encoding = process.env.WAG_SCOPE_FORMAT
    if (encoding !== 'string') assert.deepEqual(signed.scp.toSorted(), [...scopes].sort())
    else assert.ok(!Object.hasOwn(signed, 'scp'))
    if (encoding !== 'list') assert.deepEqual(scopesOf(signed.scope), [...scopes].sort())
    else assert.ok(!Object.hasOwn(signed, 'scope'))
  } else assert.notEqual(result.access_token.split('.').length, 3)
  return data
}

async function issue(claims, id, resource, scopes, { fields = {}, auth, key } = {}) {
  const params = grantForm(claims, { resource, ...fields }, key)
  const at = epoch()
  const result = await exchange(endpoint, form(params, auth))
  const data = await checkToken(result, claims, id, resource, scopes, at)
  return { token: result.access_token, data, params }
}

async function registerClient(id, override = {}) {
  const secret = randomUUID()
  await exchange(admin + '/admin/clients', json('POST', {
    client_id: id, client_secret: secret, token_endpoint_auth_method: 'client_secret_basic',
    grant_types: ['client_credentials', grant], response_types: ['token'], scope: 'tickets.read',
    audience: [tickets], ...override
  }), 201)
  return { Authorization: 'Basic ' + Buffer.from(id + ':' + secret).toString('base64') }
}
async function compatibility() {
  const auth = await registerClient('legacy-machine')
  const machine = await exchange(endpoint, form({ grant_type: 'client_credentials', scope: 'tickets.read', audience: tickets }, auth))
  const machineData = await inspect(machine.access_token)
  assert.equal(machineData.active, true)
  assert.equal(machineData.client_id, 'legacy-machine')
  assert.equal(machineData.sub, 'legacy-machine')
  assert.deepEqual(machineData.aud, [tickets])
  assert.equal(machineData.scope, 'tickets.read')
  assert.ok(!Object.hasOwn(machineData, 'wip'))

  const legacy = 'https://legacy.workloads.example'
  await exchange(admin + '/admin/trust/grants/jwt-bearer/issuers', json('POST', {
    issuer: legacy, allow_any_subject: true, scope: ['tickets.read'], jwk: keys[0].jwk,
    expires_at: new Date(Date.now() + 3600_000).toISOString()
  }), 201)
  const claims = claimsFor('legacy/workload', 'demo', { iss: legacy, aud: endpoint })
  const ordinary = await exchange(endpoint, form({ grant_type: grant, assertion: assertion(claims, keys[0], 'JWT'),
    scope: 'tickets.read', audience: tickets }, auth))
  const data = await inspect(ordinary.access_token)
  assert.equal(data.active, true)
  assert.equal(data.sub, 'legacy/workload')
  assert.equal(data.client_id, 'legacy-machine')
  assert.equal(data.scope, 'tickets.read')
  const audiences = process.env.WAG_OMIT_ASSERTION_AUDIENCE === 'false' ? [endpoint, tickets] : [tickets]
  assert.deepEqual(data.aud.toSorted(), audiences.toSorted())
  assert.ok(!Object.hasOwn(data, 'wip'))
  pass('client credentials and ordinary RFC 7523 preserve client ownership and tickets permission')
  return machine.access_token
}

async function discovery() {
  for (const name of ['oauth-authorization-server', 'openid-configuration']) {
    const doc = await exchange(issuer + '.well-known/' + name)
    assert.equal(doc.issuer, issuer)
    assert.equal(doc.token_endpoint, endpoint)
    assert.equal(doc.grant_types_supported.includes(grant), enabled)
    assert.equal((doc.authorization_grant_profiles_supported ?? []).includes(profile), enabled)
  }
  pass('both metadata documents match feature enablement')
}

async function createRegistration(tenant, initial = false) {
  const payload = registration(tenant, initial ? keys.map(k => k.jwk) : undefined)
  const row = await exchange(admin + collection, json('POST', payload), 201)
  const url = admin + collection + '/' + encodeURIComponent(row.id)
  const saved = await exchange(url)
  assert.equal(saved.id, row.id)
  assert.equal(saved.issuer, platform)
  return { id: row.id, url, payload }
}

async function providerLifecycle() {
  const first = await createRegistration('Team', true)
  const second = await createRegistration('team')
  const denied = async (input, status = 400) => exchange(admin + collection, json('POST', input), status)
  const reserved = registration('third')
  reserved.selector.claim = 'wip'
  await denied(reserved)
  for (const field of ['issuer', 'selector']) {
    await exchange(first.url, json('PUT', { policy: first.payload.policy, [field]: first.payload[field] }), 400)
  }
  const contenders = await Promise.all([1, 2].map(() =>
    exchange(admin + collection, json('POST', registration('new')), [201, 409])))
  assert.equal(contenders.filter(r => typeof r.id === 'string').length, 1)
  const winner = contenders.find(r => r.id)
  const all = await exchange(admin + collection)
  assert.deepEqual(all.map(p => p.id).sort(), [first.id, second.id, winner.id].sort())
  await exchange(admin + collection + '/' + winner.id, { method: 'DELETE' }, 204)
  const rotation = await exchange(second.url + '/keys', json('PUT', { keys: [keys[1].jwk] }))
  assert.equal(rotation.jwks.keys[0].kid, keys[1].jwk.kid)
  assert.equal((await exchange(first.url)).key_generation, rotation.key_generation)
  await exchange(first.url, json('PUT', { enabled: false, policy: first.payload.policy }))
  assert.equal((await exchange(first.url)).enabled, false)
  assert.equal((await exchange(second.url)).enabled, true)
  await exchange(first.url, { method: 'DELETE' }, 204)
  await exchange(first.url, {}, 404)
  const recreated = await createRegistration('Team')
  assert.notEqual(recreated.id, first.id)
  assert.ok((await exchange(recreated.url)).issued_at_floor > 0)
  await exchange(second.url, { method: 'DELETE' }, 204)
  await exchange(recreated.url, { method: 'DELETE' }, 204)
  await exchange(admin + collection + '/transfer', json('POST', { issuer: platform, family: 'legacy' }), 409)
  pass('operator CRUD, concurrent admission, immutable trust, issuer-wide rotation, independent disable and guarded family transfer')
}

const apiRules = new Map()
const api = createServer(async (req, res) => {
  try {
    const rule = apiRules.get(req.url)
    if (!rule) return res.writeHead(404).end()
    const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1]
    if (!token) return res.writeHead(401).end()
    const claims = rule.offline ? await jwtClaims(token) : await inspect(token)
    if (!rule.offline && !claims.active) return res.writeHead(401).end()
    const scopes = claims.scp ?? scopesOf(claims.scope)
    const allowed = claims.iss === issuer && claims.exp > epoch() &&
      (claims.nbf === undefined || claims.nbf <= epoch()) &&
      claims.wip === rule.owner && claims.sub === rule.subject &&
      Array.isArray(claims.aud) && claims.aud.includes(rule.audience) && scopes.includes(rule.scope)
    res.writeHead(allowed ? 200 : 403).end()
  } catch { res.writeHead(401).end() }
})
async function apiStatus(path, token, expected) {
  const result = await fetch(`http://127.0.0.1:${api.address().port}${path}`, { headers: { Authorization: 'Bearer ' + token } })
  assert.equal(result.status, expected, path)
}

async function acceptance() {
  await ready()
  await discovery()
  const legacyToken = await compatibility()
  if (!enabled) {
    await exchange(admin + collection, {}, 404)
    pass('disabled profile hides WIP admin collection')
    return
  }
  const presenterId = 'optional-presenter'
  const presenter = await registerClient(presenterId, {
    access_token_strategy: format === 'jwt' ? 'opaque' : 'jwt',
    jwt_bearer_grant_access_token_lifespan: '15s'
  })
  const restricted = await registerClient('restricted-presenter', { grant_types: ['client_credentials'] })
  const inventory = await clientIDs()
  const first = await createRegistration('Team', true)
  const second = await createRegistration('team')
  assert.notEqual(first.id, second.id)
  const shared = claimsFor('agent/1', 'Team')
  const read = ['tickets.read']
  const both = ['tickets.read', 'tickets.comment']
  const a = await issue(shared, first.id, tickets, both)
  const again = await issue(claimsFor('agent/1', 'Team'), first.id, tickets, both)
  assert.equal(again.data.sub, a.data.sub)
  const another = await issue(claimsFor('agent/2', 'Team', { scope: 'tickets.read' }), first.id, tickets, read)
  assert.notEqual(another.data.sub, a.data.sub)
  const narrowed = await issue(claimsFor('agent/2', 'Team'), first.id, tickets, read, { fields: { scope: 'tickets.read' } })
  assert.equal(narrowed.data.sub, another.data.sub)
  const b = await issue({ ...shared, tenant: 'team' }, second.id, tickets, both, { key: keys[1] })
  assert.notEqual(b.data.sub, a.data.sub)
  assert.deepEqual(await clientIDs(), inventory)
  pass('RS256 and ES256, two unseen agents, stable subjects, case-distinct partitions, independent single-use IDs and fixed client inventory')

  // Act as the intended owner at each resource. Each comparison uses an independently issued token.
  const rule = { owner: first.id, subject: another.data.sub, audience: tickets, scope: 'tickets.read' }
  apiRules.set('/tickets', rule)
  apiRules.set('/comment', { ...rule, scope: 'tickets.comment' })
  apiRules.set('/logs', { ...rule, audience: logs, scope: 'logs.read' })
  apiRules.set('/partition', { ...rule, owner: second.id })
  apiRules.set('/offline', { ...rule, offline: true })
  await apiStatus('/tickets', narrowed.token, 200)
  apiRules.set('/first-agent', { ...rule, subject: a.data.sub })
  await apiStatus('/first-agent', a.token, 200)
  await apiStatus('/comment', narrowed.token, 403)
  await apiStatus('/partition', narrowed.token, 403)
  await apiStatus('/logs', narrowed.token, 403)
  const logToken = await issue(claimsFor('agent/2', 'Team', { roles: ['observer'] }), first.id, logs, ['logs.read'])
  await apiStatus('/logs', logToken.token, 200)
  if (format === 'jwt') await apiStatus('/offline', narrowed.token, 200)
  pass('resource servers enforce ownership, scope, audience and expiry on live bearer requests')

  const fresh = () => claimsFor('agent/3', 'Team')
  await rejected(grantForm(fresh(), {}), 'invalid_target')
  await rejected(grantForm(fresh(), { resource: 'https://unregistered.example/api' }), 'invalid_target')
  await rejected(grantForm(fresh(), { resource: tickets, scope: 'tickets.admin' }), 'invalid_scope')
  await rejected(grantForm(claimsFor('agent/3', 'unregistered'), { resource: tickets }), 'invalid_grant')
  const noTenant = fresh()
  delete noTenant.tenant
  await rejected(grantForm(noTenant, { resource: tickets }), 'invalid_grant')
  pass('independent denials for missing or unregistered targets, unavailable scope and unmatched or missing partition')

  for (const name of ['sub', 'iat', 'exp', 'jti', 'iss', 'aud']) {
    const incomplete = fresh()
    delete incomplete[name]
    await rejected(grantForm(incomplete, { resource: tickets }), 'invalid_grant')
  }
  for (const change of [
    { aud: endpoint }, { aud: [issuer, tickets] }, { iat: epoch() + 60 },
    { nbf: epoch() + 60 }, { iat: epoch() - 90, exp: epoch() - 1 },
    { exp: epoch() + 600 }, { scope: ['tickets.read'] }
  ]) {
    await rejected(grantForm({ ...fresh(), ...change }, { resource: tickets }), 'invalid_grant')
  }
  await issue({ ...fresh(), aud: [issuer] }, first.id, tickets, both)
  for (const client_id of ['legacy-machine', 'unknown-bare-id']) {
    await issue(fresh(), first.id, tickets, both, { fields: { client_id } })
  }
  await rejected(grantForm(fresh(), { resource: tickets, audience: tickets }), 'invalid_request')
  const repeated = new URLSearchParams(grantForm(fresh(), { resource: tickets }))
  repeated.append('resource', tickets)
  await rejected(repeated, 'invalid_target')
  for (const scope of ['', 'tickets.read tickets.admin']) {
    await rejected(grantForm(fresh(), { resource: tickets, scope }), 'invalid_scope')
  }
  const params = grantForm(fresh(), { resource: tickets })
  const badAuth = { Authorization: 'Basic ' + Buffer.from(presenterId + ':' + randomUUID()).toString('base64') }
  assert.equal((await exchange(endpoint, form(params, badAuth), 401)).error, 'invalid_client')
  assert.equal((await exchange(endpoint, form(params, restricted), 400)).error, 'unauthorized_client')
  assert.equal((await exchange(endpoint, form({ ...params, client_secret: '' }, presenter), 400)).error, 'invalid_request')
  for (const kid of [null, randomUUID()]) {
    await rejected({ ...params, assertion: assertion(fresh(), keys[0], 'oauth-wag+jwt', kid) }, 'invalid_grant')
  }
  for (const typ of ['application/oauth-wag+jwt', 'OAUTH-WAG+JWT']) {
    const candidate = fresh()
    const at = epoch()
    const result = await exchange(endpoint, form({ ...params, assertion: assertion(candidate, keys[0], typ) }))
    await checkToken(result, candidate, first.id, tickets, both, at)
  }
  const concurrent = grantForm(fresh(), { resource: tickets })
  const parallel = await Promise.all([1, 2].map(() => exchange(endpoint, form(concurrent), [200, 400])))
  assert.equal(parallel.filter(r => typeof r.access_token === 'string').length, 1)
  assert.equal(parallel.filter(r => r.error === 'invalid_grant').length, 1)
  pass('required claims, time bounds, narrowing, bare presenter ID, audience shape, repeated target and concurrent single use')

  // The configured 120-second WAG deadline and deployment format apply even with this 15-second presenter.
  const presented = await issue(claimsFor('agent/3', 'Team', { exp: epoch() + 200 }), first.id, tickets, both, { auth: presenter })
  assert.ok(presented.data.exp - presented.data.iat >= 119)
  await exchange(issuer + 'oauth2/revoke', form({ token: presented.token }, presenter))
  assert.equal((await inspect(presented.token)).active, true)
  pass('optional authenticated presentation preserves WIP owner, deployment format and WAG TTL')

  const extra = claimsFor('agent/hook', 'Team', { scope: 'tickets.read' })
  const payload = hookDecision({ wip: first.id, sub: subjectFor(first.id, extra.sub), resource: tickets,
    scope: read, exp: extra.exp, presenter: presenterId })
  const before = await exchange(hook + '/status')
  await exchange(hook + '/expect', json('POST', { mode: 'enrich', payload }), 204)
  const enriched = await issue(extra, first.id, tickets, read, { auth: presenter })
  assert.ok(enriched.data.ext?.lab_hook === 'verified')
  if (format === 'jwt') assert.ok((await jwtClaims(enriched.token)).ext?.lab_hook === 'verified')
  const enrichedCount = await exchange(hook + '/status')
  assert.equal(enrichedCount.checked, before.checked + 1)
  await rejected(enriched.params, 'invalid_grant')
  assert.equal((await exchange(hook + '/status')).calls, enrichedCount.calls)
  const retry = claimsFor('agent/hook-denied', 'Team', { scope: 'tickets.read' })
  const deniedPlan = hookDecision({ wip: first.id, sub: subjectFor(first.id, retry.sub), resource: tickets,
    scope: read, exp: retry.exp })
  await exchange(hook + '/expect', json('POST', { mode: 'deny', payload: deniedPlan }), 204)
  const denied = grantForm(retry, { resource: tickets })
  await rejected(denied, 'access_denied', 403)
  await exchange(hook + '/expect', json('POST', { mode: 'pass', payload: deniedPlan }), 204)
  const at = epoch()
  await checkToken(await exchange(endpoint, form(denied)), retry, first.id, tickets, read, at)
  assert.equal((await exchange(hook + '/status')).checked, before.checked + 3)
  pass('exact hook payload, marker, committed retry skips hook, ordinary denial and subsequent accepted retry')

  const container = process.env.WAG_CONTAINER
  assert.match(container, /^[0-9a-f]{12,64}$/)
  execFileSync('docker', ['restart', container], { stdio: 'ignore', timeout: 60000 })
  await ready()
  for (const [token, owner] of [[narrowed, first], [b, second]]) {
    const after = await inspect(token.token)
    assert.equal(after.active, true)
    assert.equal(after.wip, owner.id)
    assert.equal(after.sub, token.data.sub)
    assert.equal(after.exp, token.data.exp)
  }
  assert.equal((await inspect(legacyToken)).active, true)
  await rejected(enriched.params, 'invalid_grant')
  await apiStatus('/tickets', narrowed.token, 200)
  pass('SQL restart preserves both WIP owners, ordinary token, resource authorization and consumed assertion')

  await exchange(first.url, json('PUT', { policy: first.payload.policy, enabled: false }), [200, 204])
  assert.equal((await inspect(narrowed.token)).active, false)
  assert.equal((await inspect(b.token)).active, true)
  await apiStatus('/tickets', narrowed.token, 401)
  if (format === 'jwt') await apiStatus('/offline', narrowed.token, 200)
  await rejected(grantForm(fresh(), { resource: tickets }), 'invalid_grant')
  await exchange(first.url, json('PUT', { policy: first.payload.policy, enabled: true }), [200, 204])
  assert.equal((await inspect(narrowed.token)).active, false)
  await issue(fresh(), first.id, tickets, both)
  assert.deepEqual(await clientIDs(), inventory)
  pass('disable and re-enable preserve sibling ownership and invalidate earlier generations at introspection')
}

if (process.argv.includes('--check-providers')) {
  await ready()
  await providerLifecycle()
} else if (process.argv.includes('--seed-upgrade')) {
  await ready()
  const auth = await registerClient('pre-migration-agent')
  const grant = await exchange(endpoint, form({ grant_type: 'client_credentials', scope: 'tickets.read', audience: tickets }, auth))
  assert.equal((await inspect(grant.access_token)).active, true)
  process.stdout.write(grant.access_token)
} else if (process.argv.includes('--check-upgrade') || process.argv.includes('--check-precheck')) {
  await ready()
  let token = ''
  for await (const chunk of process.stdin) token += chunk
  const data = await inspect(token)
  assert.equal(data.active, true)
  assert.equal(data.client_id, 'pre-migration-agent')
  assert.equal(data.sub, 'pre-migration-agent')
  assert.equal(data.scope, 'tickets.read')
  assert.deepEqual(data.aud, [tickets])
  assert.ok(!Object.hasOwn(data, 'wip'))
  pass(process.argv.includes('--check-upgrade')
    ? 'a token issued by the preceding Hydra binary remains client-owned after SQL upgrade'
    : 'fresh schema, pre-upgrade client token, persisted application keys and introspection after server restart')
} else {
  api.listen(0, '127.0.0.1')
  await once(api, 'listening')
  try {
    await acceptance()
  } finally {
    api.close()
  }
}
