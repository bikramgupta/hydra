// Manual-testing helper for the Workload Authorization Grant lab.
// It plays the "workload platform": it owns a signing key and mints short-lived
// assertions, the same way test/wag-lab/wag/acceptance.mjs does in its assertion() helper.
// Built-in Node modules only (Node 20+).
//
//   node wag-tool.mjs keygen <dir> [ES256|RS256]
//   node wag-tool.mjs sign <dir> --iss URL --aud URL --sub ID [--claim k=v ...]
//                         [--roles a,b] [--ttl 95] [--typ oauth-wag+jwt] [--jti ID]
//                         [--iat-offset SECONDS] [--no-kid] [--omit claim]
//   node wag-tool.mjs decode <jwt>
//   node wag-tool.mjs subject <wip-registration-id> <raw-sub>
import { createHash, createPrivateKey, generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const [cmd, ...rest] = process.argv.slice(2)
const die = msg => { console.error(msg); process.exit(2) }

function flags(args) {
  const out = { claim: [], omit: [] }
  for (let i = 0; i < args.length; i++) {
    const name = args[i].replace(/^--/, '')
    if (name === 'no-kid') { out.noKid = true; continue }
    const value = args[++i]
    if (value === undefined) die(`--${name} needs a value`)
    if (name === 'claim' || name === 'omit') out[name].push(value)
    else out[name] = value
  }
  return out
}

if (cmd === 'keygen') {
  const [dir, alg = 'ES256'] = rest
  if (!dir) die('usage: keygen <dir> [ES256|RS256]')
  const pair = alg === 'RS256'
    ? generateKeyPairSync('rsa', { modulusLength: 2048 })
    : generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = { ...pair.publicKey.export({ format: 'jwk' }), alg, use: 'sig', kid: randomUUID() }
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'private.pem'), pair.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 })
  writeFileSync(join(dir, 'public.jwk.json'), JSON.stringify(jwk, null, 2) + '\n')
  writeFileSync(join(dir, 'jwks.json'), JSON.stringify({ keys: [jwk] }, null, 2) + '\n')
  console.log(`Wrote ${dir}/private.pem (keep secret), ${dir}/public.jwk.json and ${dir}/jwks.json (kid ${jwk.kid}, ${alg})`)
} else if (cmd === 'sign') {
  const [dir, ...args] = rest
  if (!dir) die('usage: sign <dir> --iss URL --aud URL --sub ID ...')
  const f = flags(args)
  const jwk = JSON.parse(readFileSync(join(dir, 'public.jwk.json'), 'utf8'))
  const key = createPrivateKey(readFileSync(join(dir, 'private.pem')))
  const now = Math.floor(Date.now() / 1000) + Number(f['iat-offset'] ?? 0)
  const claims = {
    iss: f.iss, aud: f.aud, sub: f.sub,
    iat: now, exp: now + Number(f.ttl ?? 95), jti: f.jti ?? randomUUID()
  }
  if (f.roles) claims.roles = f.roles.split(',')
  for (const pair of f.claim) {
    const at = pair.indexOf('=')
    if (at < 1) die(`--claim expects name=value, got ${pair}`)
    claims[pair.slice(0, at)] = pair.slice(at + 1)
  }
  for (const name of f.omit) delete claims[name]
  for (const name of ['iss', 'aud', 'sub']) if (claims[name] === undefined && !f.omit.includes(name)) die(`--${name} is required`)
  const header = { alg: jwk.alg, typ: f.typ ?? 'oauth-wag+jwt', ...(f.noKid ? {} : { kid: jwk.kid }) }
  const input = [header, claims].map(v => Buffer.from(JSON.stringify(v)).toString('base64url')).join('.')
  const signature = sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' })
  console.error(JSON.stringify({ header, claims }))
  process.stdout.write(input + '.' + signature.toString('base64url') + '\n')
} else if (cmd === 'decode') {
  const [token] = rest
  const parts = (token ?? '').split('.')
  if (parts.length !== 3) die('decode expects a compact JWT (three dot-separated parts). Opaque tokens cannot be decoded; introspect them instead.')
  const [header, payload] = parts.slice(0, 2).map(p => JSON.parse(Buffer.from(p, 'base64url')))
  console.log(JSON.stringify({ header, payload }, null, 2))
} else if (cmd === 'subject') {
  const [id, raw] = rest
  if (!id || raw === undefined) die('usage: subject <wip-registration-id> <raw-sub>')
  // Same derivation as the server: sha256("hydra-wag-sub-v1" 0x00 || 16 UUID bytes || raw sub), base64url.
  console.log('wag:v1:' + createHash('sha256').update('hydra-wag-sub-v1\0')
    .update(Buffer.from(id.replaceAll('-', ''), 'hex')).update(raw, 'utf8').digest('base64url'))
} else {
  die('commands: keygen, sign, decode, subject (see the header of this file)')
}
