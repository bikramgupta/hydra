import { createServer } from 'node:http'
import { isDeepStrictEqual } from 'node:util'

// One request at a time. Retain only the expected public decision, direction and counters.
// The host publishes this fixture on loopback; the Hydra container uses it on shared loopback.
let expectation
let checked = 0
let calls = 0
createServer(async (req, res) => {
  const reply = (status, data) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(data))
  if (req.method === 'GET' && req.url === '/status') return reply(200, { calls, checked })
  if (req.method !== 'POST' || !['/expect', '/hook'].includes(req.url)) return reply(404)
  try {
    let body = ''
    for await (const chunk of req) {
      body += chunk
      if (body.length > 128 * 1024) return reply(413)
    }
    if (req.url === '/expect') {
      const plan = JSON.parse(body)
      if (!['enrich', 'deny', 'pass'].includes(plan.mode) || !plan.payload) return reply(400)
      expectation = plan
      return reply(204)
    }
    calls++
    if (!expectation) return reply(204)
    const { mode, payload } = expectation
    expectation = undefined
    // Exact shape matters: no request assertion, raw platform subject or replay ID in any field.
    if (!isDeepStrictEqual(JSON.parse(body), payload)) return reply(400)
    checked++
    if (mode === 'deny') return reply(403)
    if (mode === 'pass') return reply(204)
    return reply(200, { session: { access_token: { lab_hook: 'verified' } } })
  } catch {
    return reply(400)
  }
}).listen(18765, '0.0.0.0')
