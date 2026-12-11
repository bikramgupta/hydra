import { createServer } from 'node:http'

// Hydra and this fixture share loopback. Keep request bodies in memory only.
createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/ready') return res.writeHead(204).end()
  if (req.method !== 'POST' || req.url !== '/hook') return res.writeHead(404).end()
  try {
    let body = ''
    for await (const chunk of req) body += chunk
    const { request, session } = JSON.parse(body)
    const subject = session.id_token?.subject
    if (subject === 'workload/hook-deny') return res.writeHead(403).end()
    if (subject !== 'workload/hook-extra') return res.writeHead(204).end()
    const assertions = request.payload.assertion
    if (assertions?.length !== 1 || typeof assertions[0] !== 'string' || 'resource' in request.payload) {
      return res.writeHead(400).end()
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      session: { access_token: { lab_hook: 'verified' } }
    }))
  } catch {
    res.writeHead(400).end()
  }
}).listen(18765, '127.0.0.1')
