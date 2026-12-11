import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

process.chdir(fileURLToPath(new URL('.', import.meta.url)))
const profiles = [
  ['release', 'opaque'], ['release', 'jwt'], ['fork', 'opaque'], ['fork', 'jwt'],
  ['fork-compat', 'jwt'], ['fork', 'opaque', 'postgres'], ['fork', 'jwt', 'mysql', 'both'],
  ['fork', 'opaque', 'memory', 'list', true], ['fork', 'jwt', 'memory', 'string', true]
]
const runs = []
for (const [revision, format, database = 'memory', scope = 'list', hook = false] of profiles) {
  const profile = { revision, format, database, scope, hook, defaultScopes: hook }
  console.log('Running', JSON.stringify(profile))
  const result = spawnSync('bash', ['run.sh', revision, format, database], {
    env: { ...process.env, STRATEGIES_JWT_SCOPE_CLAIM: scope, LAB_HOOK: hook ? '1' : '0',
      LAB_DEFAULT_SCOPES: hook ? '1' : '0' }, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024
  })
  const lines = (result.stdout ?? '').split('\n')
  if (result.status !== 0) {
    console.error(result.error?.message ?? result.stderr?.slice(-2000))
    process.exit(result.status ?? 1)
  }
  runs.push({ ...profile, build: lines.find(s => s.startsWith('Baseline: ')),
    checks: lines.filter(s => s.startsWith('PASS  ')).map(s => s.slice(6)) })
}
const harness = Object.fromEntries(['run.sh', 'baseline.mjs', 'hook.mjs', 'review-matrix.mjs']
  .map(name => [name, createHash('sha256').update(readFileSync(name)).digest('hex')]))
const report = { finishedAt: new Date().toISOString(), harness, runs }
mkdirSync('results', { recursive: true })
const temporary = `results/.review-matrix-${process.pid}.json`
writeFileSync(temporary, JSON.stringify(report, null, 2) + '\n')
renameSync(temporary, 'results/review-matrix.json')
console.log('Verified', runs.length, 'profiles. Results saved to lab/results/review-matrix.json.')
