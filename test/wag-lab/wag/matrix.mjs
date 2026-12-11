import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

process.chdir(fileURLToPath(new URL('.', import.meta.url)))
const profiles = []
for (const database of ['sqlite', 'postgres', 'mysql', 'cockroach']) {
  for (const format of ['opaque', 'jwt']) {
    for (const schemaStart of ['fresh', 'upgraded']) {
      profiles.push({ database, format, schemaStart, enabled: true, scope: 'list', omitAssertionAudience: true })
    }
  }
}
for (const enabled of [false, true]) {
  for (const [format, scope, omitAssertionAudience] of [
    ['opaque', 'list', true], ['jwt', 'both', true], ['jwt', 'string', false]
  ]) {
    if (enabled && format === 'opaque') continue
    profiles.push({ database: 'sqlite', format, enabled, schemaStart: 'fresh', scope, omitAssertionAudience })
  }
}

const runs = []
for (const profile of profiles) {
  console.log('Running', JSON.stringify(profile))
  const run = spawnSync('bash', ['run.sh', profile.format, profile.database], {
    encoding: 'utf8',
    env: { ...process.env, WAG_SCOPE_FORMAT: profile.scope, WAG_ENABLED: String(profile.enabled),
      WAG_SCHEMA_START: profile.schemaStart, WAG_BASELINE_IMAGE: process.env.WAG_BASELINE_IMAGE || 'hydra-wag-baseline:4174065f',
      WAG_OMIT_ASSERTION_AUDIENCE: String(profile.omitAssertionAudience) }
  })
  if (run.error || run.status !== 0) {
    process.stderr.write(run.error?.message ?? run.stderr)
    process.exit(run.status || 1)
  }
  const lines = run.stdout.split('\n')
  const build = lines.find(line => line.startsWith('Testing Hydra '))
  const checks = lines.filter(line => line.startsWith('PASS  ')).map(line => line.slice(6))
  if (!build || checks.length === 0) throw new Error('Harness produced no verification evidence')
  runs.push({ ...profile, build, baselineImage: lines.find(line => line.startsWith('Pre-upgrade Hydra ')), databaseImage: lines.find(line => line.startsWith('Database image ')), checks })
}
const harness = Object.fromEntries(['matrix.mjs', 'acceptance.mjs', 'run.sh', 'compose.yaml', 'contract.mjs', 'hook.mjs']
  .map(name => [name, createHash('sha256').update(readFileSync(name)).digest('hex')]))
mkdirSync('../results', { recursive: true })
const tmp = '../results/.wag-matrix-' + process.pid + '.json'
writeFileSync(tmp, JSON.stringify({ finishedAt: new Date().toISOString(), harness, runs }, null, 2) + '\n')
renameSync(tmp, '../results/wag-matrix.json')
console.log('Verified', runs.length, 'profiles. Receipt saved to test/wag-lab/results/wag-matrix.json.')
