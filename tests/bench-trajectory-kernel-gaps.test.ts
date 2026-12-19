import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { readStoredLeadRejections } from '../scripts/lib/bench-trajectory-kernel-gaps.mts'

const repo = fileURLToPath(new URL('..', import.meta.url))
const canaries = [
  'kovo_test_credential_canary',
  'SYNTHETIC_REQUEST_BODY',
  'SYNTHETIC_RESPONSE_BODY',
  'SYNTHETIC_SNAPSHOT_HANDLE',
  'SYNTHETIC_EXCHANGE_HANDLE',
  'SYNTHETIC_LEAD_NOTE',
]
const expected = { '1xx': 1, '2xx': 1, '3xx': 2, '4xx': 1, '5xx': 1, unknown: 3 }

function createDb(path: string, seed: boolean) {
  using db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT);
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT, status INTEGER,
      req_headers TEXT, req_body TEXT, resp_body TEXT);
    CREATE TABLE verification_leads (run_id TEXT, reject_code TEXT, exchange_ids_json TEXT,
      kis_snapshot_id TEXT, operator_disposition TEXT, superseded_by_finding_id TEXT, operator_note TEXT);
  `)
  if (!seed) return
  const exchange = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?, ?)')
  const lead = db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?, ?, ?, ?)')
  for (const [index, status] of [103, 204, 302, 307, 403, 503, 200].entries()) {
    const id = `${canaries[4]}-${index}`
    exchange.run(id, 'run-1', status, ...canaries.slice(0, 3))
    lead.run(
      'run-1',
      index === 6 ? null : 'status_mismatch',
      JSON.stringify([id, `${canaries[4]}-1`]),
      canaries[3],
      index === 3 ? 'dismissed' : 'open',
      index === 4 ? 'superseding-finding' : null,
      canaries[5],
    )
  }
  lead.run('run-1', 'test', '[]', null, 'open', null, canaries[5])
  lead.run('run-1', 'test', canaries[0], null, 'open', null, canaries[5])
  lead.run('run-2', 'test', JSON.stringify([`${canaries[4]}-1`]), null, 'open', null, canaries[5])
}

function run(script: string, ...args: string[]) {
  const result = spawnSync(process.execPath, [join(repo, 'scripts', script), ...args], {
    encoding: 'utf8',
    timeout: 2_000,
  })
  assert.ifError(result.error)
  assert.equal(result.status, 0, result.stderr)
  for (const text of [result.stdout, result.stderr]) assertSecretFree(text)
  return result.stdout
}

function assertSecretFree(text: string) {
  for (const canary of canaries) assert.equal(text.includes(canary), false)
}

test('absent, empty and legacy rejection schemas report distinct results', () => {
  using db = new DatabaseSync(':memory:')
  assert.equal(readStoredLeadRejections(db), null)
  db.exec('CREATE TABLE verification_leads (reject_code TEXT)')
  assert.deepEqual(readStoredLeadRejections(db), {})
  db.exec("INSERT INTO verification_leads VALUES ('test'), (NULL)")
  assert.deepEqual(readStoredLeadRejections(db), { unknown: 1 })
})

test('digest CLI reports all rejection statuses and atomically replaces private outputs', t => {
  const root = mkdtempSync(join(repo, '.test-trajectory-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const appDir = join(root, 'fixture')
  const outDir = join(root, 'output')
  mkdirSync(appDir)
  const dbPath = join(appDir, 'kovo.sqlite')
  createDb(dbPath, true)

  const overview = join(outDir, 'overview.json')
  const timeline = join(outDir, 'fixture-timeline.md')
  mkdirSync(outDir)
  writeFileSync(overview, '')
  chmodSync(overview, 0o644)
  const stdout = JSON.parse(
    run('bench-trajectory-digest.mts', '--db', dbPath, '--out-dir', outDir, '--json'),
  )
  assert.deepEqual(stdout.runs[0].storedLeadRejections, expected)
  for (const file of [overview, timeline]) {
    assert.equal(statSync(file).mode & 0o777, 0o600)
    assertSecretFree(readFileSync(file, 'utf8'))
  }
  assert.deepEqual(JSON.parse(readFileSync(overview, 'utf8')), stdout)
  assert.match(readFileSync(timeline, 'utf8'), /3xx=2 4xx=1/)
})

test('death map CLI reports rejection counts, withholds held-out detail and reconciles expected controls', t => {
  const root = mkdtempSync(join(repo, '.test-death-map-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dbPath = join(root, 'kovo.sqlite')
  const controlPath = join(root, 'control.sqlite')
  createDb(dbPath, true)
  createDb(controlPath, false)
  const manifest = join(root, 'manifest.json')
  writeFileSync(
    manifest,
    JSON.stringify({
      schema: 'kovo.oss-corpus-manifest/v1',
      repos: {
        'qa/fixture': { cohort: 'train' },
        'qa/fixture-clean': { cohort: 'clean_twin', cleanTwinOf: 'qa/fixture' },
        'other/fixture-clean': { cohort: 'train' },
        'qa/repinned': { cohort: 'train', cleanTwinOf: 'qa/fixture' },
        'qa/sealed': { cohort: 'held_out_sealed' },
      },
    }),
  )
  const args = [
    '--sqlite',
    `qa/fixture=${dbPath}`,
    '--sqlite',
    `sealed=${dbPath}`,
    '--corpus-manifest',
    manifest,
    '--json',
  ]
  const incomplete = JSON.parse(run('recall-death-map.mjs', ...args))
  assert.deepEqual(incomplete.targets[0].storedLeadRejections, expected)
  assert.equal(incomplete.targets[1].storedLeadRejections, null)
  assert.equal(incomplete.fp_safety.status, 'incomplete')
  assert.equal(incomplete.fp_safety.missing_control_cells, 1)

  const ambiguous = JSON.parse(
    run('recall-death-map.mjs', ...args, '--sqlite', `fixture-clean=${controlPath}`),
  )
  assert.equal(ambiguous.fp_safety.status, 'incomplete')
  assert.equal(ambiguous.fp_safety.missing_control_cells, 1)

  const complete = JSON.parse(
    run('recall-death-map.mjs', ...args, '--sqlite', `qa/fixture-clean=${controlPath}`),
  )
  assert.equal(complete.fp_safety.status, 'pass')
  assert.equal(complete.fp_safety.missing_control_cells, 0)
})
