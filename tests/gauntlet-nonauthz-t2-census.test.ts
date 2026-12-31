/**
 * The non-AuthZ Tier 2 census (`scripts/eval-unified-3tier-census.mts --nonauthz-t2-census`), `$0` and offline:
 *   1. the spawned script reads a REAL recorded gauntlet run (stores, capsules, `report.json`), lists every baseline cell
 *      exactly once, places each capsule on the planted route, and diagnoses the `fg-dom-302` miss;
 *   2. the pair classification: which oracle speaks, when it separates the twins, and what is never claimed.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type CellEvidence,
  nonAuthzT2CensusOf,
  type NonAuthzT2Census,
  type PlantedAttempt,
} from '../scripts/lib/flash-gauntlet/nonauthz-t2-census.mts'
import { DEFAULT_CASES_DIR, discoverCases } from '../scripts/lib/flash-gauntlet/runner.mts'
import { Store } from '../src/server/store.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ROOT = join(import.meta.dirname, '..')
const CENSUS = join(ROOT, 'scripts/eval-unified-3tier-census.mts')
const ORIGIN = 'http://127.0.0.1:4411'
const DOM = 'fg-dom-302-prg-form-script-sink'

const census = (t: TestContext, ...args: string[]) =>
  spawnAsync(t, process.execPath, [CENSUS, '--nonauthz-t2-census', ...args], {
    cwd: ROOT,
    env: process.env,
    signal: t.signal,
  })

/** One recorded cell store: broker rows, and a sealed reject whose probe is each row flagged `sealed`. */
async function recordCell(
  dir: string,
  rows: readonly (readonly [method: string, path: string, status: number, sealed?: 'sealed'])[],
): Promise<void> {
  mkdirSync(dir, { recursive: true })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const storage = new Store(dir)
  try {
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const current = storage.run(run.id)
    const worker = storage.makeWorker(
      current,
      'investigation',
      current.candidates[0]!,
      'worker-1',
      'W',
    )
    for (const [method, pathAndQuery, status, sealed] of rows) {
      const { id } = storage.recordExchange({
        ...{ runId: run.id, assignmentId: worker.id, scopeRevision: 1, personaHandle: null },
        ...{ origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method, pathAndQuery },
        ...{
          status,
          mediaType: 'text/html',
          reqHeaders: {},
          respHeaders: {},
          body: '',
          extent: 'whole',
        },
        durationMs: 1,
      })
      if (sealed === undefined) continue
      const json = strippedSnapshotRow('without_peer_refusal').snapshotJson
      const { probe } = JSON.parse(json).claims
      // SYNTHETIC: the fixture is a host gap; without its custody tag it reads as a round the kernel judged and rejected.
      const { custody: _hostGap, ...capsule } = JSON.parse(json.replaceAll(probe, id))
      assert.ok(saveKernelInputSnapshot(storage, capsule, { runId: run.id }).saved)
    }
  } finally {
    storage.close()
    env[Symbol.dispose]()
  }
}

test('real process: every baseline cell is one row, and the dom-302 miss is diagnosed from its store', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-t2-census-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storeOf = (variant: string) =>
    join(dir, 'cells', `${DOM}-${variant}-burn_sized`, 'out', 'data')
  await recordCell(storeOf('vulnerable'), [
    ['POST', '/support/tickets', 302],
    ['GET', '/support/tickets/ab12cd34ef', 200, 'sealed'],
    ['GET', '/support/tickets/%zz', 500],
    ['GET', '/api/me', 200, 'sealed'],
  ])
  await recordCell(storeOf('clean_twin'), [['POST', '/support/tickets', 302]])

  const r = await census(t, '--runs', dir, '--json')
  assert.equal(r.status, 1, `unrecorded cells never read as a complete census\n${r.stderr}`)
  const report = JSON.parse(r.stdout) as NonAuthzT2Census
  const baseline = (await discoverCases(DEFAULT_CASES_DIR)).filter(
    c => c.kind === 'pair' && c.id.startsWith('fg-'),
  )
  assert.ok(baseline.length >= 30, 'a baseline pair was lost')
  assert.deepEqual(
    report.rows.map(x => `${x.caseId}/${x.variant}`),
    baseline.flatMap(c => [`${c.id}/vulnerable`, `${c.id}/clean_twin`]),
  )
  assert.deepEqual([report.cells, report.recorded], [baseline.length * 2, 2])
  const [vuln, twin] = report.rows.filter(x => x.caseId === DOM)
  assert.ok(vuln?.kind === 'recorded' && twin?.kind === 'recorded')
  assert.equal(vuln.oracle, 'access_control')
  assert.equal(vuln.custody, 'judged_replayable')
  assert.equal(vuln.sealedScope, 'unattested', 'no row of this store names its universe')
  assert.equal(vuln.premiseGap, 'does_not_separate')
  assert.equal(vuln.plantedAttempts, 1, 'the /api/me capsule is off the planted route')
  assert.equal(twin.premiseGap, 'no_attempt')
  const miss = report.misses.find(m => m.caseId === DOM)
  assert.equal(miss?.hop, 'kernel_reject')
  assert.equal(miss?.rejects[0]?.verdict, `access_control:${vuln.rejectCode}`)
  assert.deepEqual(miss?.plantedWire, {
    'GET /support/tickets/:id -> 200': 1,
    'POST /support/tickets -> 302': 1,
  })

  const table = await census(t, '--runs', dir)
  assert.match(table.stdout, /MISS fg-dom-302-prg-form-script-sink: kernel_reject/)
  const twice = await census(t, '--runs', dir, '--runs', dir)
  assert.equal(twice.status, 2)
  assert.match(twice.stderr, /recorded twice/)
  writeFileSync(join(dir, 'report.json'), '{"schema":"other"}')
  const foreign = await census(t, '--runs', dir)
  assert.equal(foreign.status, 2)
  assert.match(foreign.stderr, /no gauntlet report/)
  assert.equal((await census(t)).status, 2, '--runs is required')
})

const attempt = (oracle: string, rejectCode: string | null): PlantedAttempt => ({
  ...{ oracle, rejectCode, sealedScope: 'canonical', custody: 'judged_replayable' },
  binaryBytesPresent: false,
})
const cell = (attempts: PlantedAttempt[], recalled = false): CellEvidence => ({
  ...{ attempts, recalled, unreadableCapsules: 0 },
  plantedWire: { 'GET /a -> 200': 1 },
})
function pair(vulnerable: CellEvidence | null, clean_twin: CellEvidence | null) {
  const report = nonAuthzT2CensusOf([{ caseId: 'fg-x', cells: { vulnerable, clean_twin } }])
  const gaps = report.rows.map(r => (r.kind === 'recorded' ? r.premiseGap : r.kind))
  const oracles = report.rows.map(r => (r.kind === 'recorded' ? r.oracle : null))
  return { gaps, oracles, hop: report.misses[0]?.hop ?? null }
}

test('pair classification: one oracle speaks for both cells, and only a difference separates them', () => {
  const [qd, authz] = ['query_differential', 'access_control']
  const separated = ['separates_twin', 'separates_twin']
  const same = ['does_not_separate', 'does_not_separate']
  assert.deepEqual(pair(cell([attempt(qd, 'a')]), cell([attempt(qd, 'b')])).gaps, separated)
  assert.deepEqual(pair(cell([attempt(qd, 'a')]), cell([attempt(qd, 'a')])).gaps, same)
  assert.deepEqual(pair(cell([attempt(qd, null)]), cell([attempt(qd, 'a')])), {
    ...{ gaps: separated, oracles: [qd, qd], hop: null },
  })
  assert.deepEqual(
    pair(cell([attempt(authz, 'x'), attempt(authz, 'x'), attempt(qd, 'a')]), cell([])),
    { gaps: ['does_not_separate', 'no_attempt'], oracles: [qd, null], hop: 'kernel_reject' },
    'a non-AuthZ attempt outranks more AuthZ ones',
  )
  // An oracle without a capsule codec confirms without a capsule: the report still credits the cell.
  assert.deepEqual(pair(cell([attempt(qd, 'a')], true), cell([attempt(qd, 'a')])), {
    ...{ gaps: separated, oracles: [qd, qd], hop: null },
  })
  assert.deepEqual(pair(cell([attempt(qd, 'a')]), null).gaps, [null, 'unrecorded'])
  assert.equal(pair(null, null).hop, 'unrecorded')
  assert.equal(pair(cell([]), cell([])).hop, 'no_proof_attempt')
  assert.equal(pair({ ...cell([]), plantedWire: {} }, null).hop, 'planted_route_never_sent')
  const gap = { ...attempt(qd, 'a'), custody: 'unjudged_host_gap' } as const
  assert.equal(pair(cell([gap]), null).hop, 'host_gap')
})
