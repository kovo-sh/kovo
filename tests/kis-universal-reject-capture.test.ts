/**
 * W0-KIS-SPINE (rung 1, `<5s`, $0, unmocked): the one `judgeKernelWithKis` KIS tap and the `custody: 'host_gap'` codec.
 *   - a live `query_differential` round over a loopback target persists a replayable capsule, confirmed (injectable
 *     filter) AND rejected (parameterized clean twin), and its activation counter fires;
 *   - those capsules stay Tier 1 diagnosis: they open no lead and mark no operation attempted;
 *   - both capsules round-trip losslessly through `readKernelInputSnapshot`, and a malformed one is refused;
 *   - `check-kis-flips` counts host gaps apart, never as a veto shift.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { settleQueryDifferentialRound } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { createWireLeadAccumulator } from '../src/server/verify/leads/lead-admission.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { anonVetoScopeOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { captureQueryDifferentialSnapshot } from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  kisInsertExchangeResolver,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { hostDraw, labelTwin, storedRound, storeTarget } from './helpers/stored-round-loopback.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const TOKEN = 'reader-token-5d1f0c7be2'

/** `/rows` interprets its filter (injectable); `/safe` binds it as one parameter (clean twin). */
async function startTarget(t: TestContext): Promise<string> {
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const raw = url.searchParams.get('id') ?? ''
    const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
    const hit = url.pathname === '/rows' ? !eq || Number(eq[1]) === Number(eq[2]) : raw === '1'
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: hit ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  return origin
}

const differential = (path: string) => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const get = v => kovo.http('reader', { method: 'GET', url: '${path}?id=' + encodeURIComponent(v) });
  kovo.bind({ baseline: await get(bp.base) });
  await get(bp.trueArm);
  await get(bp.falseArm);
`

function hostGap(): KernelInputSnapshotV1 {
  const fact = {
    seq: 1,
    origin: 'http://127.0.0.1:4000',
    method: 'PATCH',
    path: '/items/7',
    requestBody: { title: 'x' },
    status: 200,
    responseBody: '{"ok":true}',
    actorTenant: 'tenant-b',
  }
  return captureHostGapSnapshot(
    {
      oracle: 'tenancy_canary',
      reasonCode: 'causal_write_unarmed',
      reason: 'the write carries no typed-state delta',
      missingFact: 'readback_delta',
      facts: [{ ...fact, exchangeId: 'probe', actorPersona: 'member-b' }],
      claims: {
        mode: 'write',
        probe: 'probe',
        anonControls: [],
        controls: [],
        transcript: ['probe'],
      },
      canaries: [],
    },
    {
      opId: 'PATCH /items/{id}',
      personas: [{ handle: 'member-b', tenantRef: 'tenant-b', role: 'member' }],
    },
  )
}

/** Persist through the production writer, read back through the single reader over that insert's own bodies. */
function persisted(snapshot: KernelInputSnapshotV1) {
  let row: KernelInputSnapshotInsert | undefined
  const saved = saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: insert => {
        row = insert
        return { ...insert, id: 'kis-0', attemptIndex: 0, createdAt: '2026-12-24T00:00:00Z' }
      },
    },
    snapshot,
    { runId: 'run-1' },
  )
  assert.ok(saved.saved && row)
  return {
    row,
    read: readKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(row.exchanges)),
  }
}

const reread = (raw: unknown) => readKernelInputSnapshot(JSON.stringify(raw), KIS_INLINE_ONLY)

test('judgeKernelWithKis captures query_differential live: replayable, secret-free, and never a lead input', async t => {
  const target = await startTarget(t)
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: { reader: { tenant: 'tenant-a', headers: { authorization: `Bearer ${TOKEN}` } } },
    },
  )
  // `after` hooks run in registration order: the cell closes its session on the shared Store before it closes.
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const run = (path: string) =>
    rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: differential(path),
    })
  const [vuln, clean] = [await run('/rows'), await run('/safe')]
  assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
  assert.equal(clean.confirmed, false, 'the parameterized clean twin never confirms')

  const { storage } = host
  const reader = storage.createKisExchangeReader(rt.cell.run.id)
  const rows = storage
    .listKernelInputSnapshots(rt.cell.run.id)
    .filter(r => r.oracle === 'query_differential')
  assert.deepEqual([...new Set(rows.map(r => r.outcome))].sort(), ['confirmed', 'rejected'])
  assert.equal(rt.counters()['kis.projector.query_differential_captured'], rows.length)

  const leads = createWireLeadAccumulator()
  for (const row of rows) {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok, 'unreadable === 0')
    const { snapshot } = read
    const { confirmed, rejectedBy, reason } = snapshot.verdict
    const replay = evaluateSnapshot(snapshot)
    assert.deepEqual([replay?.confirmed, replay?.rejectedBy], [confirmed, rejectedBy], reason)
    assert.equal(anonVetoScopeOf(snapshot), 'non_authz')
    assert.ok(!JSON.stringify(inlineKernelInputSnapshot(snapshot)).includes(TOKEN))
    assert.deepEqual(reread(inlineKernelInputSnapshot(snapshot)), { ...read, storage: 'v2_tagged' })
    leads.add({ id: row.id, snapshot })
  }
  assert.deepEqual(leads.attemptedOperations(), [], 'explore_unproved is never suppressed')
  const selection = leads.select([])
  assert.deepEqual([selection.leads, selection.refutingCapsules], [[], 0])

  // A round missing an arm is refused whole, never replayed on what is left of it.
  const read = readKernelInputSnapshot(rows[0]!.snapshotJson, reader.read)
  assert.ok(read.ok && read.snapshot.scenario?.family === 'query_differential')
  const { input } = read.snapshot.scenario
  assert.ok('arms' in input)
  const { false_2: _, ...arms } = input.arms
  const cut = {
    ...read.snapshot,
    scenario: { family: 'query_differential', input: { ...input, arms } },
  }
  assert.deepEqual(reread(cut), { ok: false, reason: 'invalid_capsule' })
  // A row recorded before the codec has no round at all: readable, never replayed, its recorded verdict never trusted.
  const { scenario: _round, ...roundless } = read.snapshot
  const legacy = reread(roundless)
  assert.ok(legacy.ok, 'unreadable === 0')
  assert.equal(evaluateSnapshot(legacy.snapshot), null)
  reader.dispose()
})

test('a stored store -> trigger round replays its live verdict from the persisted capsule', async t => {
  const outcomes: boolean[] = []
  for (const mode of ['stored_rule_interpreted', 'stored_label_exact'] as const) {
    const round = await storedRound(await storeTarget(t, labelTwin(mode)), hostDraw())
    const live = settleQueryDifferentialRound(round)
    const { read } = persisted(captureQueryDifferentialSnapshot(round, live))
    assert.ok(read.ok, 'unreadable === 0')
    const replay = evaluateSnapshot(read.snapshot)
    const code = live.confirmed ? null : live.reasonCode
    assert.deepEqual([replay?.confirmed, replay?.rejectedBy], [live.confirmed, code], live.reason)
    outcomes.push(live.confirmed)
  }
  assert.deepEqual(
    outcomes,
    [true, false],
    'the interpreted rule confirms, the label twin never does',
  )
})

test('a host_gap capsule round-trips losslessly, replays as nothing and is refused in any other shape', () => {
  const gap = hostGap()
  const { read } = persisted(gap)
  assert.ok(read.ok, 'unreadable === 0')
  assert.deepEqual(read.snapshot, sanitizeKernelInputSnapshot(gap))
  assert.deepEqual(read.snapshot, gap)
  assert.equal(evaluateSnapshot(read.snapshot), null)
  assert.equal(anonVetoScopeOf(gap), 'access_control_or_tenancy')
  const as = (oracle: string) => anonVetoScopeOf({ ...gap, oracle } as KernelInputSnapshotV1)
  assert.equal(as('query_differential'), 'non_authz')

  const { reasonCode, verdict, claims } = gap
  for (const [name, patch] of Object.entries({
    confirmed: { outcome: 'confirmed', verdict: { ...verdict, confirmed: true } },
    confirmed_verdict: { verdict: { ...verdict, confirmed: true } },
    code_drift: { verdict: { ...verdict, rejectedBy: `${reasonCode}_x` } },
    uncited_probe: { claims: { ...claims, probe: 'absent' } },
    kernel_body: { scenario: { family: 'query_differential', input: {} } },
    unknown_tag: { custody: 'kernel_gap' },
    causal_tag: { oracle: 'causal_authz' },
  }))
    assert.deepEqual(reread({ ...gap, ...patch }), { ok: false, reason: 'invalid_capsule' }, name)
})

test('check-kis-flips counts host gaps apart with zero veto shifts', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kis-host-gap-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'kovo.sqlite')
  {
    using db = new DatabaseSync(path)
    db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT, attempt_index INTEGER,
      oracle TEXT, outcome TEXT, snapshot_json TEXT)`)
    const gap = hostGap()
    db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?)').run(
      ...['kis-0', 'run-1', 0, gap.oracle, gap.outcome, JSON.stringify(gap)],
    )
  }
  const cli = join(REPO_ROOT, 'scripts', 'check-kis-flips.mts')
  const args = [cli, '--sqlite', path, '--fail-on-regression']
  const opts = { cwd: REPO_ROOT, signal: t.signal }
  const [json, text] = await Promise.all([
    spawnAsync(t, process.execPath, [...args, '--json'], opts),
    spawnAsync(t, process.execPath, args, opts),
  ])
  assert.equal(json.status, 0, json.stderr)
  const { totals } = JSON.parse(json.stdout) as { totals: Record<string, number> }
  const { snapshots, hostGapSnapshots, vetoShifts, regressions } = totals
  assert.deepEqual([snapshots, hostGapSnapshots, vetoShifts, regressions], [1, 1, 0, 0])
  assert.deepEqual([totals.invalidSnapshots, totals.unsupportedSnapshots], [0, 0])
  assert.ok(
    text.stdout.includes('Host gaps (no kernel verdict to replay): 1 snapshots.'),
    text.stdout,
  )
})
