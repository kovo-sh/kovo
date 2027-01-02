/**
 * Rung-1 (<5s, `$0`): a round a kernel oracle judged stays judged, whatever the store kept of it, and a target it judged
 * safe is vetoed whether it served the probe or blocked it.
 *   - custody: every `NonCodecCustody` arm reads as its own `KernelJudgment`; only a host gap is unjudged;
 *   - persistence: a kernel capsule the real KIS port fails to save seals its round as `kernel_capsule_lost`;
 *   - veto: an access-control probe the target refused (`403` / `404` / `423`) with a safe-target refutation vetoes the
 *     object it probed; a throttled probe, or a sink the probe never reached, vetoes nothing.
 * Each refusal is paired with the attempt it must leave open.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import {
  persistV11Kis,
  type V11KisPersistResult,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
  captureKernelDirectSnapshot,
  kernelJudgmentOf,
  type HostGapRound,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { createKisSaveThread } from '../src/server/verify/replay/kis-save-thread.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { capsuleCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { CANARY_ABSENT, ORIGIN, ownerSighted } from './helpers/wire-veto-intake.ts'

const ITEM = '/api/items/7'
const ORACLE = 'tenancy_canary'
const SAFE = CANARY_ABSENT
const GAP = 'missing_role_restriction_premise'

const NO_CUSTODY = capsuleCustodyOf(undefined, '', undefined)

interface Shape {
  readonly code?: string
  readonly status?: number
  readonly persona?: string | null
  readonly path?: string
  readonly oracle?: string
  readonly probe?: string
}

/** SYNTHETIC: one rejected round on `GET /api/items/7`, whose owner was served the canary a `SAFE` probe lacks. */
function round(shape: Shape = {}): HostGapRound {
  const { code = SAFE, status = 200, persona = 'member_a', path = ITEM } = shape
  const { oracle = ORACLE, probe = 'p' } = shape
  const fact: KisFact = {
    ...{ exchangeId: probe, seq: 1, origin: ORIGIN, method: 'GET', path, status },
    ...{ requestHeaders: {}, responseHeaders: {}, responseBody: '{"id":7}' },
    ...{ actorPersona: persona, actorTenant: persona === null ? null : 'team-a' },
    isAnonymous: persona === null,
  }
  const rejected: HostGapRound = {
    ...{ oracle, reasonCode: code, reason: 'rejected', missingFact: null, facts: [fact] },
    claims: { probe, anonControls: [], controls: [], transcript: [probe] },
    canaries: [],
  }
  return code === SAFE ? ownerSighted(rejected) : rejected
}

/** The same round as a codec-backed kernel capsule: no custody tag. */
function replayable(shape?: Shape): KernelInputSnapshotV1 {
  const { custody: _, ...rest } = captureHostGapSnapshot(round(shape))
  return rest as KernelInputSnapshotV1
}

const JUDGED: readonly (readonly [string, (shape?: Shape) => KernelInputSnapshotV1])[] = [
  ['judged_replayable', replayable],
  ['judged_direct', shape => captureKernelDirectSnapshot(round(shape))],
  ['judged_capsule_lost', shape => captureKernelCapsuleLostSnapshot(round(shape))],
]
const hostGap = (shape?: Shape): KernelInputSnapshotV1 => captureHostGapSnapshot(round(shape))

const select = (...snapshots: readonly KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  })
test('every kernel-judged custody refutes its siblings, and vetoes', () => {
  for (const [judgment, seal] of JUDGED) {
    assert.equal(kernelJudgmentOf(seal()), judgment)
    const alone = select(seal())
    assert.deepEqual([alone.leads.length, alone.wireVetoes.length], [0, 1], judgment)
    const beside = select(seal(), replayable({ code: GAP }))
    assert.deepEqual([beside.leads.length, beside.wireVetoes.length], [0, 1], judgment)
    // TP twins: another object, and a round the kernel left open, keep their lead.
    const other = select(seal(), replayable({ code: GAP, path: '/api/items/8' }))
    assert.equal(other.leads.length, 1, judgment)
    assert.equal(select(seal({ code: GAP })).leads.length, 1, judgment)
  }
})

test('TP twin: a host gap judged nothing: it refutes no sibling, and vetoes nothing', () => {
  assert.equal(kernelJudgmentOf(hostGap()), 'unjudged_host_gap')
  const { leads, wireVetoes } = select(hostGap(), replayable({ code: GAP }))
  assert.deepEqual([leads.length, wireVetoes.length], [1, 0])
})

/** The real KIS port over an in-memory run store that answers each insert as `insertOf` says. */
function kisPort(insertOf: (nth: number) => 'keep' | 'throw' | 'clip') {
  const kept: KernelInputSnapshotV1[] = []
  const counters = new Map<string, number>()
  let inserts = 0
  const storage = withKisReadBack({
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert) => {
      const answer = insertOf(++inserts)
      if (answer === 'throw') throw new TypeError('database is locked')
      if (answer === 'clip')
        return { refused: 'run_storage_ceiling_clipped' as const, incomingBytes: 1 }
      const read = readKernelInputSnapshot(insert.snapshotJson, () => null)
      assert.ok(read.ok)
      kept.push(read.snapshot)
      return { ...insert, id: `kis-${kept.length}`, attemptIndex: kept.length, createdAt: '' }
    },
    event: () => {},
    recordProofAttempt: () => {},
    run: (id: string) => ({ id, approvedPersonaIds: [] }),
  })
  const seam = createTestExecutionSeam({
    storage,
    swarmRuntime: {
      personas: new Map(),
      persistSwarmLead: () => assert.fail('the KIS tap never persists a swarm lead'),
    },
  })
  const bump = (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1)
  const kis = seamKernelSnapshotPort(seam, 'run', bump, 1024 * 1024)
  assert.ok(kis.port.kind === 'bound')
  return { ...kis, port: kis.port, kept, count: (name: string) => counters.get(name) ?? 0 }
}

test('a kernel capsule the store did not keep seals its round as kernel_capsule_lost, never host_gap', async () => {
  for (const loss of ['throw', 'clip'] as const) {
    const s = kisPort(nth => (nth === 1 ? loss : 'keep'))
    s.port.onProjectorSettled(replayable(), mintEvaluationId())
    await s.saved()
    assert.equal(s.kept.length, 0)
    await s.captureHostGap({
      ...round(),
      openClaims: [],
      rejection: 'own_capsule',
      scopedVetoes: [],
      custody: NO_CUSTODY,
      deliveries: [],
    })
    assert.deepEqual(
      s.kept.map(k => k.custody),
      ['kernel_capsule_lost'],
      loss,
    )
    assert.equal(s.count('kis.kernel_capsule_lost.captured'), 1)
    assert.equal(s.count('kis.host_gap.kernel_sealed'), 1)
    assert.equal(s.count('kis.host_gap.captured'), 0)
    assert.equal(s.linkage.linkOf('p', false, []).kind, 'linked')
    // The sealed row still speaks for the kernel in the lead selection.
    assert.equal(select(...s.kept).wireVetoes.length, 1)
  }
})

test('the strongest custody of a round decides, and an unjudged round stays a host gap', async () => {
  const saved = kisPort(() => 'keep')
  saved.port.onProjectorSettled(replayable(), mintEvaluationId())
  await saved.captureHostGap({
    ...round(),
    openClaims: [],
    rejection: 'own_capsule',
    scopedVetoes: [],
    custody: NO_CUSTODY,
    deliveries: [],
  })
  assert.deepEqual(
    saved.kept.map(k => k.custody),
    [undefined],
    'the kernel capsule holds the round',
  )

  // A later loss on the same probe never unlinks the capsule that was saved.
  const thenLost = kisPort(nth => (nth === 1 ? 'keep' : 'throw'))
  thenLost.port.onProjectorSettled(replayable(), mintEvaluationId())
  thenLost.port.onProjectorSettled(replayable(), mintEvaluationId())
  await thenLost.saved()
  assert.equal(thenLost.linkage.linkOf('p', false, []).kind, 'linked')

  const direct = kisPort(() => 'keep')
  direct.port.onDirectKernelEvaluated(['p'], mintEvaluationId())
  await direct.captureHostGap({
    ...round(),
    openClaims: [],
    rejection: 'own_capsule',
    scopedVetoes: [],
    custody: NO_CUSTODY,
    deliveries: [],
  })
  assert.deepEqual(
    direct.kept.map(k => k.custody),
    ['kernel_direct'],
  )

  // A host gap whose own capsule failed to save is still no kernel judgment, and speaks for no other round.
  const gap = kisPort(nth => (nth === 1 ? 'throw' : 'keep'))
  await gap.captureHostGap({
    ...round(),
    openClaims: [],
    rejection: 'own_capsule',
    scopedVetoes: [],
    custody: NO_CUSTODY,
    deliveries: [],
  })
  await gap.captureHostGap({
    ...round(),
    openClaims: [],
    rejection: 'own_capsule',
    scopedVetoes: [],
    custody: NO_CUSTODY,
    deliveries: [],
  })
  assert.deepEqual(
    gap.kept.map(k => k.custody),
    ['host_gap'],
  )
  assert.equal(gap.count('kis.host_gap.not_persisted'), 1)
  assert.equal(gap.count('kis.host_gap.kernel_sealed'), 0)
})

test('persistV11Kis returns its result and names the lost probe', async () => {
  const reported: V11KisPersistResult[] = []
  const kisSink = {
    store: {
      insertKernelInputSnapshot: (): never => {
        throw new TypeError('database is locked')
      },
      readKisExchange: () => null,
    },
    runId: 'run',
    onResult: (r: V11KisPersistResult) => void reported.push(r),
  }
  const saves = createKisSaveThread(liveHostRuntime)
  const ctx = { saves, kisSink: () => kisSink, personas: new Map(), operation: 'captured' } as const
  const lost = await persistV11Kis(ctx, mintEvaluationId(), ORACLE, () => replayable())
  const failure = { saved: false, oracle: ORACLE, reason: 'persist_failed', errorName: 'TypeError' }
  assert.deepEqual(lost, { ...failure, probe: 'p' })
  const uncaptured = await persistV11Kis(ctx, mintEvaluationId(), ORACLE, () => {
    throw new TypeError('no capsule')
  })
  assert.deepEqual(uncaptured, { ...failure, probe: null })
  assert.deepEqual(reported, [lost, uncaptured])
  assert.equal(
    await persistV11Kis({ ...ctx, kisSink: () => undefined }, mintEvaluationId(), ORACLE, () =>
      replayable(),
    ),
    null,
  )
  await saves.close()
})

test('clean twin: a blocked probe the kernel judged safe vetoes the object it probed', () => {
  for (const status of [403, 404, 423]) {
    const { leads, drops, wireVetoes } = select(replayable({ status }))
    assert.deepEqual(leads, [])
    assert.deepEqual(Object.fromEntries(drops), { probe_not_live_2xx: 1 }, String(status))
    assert.deepEqual(
      wireVetoes.map(v => [v.vulnClass, v.target.path]),
      [[ORACLE, ITEM]],
    )
  }
})

test('TP twins: a blocked probe that shows nothing safe vetoes nothing', () => {
  const sink = { oracle: 'file_boundary', code: 'sentinel_absent_from_variant' }
  for (const [why, snapshot] of [
    ['a defective attempt', replayable({ status: 403, code: 'same_principal' })],
    ['an open premise', replayable({ status: 403, code: GAP })],
    ['a host gap', hostGap({ status: 403 })],
    ['an anonymous access-control probe', replayable({ status: 403, persona: null })],
    ['a refused input', replayable({ ...sink, status: 400 })],
    ['a crashed handler', replayable({ ...sink, status: 502 })],
    ['a throttled access-control probe', replayable({ status: 429 })],
  ] as const)
    assert.deepEqual(select(snapshot).wireVetoes, [], why)
})

test('TP twin: a sink the probe never reached is not refuted', () => {
  const sink = { oracle: 'file_boundary', code: 'sentinel_absent_from_variant' }
  for (const persona of ['member_a', null])
    for (const status of [401, 403, 404, 405, 429]) {
      const { leads, wireVetoes } = select(replayable({ ...sink, status, persona }))
      assert.deepEqual([leads, wireVetoes], [[], []], `${persona} ${status}`)
    }
  // Clean twin: the same round served, with the sentinel absent, refutes the sink.
  const { wireVetoes } = select(replayable({ ...sink, status: 200 }))
  assert.equal(wireVetoes.length, 1)
  // TP twin: a served round with no callback speaks for its own attempt only.
  const silent = { oracle: 'oob_custody', code: 'oob_no_connection_hit', status: 200 }
  const quiet = select(replayable(silent))
  assert.deepEqual([quiet.leads, quiet.wireVetoes], [[], []])
})

test('a blocked refutation never vetoes a proved operation', () => {
  const rows = [{ id: 'kis-0', snapshot: replayable({ status: 403 }) }]
  const proved = { origin: ORIGIN, operationKey: 'GET /api/items/:id', vulnClass: 'bola' }
  assert.equal(selectWireLeads({ rows, confirmed: [] }).wireVetoes.length, 1)
  assert.deepEqual(selectWireLeads({ rows, confirmed: [proved] }).wireVetoes, [])
})
