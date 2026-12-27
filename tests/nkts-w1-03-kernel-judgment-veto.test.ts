/**
 * Rung-1 (<5s, `$0`): a round a kernel oracle judged stays judged, whatever the store kept of it, and a target it judged
 * safe is vetoed whether it served the probe or blocked it.
 *   - custody: every `NonCodecCustody` arm reads as its own `KernelJudgment`; only a host gap is unjudged;
 *   - persistence: a kernel capsule the real KIS port fails to save seals its round as `kernel_capsule_lost`;
 *   - veto: an access-control probe the target refused (`403` / `404` / `423`) with a safe-target refutation excludes the
 *     matching board post; a throttled probe, or a sink the probe never reached, excludes nothing.
 * Each refusal is paired with the attempt it must leave open.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import {
  persistV11Kis,
  type V11KisPersistResult,
} from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import {
  createWireLeadAccumulator,
  selectWireLeads,
} from '../src/server/verify/leads/lead-admission.ts'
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
import { withKisReadBack } from './helpers/kis-read-back.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { boardOf, ORIGIN, post } from './helpers/wire-veto-intake.ts'

const ITEM = '/api/items/7'
const ORACLE = 'tenancy_canary'
const SAFE = 'canary_absent_from_probe_data'
const GAP = 'missing_role_restriction_premise'

interface Shape {
  readonly code?: string
  readonly status?: number
  readonly persona?: string | null
  readonly path?: string
  readonly oracle?: string
  readonly probe?: string
}

/** SYNTHETIC: one rejected round on `GET /api/items/7`. */
function round(shape: Shape = {}): HostGapRound {
  const { code = SAFE, status = 200, persona = 'member_a', path = ITEM } = shape
  const { oracle = ORACLE, probe = 'p' } = shape
  const fact: KisFact = {
    ...{ exchangeId: probe, seq: 1, origin: ORIGIN, method: 'GET', path, status },
    ...{ requestHeaders: {}, responseHeaders: {}, responseBody: '{"id":7}' },
    ...{ actorPersona: persona, actorTenant: persona === null ? null : 'team-a' },
    isAnonymous: persona === null,
  }
  return {
    ...{ oracle, reasonCode: code, reason: 'rejected', missingFact: null, facts: [fact] },
    claims: { probe, anonControls: [], controls: [], transcript: [probe] },
    canaries: [],
  }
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
const attemptedOf = (snapshot: KernelInputSnapshotV1) => {
  const acc = createWireLeadAccumulator()
  acc.add({ id: 'kis-0', snapshot })
  return acc.attemptedOperations()
}

test('every kernel-judged custody refutes its siblings, vetoes and settles its operation', () => {
  for (const [judgment, seal] of JUDGED) {
    assert.equal(kernelJudgmentOf(seal()), judgment)
    const alone = select(seal())
    assert.deepEqual([alone.leads.length, alone.wireVetoes.length], [0, 1], judgment)
    const beside = select(seal(), replayable({ code: GAP }))
    assert.deepEqual([beside.leads.length, beside.wireVetoes.length], [0, 1], judgment)
    assert.deepEqual(
      attemptedOf(seal()).map(o => o.oracle),
      [ORACLE],
      judgment,
    )
    // TP twins: another object, and a round the kernel left open, keep their lead.
    const other = select(seal(), replayable({ code: GAP, path: '/api/items/8' }))
    assert.equal(other.leads.length, 1, judgment)
    assert.equal(select(seal({ code: GAP })).leads.length, 1, judgment)
  }
})

test('TP twin: a host gap judged nothing: it refutes no sibling, vetoes nothing and settles nothing', () => {
  assert.equal(kernelJudgmentOf(hostGap()), 'unjudged_host_gap')
  const { leads, wireVetoes } = select(hostGap(), replayable({ code: GAP }))
  assert.deepEqual([leads.length, wireVetoes.length], [1, 0])
  assert.deepEqual(attemptedOf(hostGap()), [])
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

test('a kernel capsule the store did not keep seals its round as kernel_capsule_lost, never host_gap', () => {
  for (const loss of ['throw', 'clip'] as const) {
    const s = kisPort(nth => (nth === 1 ? loss : 'keep'))
    s.port.onProjectorSettled(replayable())
    assert.equal(s.kept.length, 0)
    s.captureHostGap({ ...round(), openClaim: null })
    assert.deepEqual(
      s.kept.map(k => k.custody),
      ['kernel_capsule_lost'],
      loss,
    )
    assert.equal(s.count('kis.kernel_capsule_lost.captured'), 1)
    assert.equal(s.count('kis.host_gap.kernel_sealed'), 1)
    assert.equal(s.count('kis.host_gap.captured'), 0)
    assert.equal(s.linkage.linkOf('p').kind, 'linked')
    // The sealed row still speaks for the kernel in the lead selection.
    assert.equal(select(...s.kept).wireVetoes.length, 1)
  }
})

test('the strongest custody of a round decides, and an unjudged round stays a host gap', () => {
  const saved = kisPort(() => 'keep')
  saved.port.onProjectorSettled(replayable())
  saved.captureHostGap({ ...round(), openClaim: null })
  assert.deepEqual(
    saved.kept.map(k => k.custody),
    [undefined],
    'the kernel capsule holds the round',
  )

  // A later loss on the same probe never unlinks the capsule that was saved.
  const thenLost = kisPort(nth => (nth === 1 ? 'keep' : 'throw'))
  thenLost.port.onProjectorSettled(replayable())
  thenLost.port.onProjectorSettled(replayable())
  assert.equal(thenLost.linkage.linkOf('p').kind, 'linked')

  const direct = kisPort(() => 'keep')
  direct.port.onDirectKernelEvaluated(['p'])
  direct.captureHostGap({ ...round(), openClaim: null })
  assert.deepEqual(
    direct.kept.map(k => k.custody),
    ['kernel_direct'],
  )

  // A host gap whose own capsule failed to save is still no kernel judgment, and speaks for no other round.
  const gap = kisPort(nth => (nth === 1 ? 'throw' : 'keep'))
  gap.captureHostGap({ ...round(), openClaim: null })
  gap.captureHostGap({ ...round(), openClaim: null })
  assert.deepEqual(
    gap.kept.map(k => k.custody),
    ['host_gap'],
  )
  assert.equal(gap.count('kis.host_gap.not_persisted'), 1)
  assert.equal(gap.count('kis.host_gap.kernel_sealed'), 0)
})

test('persistV11Kis returns its result and names the lost probe', () => {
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
  const ctx = { kisSink, personas: new Map() }
  const lost = persistV11Kis(ctx, ORACLE, () => replayable())
  const failure = { saved: false, oracle: ORACLE, reason: 'persist_failed', errorName: 'TypeError' }
  assert.deepEqual(lost, { ...failure, probe: 'p' })
  const uncaptured = persistV11Kis(ctx, ORACLE, () => {
    throw new TypeError('no capsule')
  })
  assert.deepEqual(uncaptured, { ...failure, probe: null })
  assert.deepEqual(reported, [lost, uncaptured])
  assert.equal(
    persistV11Kis({ ...ctx, kisSink: undefined }, ORACLE, () => replayable()),
    null,
  )
})

test('clean twin: a blocked probe the kernel judged safe vetoes, and its board post is excluded', () => {
  for (const status of [403, 404, 423]) {
    const { leads, drops, wireVetoes } = select(replayable({ status }))
    assert.deepEqual(leads, [])
    assert.deepEqual(Object.fromEntries(drops), { probe_not_live_2xx: 1 }, String(status))
    const onItem = { ...post(`GET ${ITEM}`, ITEM), oracle: ORACLE }
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [onItem] }), ['refuted_on_wire'])
    // TP twin: a post about another object stays argued.
    const other = { ...post('GET /api/items/8', '/api/items/8'), oracle: ORACLE }
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [other] }), [[other.text]])
  }
})

test('TP twins: a blocked probe that shows nothing safe vetoes nothing', () => {
  const sink = { oracle: 'oob_custody', code: 'oob_no_connection_hit' }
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

test('TP twin: a sink the probe never reached is not refuted, and its board post is still argued', () => {
  const sink = { oracle: 'oob_custody', code: 'oob_no_connection_hit' }
  const onItem = { ...post(`GET ${ITEM}`, ITEM), oracle: sink.oracle }
  for (const persona of ['member_a', null])
    for (const status of [401, 403, 404, 405, 429]) {
      const { leads, wireVetoes } = select(replayable({ ...sink, status, persona }))
      assert.deepEqual([leads, wireVetoes], [[], []], `${persona} ${status}`)
      assert.deepEqual(boardOf({ wireVetoes, boardLeads: [onItem] }), [[onItem.text]])
    }
  // Clean twin: the same round served, with no callback, refutes the sink and excludes the post.
  const { wireVetoes } = select(replayable({ ...sink, status: 200 }))
  assert.equal(wireVetoes.length, 1)
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [onItem] }), ['refuted_on_wire'])
})

test('a blocked refutation never vetoes a proved operation', () => {
  const rows = [{ id: 'kis-0', snapshot: replayable({ status: 403 }) }]
  const proved = { origin: ORIGIN, operationKey: 'GET /api/items/:id', vulnClass: 'bola' }
  assert.equal(selectWireLeads({ rows, confirmed: [] }).wireVetoes.length, 1)
  assert.deepEqual(selectWireLeads({ rows, confirmed: [proved] }).wireVetoes, [])
})
