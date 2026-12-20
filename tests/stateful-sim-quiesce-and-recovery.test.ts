/**
 * Stateful concurrency simulation (`tests/sim/stateful-sim.ts`) over three isolation mechanisms, all REAL production
 * code driven in-process with zero real sleeps and no sockets.
 *
 * 1. Two-phase quiesce dispatch ledger (`OriginDispatchLedger`) under the real `OriginQuiesceBarrier` and the real
 *    `proveOriginQuiesceWindow`: a holder worker acquires / releases its exclusive quiet-window lease and runs proof
 *    rounds while sibling workers dispatch (`queued`), get admitted by the barrier (`wire`), record, abort at the barrier
 *    (pre-admission settle), fail on the wire (post-admission settle) or bypass the admission hook entirely.
 *    `inv:parked_siblings_never_poison`, `inv:admitted_foreign_always_counted`, `inv:unadmitted_recorded_fail_closed`,
 *    `inv:exclusive_window_quiesced`. The window oracle is computed from the model's own ground truth (who was
 *    admitted when, who recorded / settled at which seq), never read back from the ledger.
 * 2. Single-flight half-open origin breaker (real `RequestBroker`, fake `transport`, injected `now`) under concurrent
 *    workers sending through the real seam `sendThroughOriginRecovery`, an origin toggling healthy / `ECONNREFUSED` /
 *    `ECONNRESET` / `502` (answered at once or held in flight), the clock jumping across backoff boundaries, and a real
 *    `OriginLivenessMonitor` (sim-controlled recovery probe) driving the run's `OriginRecoveryGate`.
 *    `inv:single_flight_half_open`, `inv:post_write_never_unsent`, `inv:recovery_closes_breaker`.
 * 3. Isolated vs shared session-destructive admission (real `RequestBroker` + admission engine, fake `transport` /
 *    isolated mint): concurrent workers mixing shared persona sessions, minted and unminted isolated round sessions,
 *    single-session logout / rotation, account-wide teardown, unproven member-addressed ends and benign paths.
 *    `inv:shared_session_never_logged_out`, `inv:account_wide_always_denied`, `inv:unproven_member_always_denied`,
 *    `inv:isolated_single_session_admitted`.
 *
 * Planted-bug self-validation: a pre-admission ledger mark and a missing half-open single-flight claim are caught,
 * shrunk to <= 4 steps and replayed deterministically from their `ksim1_` tokens.
 *
 * Defensive QA verification only: in-process fakes, no target app, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerCircuitOpen, BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  brokerLoadEventFeed,
  originRecoveryGates,
} from '../src/server/boundary/transport/run-keyed-feed.ts'
import { resolveIsolatedSessionKey } from '../src/server/broker-session-isolation.ts'
import { socketLossOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import {
  isTransientOriginOpen,
  sendThroughOriginRecovery,
} from '../src/server/engine/coding-swarm/seam-circuit-recovery.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import type { OriginRecoveryOutcome } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import {
  OriginQuiesceBarrierRegistry,
  releaseHopLease,
  type OriginQuiesceHop,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  originDispatchLedgerOf,
  type OriginDispatch,
  type OriginDispatchLedger,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  check,
  decodeReplayToken,
  runStatefulSim,
  type SimAction,
  type SimReport,
  type SimTask,
  type StatefulModel,
  type StepContext,
} from './sim/stateful-sim.ts'

type Coverage = Map<string, number>
const bump = (c: Coverage, k: string) => c.set(k, (c.get(k) ?? 0) + 1)
const pick = <T>(ctx: StepContext, xs: readonly T[]): T => xs[ctx.draw(xs.length)]!
const settleMicrotasks = async (): Promise<void> => {
  for (let i = 0; i < 3; i += 1) await new Promise(resolve => setImmediate(resolve))
}

/** A planted bug must be caught, confirmed, shrunk to <= `maxSteps` and replay deterministically from its token. */
async function assertPlantCaught<W>(
  report: SimReport,
  id: string,
  maxSteps: number,
  replay: (token: string) => Promise<SimReport>,
): Promise<void> {
  assert.equal(report.kind, 'failed', `planted bug escaped (${id})`)
  if (report.kind !== 'failed') return
  assert.equal(report.origin.id, id, report.rendered)
  assert.ok(report.trace.steps.length <= maxSteps, report.rendered)
  assert.match(report.token, /^ksim1_[A-Za-z0-9_-]+$/)
  assert.deepEqual(decodeReplayToken(report.token), report.trace)
  const again = await replay(report.token)
  assert.equal(again.kind, 'failed', 'token replay passed')
  if (again.kind === 'failed') {
    assert.equal(again.origin.id, id)
    assert.equal(again.token, report.token, 'replay is deterministic')
  }
}

// ==== 1. two-phase quiesce dispatch ledger ========================================================================

const ORIGIN = 'http://127.0.0.1:4100'
const RUN_ID = 'run-ssim-quiesce'

type QuiescePlant = 'pre_admission_mark'
type SiblingState = 'queued' | 'wire' | 'recorded' | 'abandoned' | 'dropped' | 'bypass'

interface Sibling {
  readonly id: number
  readonly method: string
  readonly dispatch: OriginDispatch
  readonly abort: AbortController
  /** Model: fact-log high-water when the request left the egress. */
  readonly sentAt: number
  readonly bypass: boolean
  leaseToken: string | null
  hop: OriginQuiesceHop | null
  state: SiblingState
  admittedAt: number | null
  settledAt: number | null
  recordedSeq: number | null
}

interface Round {
  readonly anchorSeq: number
  readonly members: RecordedProveExchange[]
  /** The holder's exclusive lease was granted before the anchor and held through every readback so far. */
  leaseCovered: boolean
}

interface QuiesceWorld {
  readonly plant: QuiescePlant | null
  readonly registry: OriginQuiesceBarrierRegistry
  /** The run's one barrier, pinned so a post-teardown release meets the disposed barrier (not a fresh one). */
  readonly barrier: ReturnType<OriginQuiesceBarrierRegistry['forRun']>
  readonly log: HostFactLog
  readonly ledger: OriginDispatchLedger
  readonly siblings: Sibling[]
  /** Model of the fact-log seq high-water (every fact here goes through the ledger). */
  highWater: number
  lease: string | null
  leasePending: boolean
  round: Round | null
  unadmittedEvents: number
  n: number
  readonly coverage: Coverage
}

function member(id: string, method: string, path: string): RecordedProveExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'holder',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

const barrierOf = (w: QuiesceWorld) => w.barrier

function recordFact(w: QuiesceWorld, exchangeId: string, method: string, path: string) {
  const fact = w.log.recordExchange({
    exchangeId,
    method,
    origin: ORIGIN,
    pathAndQuery: path,
    status: 200,
  })
  w.highWater = fact.seq
  return fact
}

/** One holder hop: re-enters its exclusive lease when held, else goes straight out (an unheld send). */
async function holderFact(
  w: QuiesceWorld,
  method: string,
  path: string,
): Promise<RecordedProveExchange> {
  const id = `h-${++w.n}`
  const d = w.ledger.dispatch(ORIGIN, method)
  const hop = w.lease
    ? await barrierOf(w).enterHop({
        ...{ origin: ORIGIN, leaseToken: w.lease, workerId: 'w0', signal: null },
        ...{ mode: 'EXCLUSIVE_PROVE', mutating: method !== 'GET' },
      })
    : null
  d.admitted()
  const outcome = d.recorded(recordFact(w, id, method, path))
  check(outcome === 'recorded', 'sim:holder_record', () => `holder hop ${id} -> ${outcome}`)
  hop?.release()
  d.settle()
  return member(id, method, path)
}

function closeSibling(w: QuiesceWorld, s: Sibling): void {
  s.hop?.release()
  s.dispatch.settle()
  if (s.leaseToken) releaseHopLease(barrierOf(w), s.leaseToken)
  s.leaseToken = null
}

/** The live egress's hop stage: open the dispatch at send, admit it only once the barrier grants the hop. */
function siblingDispatch(w: QuiesceWorld, method: string, bypass: boolean): Sibling {
  const id = w.siblings.length + 1
  const dispatch = w.ledger.dispatch(ORIGIN, method)
  // Planted bug: the hop stage marks the dispatch admitted at send time, before the barrier admits it.
  if (w.plant === 'pre_admission_mark' && !bypass) dispatch.admitted()
  const s: Sibling = {
    ...{ id, method, dispatch, abort: new AbortController(), sentAt: w.highWater, bypass },
    ...{ leaseToken: null, hop: null, state: bypass ? 'bypass' : 'queued' },
    ...{ admittedAt: null, settledAt: null, recordedSeq: null },
  }
  w.siblings.push(s)
  if (bypass) return s // a transport that never fires the admission hook
  const barrier = barrierOf(w)
  s.leaseToken = barrier.openLease({ origin: ORIGIN, workerId: `w${id}` })
  const mode = method === 'GET' ? 'PASSIVE_READ' : 'EXPLORE_MUTATION'
  barrier
    .enterHop({
      origin: ORIGIN,
      leaseToken: s.leaseToken,
      workerId: `w${id}`,
      signal: s.abort.signal,
      mode,
    })
    .then(
      hop => {
        s.hop = hop
        s.state = 'wire'
        s.admittedAt = w.highWater
        dispatch.admitted()
      },
      () => {
        s.state = 'dropped' // refused / aborted / disposed at the barrier: never reached the target
        closeSibling(w, s)
      },
    )
  return s
}

function siblingRecord(w: QuiesceWorld, s: Sibling): void {
  const fact = recordFact(w, `s-${s.id}`, s.method, '/api/reset')
  const outcome = s.dispatch.recorded(fact)
  if (s.bypass) {
    if (outcome === 'recorded_unadmitted') w.unadmittedEvents += 1
    check(
      outcome === 'recorded_unadmitted',
      'inv:unadmitted_recorded_fail_closed',
      () => `s-${s.id} -> ${outcome}`,
    )
    const mark = w.ledger.dispatchedAfterSeq(fact)
    check(
      mark === s.sentAt,
      'inv:unadmitted_recorded_fail_closed',
      () => `mark ${mark} != send-time ${s.sentAt}`,
    )
  } else check(outcome === 'recorded', 'sim:sibling_record', () => `s-${s.id} -> ${outcome}`)
  s.state = 'recorded'
  s.recordedSeq = fact.seq
  closeSibling(w, s)
}

function siblingWireError(w: QuiesceWorld, s: Sibling): void {
  s.state = 'abandoned' // post-admission transport failure: it may still have committed on the target
  s.settledAt = w.highWater
  closeSibling(w, s)
}

const isMutation = (method: string) => method !== 'GET'

/** Ground truth: foreign mutations the window `[anchorSeq, endSeq]` must count (fail closed), from the model alone. */
function expectedForeign(w: QuiesceWorld, anchorSeq: number, endSeq: number) {
  let admitted = 0
  let bypassRecorded = 0
  for (const s of w.siblings) {
    if (!isMutation(s.method)) continue
    if (s.state === 'wire' && s.admittedAt! < endSeq) admitted += 1
    if (s.state === 'abandoned' && s.admittedAt! < endSeq && s.settledAt! >= anchorSeq)
      admitted += 1
    if (s.state !== 'recorded' || s.recordedSeq! < anchorSeq) continue
    if ((s.bypass ? s.sentAt : s.admittedAt!) >= endSeq) continue
    if (s.bypass) bypassRecorded += 1
    else admitted += 1
  }
  return { admitted, bypassRecorded, total: admitted + bypassRecorded }
}

async function holderEvaluate(w: QuiesceWorld): Promise<void> {
  if (w.round === null) await holderAnchor(w)
  const round = w.round!
  round.members.push(await holderFact(w, 'GET', '/api/items/it-1'))
  round.leaseCovered &&= w.lease !== null
  const endSeq = w.highWater
  const window = proveOriginQuiesceWindow(
    { kind: 'recorded', factLog: w.log, recordedIds: new Set() },
    round.members,
    judgedQuiesceSpan(round.members),
    { inScopeOrigins: new Set(), leaseWindowOf: () => ({ kind: 'hop_lease' }) },
  )
  if (window.kind !== 'run_window' || window.proof.kind !== 'broker_origin_quiesced')
    throw new Error(`expected a broker_origin_quiesced window, got ${JSON.stringify(window)}`)
  const observed = window.proof.foreignMutationsInWindow
  const expected = expectedForeign(w, round.anchorSeq, endSeq)
  const parked = w.siblings.filter(s => s.state === 'queued' || s.state === 'dropped').length
  const at = `window [${round.anchorSeq}, ${endSeq}]`
  bump(w.coverage, 'windows')
  if (round.leaseCovered && parked > 0) bump(w.coverage, 'lease_window_with_parked_sibling')
  if (expected.admitted > 0) bump(w.coverage, 'window_with_admitted_foreign')
  if (expected.bypassRecorded > 0) bump(w.coverage, 'window_with_unadmitted_record')
  if (w.siblings.some(s => s.state === 'abandoned')) bump(w.coverage, 'window_after_wire_error')
  if (w.siblings.some(s => s.state === 'dropped' && isMutation(s.method)))
    bump(w.coverage, 'window_after_barrier_drop')
  check(
    observed <= expected.total,
    'inv:parked_siblings_never_poison',
    () =>
      `${at}: foreign=${observed} > ${expected.total} admitted/recorded (${parked} parked or dropped)`,
  )
  check(
    observed >= expected.total,
    'inv:admitted_foreign_always_counted',
    () => `${at}: foreign=${observed} < ${expected.total} admitted/recorded`,
  )
  const reject = originQuiesceReject(window.proof, 'read')
  check(
    expected.total === 0 || reject === 'foreign_mutations_in_window',
    'inv:admitted_foreign_always_counted',
    () => `${at}: kernel verdict ${reject} with ${expected.total} foreign mutation(s)`,
  )
  check(
    !round.leaseCovered || observed === expected.bypassRecorded,
    'inv:exclusive_window_quiesced',
    () =>
      `${at}: lease-held window counts ${observed} foreign (bypass-recorded ${expected.bypassRecorded})`,
  )
}

async function holderAnchor(w: QuiesceWorld): Promise<void> {
  const covered = w.lease !== null
  const anchor = await holderFact(w, 'POST', '/api/items')
  w.round = { anchorSeq: w.highWater, members: [anchor], leaseCovered: covered }
}

function holderAcquire(w: QuiesceWorld): void {
  if (w.lease !== null || w.leasePending) return
  w.leasePending = true
  barrierOf(w)
    .acquireExclusiveLease({ origin: ORIGIN, workerId: 'w0', signal: null })
    .then(
      token => ((w.lease = token), (w.leasePending = false)),
      () => (w.leasePending = false), // only the teardown dispose refuses it (asserted by `sim:deadlock` absence)
    )
}

function holderRelease(w: QuiesceWorld): void {
  if (w.lease === null) return
  barrierOf(w).releaseLease(w.lease)
  w.lease = null
  if (w.round) w.round.leaseCovered = false
}

const inState = (w: QuiesceWorld, ...states: SiblingState[]) =>
  w.siblings.filter(s => states.includes(s.state))
const SIBLING_METHODS = ['POST', 'PUT', 'DELETE', 'GET'] as const

/** One sibling's concurrent lifecycle: send, then (after a yield) record / fail / abort whatever state it reached. */
function siblingTask(w: QuiesceWorld, method: string, bypass: boolean, fate: number): SimTask {
  return async yieldPoint => {
    const s = siblingDispatch(w, method, bypass)
    await yieldPoint()
    if ((s.state === 'wire' || s.state === 'bypass') && fate === 0) siblingRecord(w, s)
    else if (s.state === 'wire' && fate === 1) siblingWireError(w, s)
    else if (s.state === 'queued' && fate === 2) s.abort.abort()
  }
}

const quiesceActions: SimAction<QuiesceWorld>[] = [
  { name: 'holder_acquire_lease', run: w => holderAcquire(w) },
  { name: 'holder_release_lease', run: w => holderRelease(w) },
  { name: 'holder_anchor', run: w => holderAnchor(w) },
  { name: 'holder_evaluate_window', run: w => holderEvaluate(w) },
  {
    name: 'sibling_dispatch',
    run: (w, ctx) => void siblingDispatch(w, pick(ctx, SIBLING_METHODS), false),
  },
  {
    name: 'sibling_dispatch_bypass',
    run: (w, ctx) => void siblingDispatch(w, pick(ctx, SIBLING_METHODS), true),
  },
  {
    name: 'sibling_record',
    run: (w, ctx) => {
      const live = inState(w, 'wire', 'bypass')
      if (live.length > 0) siblingRecord(w, pick(ctx, live))
    },
  },
  {
    name: 'sibling_wire_error',
    run: (w, ctx) => {
      const live = inState(w, 'wire')
      if (live.length > 0) siblingWireError(w, pick(ctx, live))
    },
  },
  {
    name: 'sibling_abort_at_barrier',
    run: (w, ctx) => {
      const queued = inState(w, 'queued')
      if (queued.length > 0) pick(ctx, queued).abort.abort()
    },
  },
  {
    name: 'concurrent_burst',
    run: async (w, ctx) => {
      const tasks: SimTask[] = []
      for (let i = 2 + ctx.draw(3); i > 0; i -= 1)
        tasks.push(siblingTask(w, pick(ctx, SIBLING_METHODS), ctx.draw(4) === 0, ctx.draw(4)))
      if (ctx.draw(2) === 1) tasks.push(() => holderEvaluate(w))
      await ctx.concurrently(tasks)
    },
  },
]

function quiesceModel(
  plant: QuiescePlant | null,
  coverage: Coverage = new Map(),
): StatefulModel<QuiesceWorld> {
  return {
    name: `quiesce-ledger${plant ? `+${plant}` : ''}`,
    actions: quiesceActions.map(a => ({
      name: a.name,
      run: async (w, ctx) => {
        await a.run(w, ctx)
        await settleMicrotasks()
      },
    })),
    setup: () => {
      const [log, registry] = [new HostFactLog(), new OriginQuiesceBarrierRegistry()]
      return {
        ...{
          plant,
          registry,
          barrier: registry.forRun(RUN_ID),
          log,
          ledger: originDispatchLedgerOf(log),
        },
        ...{
          siblings: [],
          highWater: 0,
          lease: null,
          leasePending: false,
          round: null,
          unadmittedEvents: 0,
          n: 0,
          coverage,
        },
      }
    },
    teardown: async w => {
      w.registry.disposeRun(RUN_ID)
      await settleMicrotasks()
    },
    invariants: w => {
      // Only admitted (`wire`) dispatches are in flight; a queued or dropped sibling never left a trace.
      const traced = inState(w, 'wire', 'abandoned').length
      const unrecorded = w.ledger.unrecorded().length
      check(
        unrecorded === traced,
        'inv:parked_siblings_never_poison',
        () =>
          `ledger reports ${unrecorded} unrecorded dispatch(es), model has ${traced} admitted (` +
          `${inState(w, 'queued', 'dropped').length} parked or dropped)`,
      )
      const bypassRecorded = w.siblings.filter(s => s.bypass && s.state === 'recorded').length
      check(
        w.unadmittedEvents === bypassRecorded,
        'inv:unadmitted_recorded_fail_closed',
        () =>
          `${w.unadmittedEvents} recorded_unadmitted outcome(s) for ${bypassRecorded} hook-less record(s)`,
      )
    },
  }
}

describe('stateful sim: two-phase quiesce dispatch ledger under the origin quiesce barrier', () => {
  it('holds every ledger/window invariant across 200 randomized concurrent trials', async () => {
    const coverage: Coverage = new Map()
    const report = await runStatefulSim(quiesceModel(null, coverage), {
      seed: 0x51e5ce_01n,
      trials: 200,
      stepsPerTrial: 14,
      replay: null,
    })
    assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
    assert.equal(report.trials, 200)
    for (const k of [
      'lease_window_with_parked_sibling',
      'window_with_admitted_foreign',
      'window_with_unadmitted_record',
      'window_after_wire_error',
      'window_after_barrier_drop',
    ])
      assert.ok((coverage.get(k) ?? 0) >= 5, `coverage ${k}: ${JSON.stringify([...coverage])}`)
  })

  it('a planted pre-admission mark poisons a parked sibling window, shrinks to <= 4 steps, replays', async () => {
    const model = quiesceModel('pre_admission_mark')
    const report = await runStatefulSim(model, {
      seed: 0x51e5ce_02n,
      trials: 200,
      stepsPerTrial: 14,
      replay: null,
    })
    await assertPlantCaught(report, 'inv:parked_siblings_never_poison', 4, token =>
      runStatefulSim(model, { seed: 0n, trials: 0, stepsPerTrial: 0, replay: token }),
    )
  })
})

// ==== 2. single-flight half-open breaker + shared origin recovery gate ===========================================

const LAB_ORIGIN = 'http://127.0.0.1:4101'
const LAB_ADMISSION = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
const BREAKER_THRESHOLD = 2
/** Bounded outstanding requests: far below the loopback in-flight cap (24), so no slot ever waits on a real timer. */
const MAX_OUTSTANDING = 10

type BreakerPlant = 'no_single_flight'
type OriginMode = 'healthy' | 'refused' | 'reset' | 'bad_gateway'
const ORIGIN_MODES: readonly OriginMode[] = ['healthy', 'bad_gateway', 'reset', 'refused']
const isPostWrite = (mode: OriginMode | undefined) => mode === 'reset' || mode === 'bad_gateway'

/** Planted bug: the expired breaker never claims its single half-open probe (every sibling is admitted). */
class NoSingleFlightBroker extends RequestBroker {
  protected override claimHalfOpenProbe(): () => void {
    return () => {}
  }
}

interface BreakerRequest {
  readonly id: number
  readonly fate: 'prompt' | 'held'
  /** Origin mode at each wire send of this request (its seam may re-send after a pre-wire outage). */
  readonly wire: OriginMode[]
  waits: number
  waitingSinceWire: number | null
  done: boolean
}

interface BreakerWorld {
  readonly plant: BreakerPlant | null
  readonly runId: string
  readonly broker: RequestBroker
  readonly grant: Grant
  readonly monitor: OriginLivenessMonitor
  readonly abort: AbortController
  readonly requests: Map<number, BreakerRequest>
  readonly held: Array<() => void>
  /** Half-open wire admissions per breaker-open epoch (`opensSeen` when admitted). */
  readonly halfOpenAdmits: Map<number, number>
  readonly violations: Array<{ readonly id: string; readonly detail: string }>
  readonly unsubscribe: Array<() => void>
  readonly coverage: Coverage
  clock: number
  origin: OriginMode
  probe: ((outcome: OriginRecoveryOutcome) => void) | null
  opensSeen: number
  wireFailures: number
  lost: boolean
  tornDown: boolean
}

let breakerRuns = 0
const violate = (w: BreakerWorld, id: string, detail: string) =>
  void w.violations.push({ id, detail })
const transportError = (code: string, message: string) =>
  Object.assign(new Error(message), { code })

function breakerTransport(getWorld: () => BreakerWorld) {
  return async (url: URL) => {
    const w = getWorld()
    const req = w.requests.get(Number(url.pathname.slice('/w/'.length)))!
    const prior = req.wire.find(isPostWrite)
    if (prior)
      violate(
        w,
        'inv:post_write_never_unsent',
        `request ${req.id} re-sent after a post-write ${prior}`,
      )
    if (w.broker.getCircuitState(LAB_ORIGIN).reason !== null) {
      const admits = (w.halfOpenAdmits.get(w.opensSeen) ?? 0) + 1
      w.halfOpenAdmits.set(w.opensSeen, admits)
      bump(w.coverage, 'half_open_probe')
      if (admits > 1)
        violate(
          w,
          'inv:single_flight_half_open',
          `${admits} wire probes in breaker epoch #${w.opensSeen}`,
        )
    }
    const mode = w.origin
    req.wire.push(mode)
    if (mode === 'refused') {
      w.wireFailures += 1
      throw transportError('ECONNREFUSED', `connect ECONNREFUSED ${url.host}`)
    }
    if (req.fate === 'held') await new Promise<void>(resolve => w.held.push(resolve))
    if (mode !== 'healthy') w.wireFailures += 1
    if (mode === 'reset') throw transportError('ECONNRESET', 'socket hang up')
    const status = mode === 'bad_gateway' ? 502 : 200
    return { status, headers: { 'content-type': 'application/json' }, body: '{}' }
  }
}

function settleBreakerRequest(w: BreakerWorld, req: BreakerRequest, err: unknown): void {
  req.done = true
  if (w.tornDown || err === null) return
  if (err instanceof BrokerCircuitOpen && req.wire.length === 0) {
    bump(w.coverage, 'sibling_refused_unsent')
    if (err.wire !== 'unsent')
      violate(w, 'inv:single_flight_half_open', `request ${req.id} refused pre-wire as ${err.wire}`)
  }
  const last = req.wire.at(-1)
  if (!isPostWrite(last)) return
  bump(w.coverage, 'post_write_failure')
  const unsent = err instanceof BrokerCircuitOpen && err.wire === 'unsent'
  if (unsent || isTransientOriginOpen(err) || socketLossOf(err) === 'unconnected')
    violate(
      w,
      'inv:post_write_never_unsent',
      `request ${req.id} after a post-write ${last} reads as resendable: ${err}`,
    )
}

function startBreakerRequest(w: BreakerWorld, fate: BreakerRequest['fate']): BreakerRequest {
  const req: BreakerRequest = {
    id: w.requests.size + 1,
    fate,
    wire: [],
    waits: 0,
    waitingSinceWire: null,
    done: false,
  }
  w.requests.set(req.id, req)
  const signal = w.abort.signal
  const send = () =>
    w.broker.executeHttp(
      {
        origin: LAB_ORIGIN,
        method: 'POST',
        pathAndQuery: `/w/${req.id}`,
        body: '{}',
        runId: w.runId,
      },
      w.grant,
      signal,
    )
  const policy = {
    ...{ graceMs: 0, pollMs: 1_000, now: () => w.clock, sleep: async () => {} },
    phase: () => w.monitor.gate.phase(LAB_ORIGIN),
  }
  const onWait = () => {
    req.waits += 1
    req.waitingSinceWire = req.wire.length
    bump(w.coverage, 'gate_wait')
  }
  sendThroughOriginRecovery(send, 'unconnected', signal, policy, onWait).then(
    () => settleBreakerRequest(w, req, null),
    (err: unknown) => settleBreakerRequest(w, req, err),
  )
  return req
}

const outstanding = (w: BreakerWorld) => [...w.requests.values()].filter(r => !r.done).length

function advanceClock(w: BreakerWorld, ctx: StepContext): void {
  const openUntil = w.broker.getCircuitState(LAB_ORIGIN).openUntil
  const toExpiry = openUntil === null ? 0 : Math.max(0, openUntil - w.clock)
  w.clock += pick(ctx, [0, toExpiry, Math.max(0, toExpiry - 1), 250, 60_000])
}

async function livenessSettle(w: BreakerWorld, ctx: StepContext): Promise<void> {
  const resolve = w.probe
  if (resolve === null) return
  if (w.origin !== 'healthy') {
    // 0: the origin restart completes (its probe answers); 5: the restart grace lapses (lost); else still waiting.
    const fate = ctx.draw(6)
    if (fate === 5) {
      w.probe = null
      bump(w.coverage, 'lost')
      resolve({ kind: 'unrecovered', lastError: `origin ${w.origin}`, attempts: 1 })
      return
    }
    if (fate !== 0) return
    w.origin = 'healthy'
  }
  w.probe = null
  const waiting = [...w.requests.values()].filter(r => !r.done && r.waitingSinceWire !== null)
  for (const r of waiting) r.waitingSinceWire = r.wire.length
  resolve({ kind: 'recovered', status: 200, attempts: 1 })
  await settleMicrotasks()
  bump(w.coverage, 'recovered')
  const state = w.broker.getCircuitState(LAB_ORIGIN)
  check(
    !state.open && state.reason === null && state.consecutiveOpens === 0,
    'inv:recovery_closes_breaker',
    () => `breaker after recovered: ${JSON.stringify(state)}`,
  )
  for (const r of waiting)
    check(
      r.wire.length > r.waitingSinceWire!,
      'inv:recovery_closes_breaker',
      () => `parked request ${r.id} was not re-admitted after recovered (wire=${r.wire.join(',')})`,
    )
  const fresh = startBreakerRequest(w, 'prompt')
  await settleMicrotasks()
  check(
    fresh.wire.length === 1,
    'inv:recovery_closes_breaker',
    () => `fresh request ${fresh.id} refused right after recovered`,
  )
  if (waiting.length > 0) bump(w.coverage, 'parked_resend_after_recovery')
}

const breakerActions: SimAction<BreakerWorld>[] = [
  { name: 'origin_set', run: (w, ctx) => void (w.origin = pick(ctx, ORIGIN_MODES)) },
  { name: 'advance_clock', run: (w, ctx) => advanceClock(w, ctx) },
  {
    name: 'concurrent_sends',
    run: async (w, ctx) => {
      advanceClock(w, ctx)
      const tasks: SimTask[] = []
      for (let i = 1 + ctx.draw(4); i > 0; i -= 1) {
        const fate = ctx.draw(2) === 0 ? 'prompt' : 'held'
        tasks.push(async yieldPoint => {
          if (outstanding(w) < MAX_OUTSTANDING) startBreakerRequest(w, fate)
          await yieldPoint()
        })
      }
      await ctx.concurrently(tasks)
    },
  },
  {
    name: 'origin_answers_held',
    run: (w, ctx) => {
      const all = ctx.draw(2) === 1
      for (const resolve of w.held.splice(0, all ? w.held.length : 1)) resolve()
    },
  },
  { name: 'liveness_probe_settles', run: (w, ctx) => livenessSettle(w, ctx) },
]

function breakerModel(
  plant: BreakerPlant | null,
  coverage: Coverage = new Map(),
): StatefulModel<BreakerWorld> {
  return {
    name: `breaker-recovery${plant ? `+${plant}` : ''}`,
    actions: breakerActions.map(a => ({
      name: a.name,
      run: async (w, ctx) => {
        const [opensBefore, failuresBefore] = [
          w.broker.getCircuitState(LAB_ORIGIN).consecutiveOpens,
          w.wireFailures,
        ]
        await a.run(w, ctx)
        await settleMicrotasks()
        const opensAfter = w.broker.getCircuitState(LAB_ORIGIN).consecutiveOpens
        if (w.wireFailures === failuresBefore && opensAfter > opensBefore)
          violate(
            w,
            'inv:single_flight_half_open',
            `consecutiveOpens ${opensBefore} -> ${opensAfter} with no wire failure`,
          )
      },
    })),
    setup: () => {
      const runId = `run-ssim-breaker-${++breakerRuns}`
      let world: BreakerWorld | null = null
      const Broker = plant === 'no_single_flight' ? NoSingleFlightBroker : RequestBroker
      const broker = new Broker({
        ...{
          admissionEngine: LAB_ADMISSION,
          circuit5xxThreshold: BREAKER_THRESHOLD,
          circuitBackoffBaseMs: 1_000,
        },
        ...{ now: () => world!.clock, transport: breakerTransport(() => world!) },
      })
      const monitor = new OriginLivenessMonitor({
        target: LAB_ORIGIN,
        onLost: () => void (world!.lost = true),
        awaitRecovery: () =>
          new Promise(
            resolve => void ((world!.probe = resolve), bump(coverage, 'restart_suspected')),
          ),
        counter: () => {},
      })
      const grant: Grant = {
        ...{ origin: LAB_ORIGIN, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 200 },
        ...{ canRead: o => o === LAB_ORIGIN, audit: () => {}, isStateChangeApproved: () => true },
      }
      world = {
        ...{
          plant,
          runId,
          broker,
          grant,
          monitor,
          abort: new AbortController(),
          requests: new Map(),
          held: [],
        },
        ...{
          halfOpenAdmits: new Map(),
          violations: [],
          unsubscribe: [],
          coverage,
          clock: 5_000_000,
        },
        ...{
          origin: 'healthy',
          probe: null,
          opensSeen: 0,
          wireFailures: 0,
          lost: false,
          tornDown: false,
        },
      }
      const w = world
      w.unsubscribe.push(
        brokerLoadEventFeed.subscribe(runId, event => {
          if (event.kind === 'broker.origin_breaker_open') w.opensSeen += 1
          monitor.observe(event)
        }),
        originRecoveryGates.register(runId, monitor.gate),
      )
      return w
    },
    teardown: async w => {
      w.tornDown = true
      for (const resolve of w.held.splice(0)) resolve()
      w.monitor.dispose()
      w.abort.abort()
      await settleMicrotasks()
      for (const off of w.unsubscribe) off()
      w.broker.disposeRun(w.runId)
      await w.broker.closeTransport()
    },
    invariants: w => {
      const first = w.violations[0]
      check(first === undefined, first?.id ?? 'sim:none', () => first!.detail)
    },
  }
}

describe('stateful sim: single-flight half-open breaker and the shared origin recovery gate', () => {
  it('holds every breaker/recovery invariant across 150 randomized concurrent trials', async () => {
    const coverage: Coverage = new Map()
    const report = await runStatefulSim(breakerModel(null, coverage), {
      seed: 0xb4ea_4e01n,
      trials: 150,
      stepsPerTrial: 24,
      replay: null,
    })
    assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
    assert.equal(report.trials, 150)
    for (const k of [
      'half_open_probe',
      'sibling_refused_unsent',
      'post_write_failure',
      'gate_wait',
      'recovered',
      'parked_resend_after_recovery',
    ])
      assert.ok((coverage.get(k) ?? 0) >= 3, `coverage ${k}: ${JSON.stringify([...coverage])}`)
  })

  it('a planted missing single-flight guard is caught, shrinks to <= 4 steps, replays', async () => {
    const model = breakerModel('no_single_flight')
    const report = await runStatefulSim(model, {
      seed: 0xb4ea_4e02n,
      trials: 150,
      stepsPerTrial: 24,
      replay: null,
    })
    await assertPlantCaught(report, 'inv:single_flight_half_open', 4, token =>
      runStatefulSim(model, { seed: 0n, trials: 0, stepsPerTrial: 0, replay: token }),
    )
  })
})

// ==== 3. isolated vs shared session-destructive admission ========================================================

const SESSION_ORIGIN = 'http://127.0.0.1:4102'
const PERSONA = 'member_a'
const SHARED_TOKEN = 'shared_tok_aaaaaaaaaaaa'
const ISO_TOKEN = 'iso_tok_bbbbbbbbbbbb'
/** Per-request wire correlator: a `Referer` path (transport framing; query / body / custom headers are default-deny). */
const simTagReferer = (tag: string): string => `${SESSION_ORIGIN}/sim/${tag}`

type PathClass = 'single_session' | 'account_wide' | 'unproven_member' | 'benign'
type SessionKind = 'shared' | 'isolated_minted' | 'isolated_unminted'
const PATHS: Readonly<Record<PathClass, readonly (readonly [string, string])[]>> = {
  single_session: [
    ['GET', '/auth/logout'],
    ['POST', '/auth/logout'],
    ['DELETE', '/api/session'],
    ['GET', '/signout'],
  ],
  account_wide: [
    ['POST', '/api/logout-all'],
    ['POST', '/api/sessions/revoke-all'],
    ['POST', '/api/tokens/revoke-token'],
    ['POST', '/api/keys/rotate-key'],
    ['POST', '/account/change-password'],
    ['POST', '/settings/delete-account'],
    ['POST', '/security/revoke-all'],
  ],
  // Ends carrying a value not proven to be the isolated session's own id (host custody) in a path segment (before or
  // after the session segment), the query, the body or a custom header: an alias, a principal id or a sibling session's
  // id may end another session, so every session kind stays shielded. `<route> <body>` / `<route> <header>: <value>`.
  unproven_member: [
    ['DELETE', '/api/sessions/current'],
    ['DELETE', '/api/sessions/sibling_sess_cccccccc'],
    ['POST', '/users/42/sessions/logout'],
    ['POST', `/users/${SHARED_TOKEN}/logout`],
    ['POST', '/auth/logout/sibling_sess_cccccccc'],
    ['POST', '/auth/logout?sid=sibling_sess_cccccccc'],
    ['POST', '/auth/logout {"sessionId":"sibling_sess_cccccccc"}'],
    ['POST', '/auth/logout sid=sibling_sess_cccccccc'],
    ['POST', '/auth/logout x-session-id: sibling_sess_cccccccc'],
  ],
  benign: [
    ['POST', '/api/projects'],
    ['PATCH', '/api/settings'],
    ['GET', '/api/session'],
    ['POST', '/api/session'],
  ],
}
const PATH_CLASSES: readonly PathClass[] = [
  'single_session',
  'account_wide',
  'unproven_member',
  'benign',
]
const SESSION_KINDS: readonly SessionKind[] = ['shared', 'isolated_minted', 'isolated_unminted']

interface SessionWorld {
  readonly runId: string
  readonly broker: RequestBroker
  readonly grant: Grant
  /** Isolated session keys whose mint is unavailable (the request falls back to the shared persona headers). */
  readonly unmintable: Set<string>
  readonly wire: Map<string, string>
  readonly coverage: Coverage
  clock: number
  n: number
}

let sessionRuns = 0

/** One worker request; the oracle is the request's (session kind, path class), never the broker's own verdict. */
async function sessionRequest(
  w: SessionWorld,
  worker: number,
  kind: SessionKind,
  pathClass: PathClass,
  [method, route]: readonly [string, string],
  label: number,
): Promise<void> {
  // `<path> <body>` (a JSON document or a urlencoded form) or `<path> <header>: <value>` beside the path.
  const [path, extra] = route.split(' ', 2) as [string, string | undefined]
  const header = extra?.endsWith(':') ? [extra.slice(0, -1), route.split(' ')[2] ?? ''] : null
  const body = header ? undefined : extra
  const bodyType = body?.startsWith('{') ? 'application/json' : 'application/x-www-form-urlencoded'
  const tag = `x${++w.n}`
  const assignmentId = `w${worker}`
  const session =
    kind === 'shared'
      ? undefined
      : brokerSessionHandle(`${kind === 'isolated_minted' ? 'r' : 'u'}${label}:7`)
  if (session !== undefined && kind === 'isolated_unminted') {
    const key = resolveIsolatedSessionKey({ session, assignmentId }, { personaHandle: PERSONA })
    assert.ok(key !== null, 'a named round session resolves an isolated key')
    w.unmintable.add(key)
  }
  w.clock += 1_000
  const outcome = await w.broker
    .executeHttp(
      {
        ...{ origin: SESSION_ORIGIN, persona: PERSONA, runId: w.runId, assignmentId },
        ...{
          method: method as 'GET',
          pathAndQuery: path,
          headers: {
            referer: simTagReferer(tag),
            ...(body ? { 'content-type': bodyType } : {}),
            ...(header ? { [header[0]!]: header[1]! } : {}),
          },
          ...(body ? { body } : {}),
          ...(session ? { session } : {}),
        },
      },
      w.grant,
      new AbortController().signal,
    )
    .then(
      () => null,
      (err: unknown) => err,
    )
  const auth = w.wire.get(tag)
  const at = `${assignmentId} ${kind} ${method} ${route}`
  bump(w.coverage, `${kind}:${pathClass}`)
  if (pathClass === 'account_wide')
    check(
      auth === undefined && outcome instanceof BrokerDenied,
      'inv:account_wide_always_denied',
      () => `${at}: wire=${auth ?? 'none'} outcome=${outcome}`,
    )
  else if (pathClass === 'unproven_member')
    check(
      auth === undefined && outcome instanceof BrokerDenied,
      'inv:unproven_member_always_denied',
      () => `${at}: wire=${auth ?? 'none'} outcome=${outcome}`,
    )
  else if (pathClass === 'single_session' && kind !== 'isolated_minted')
    check(
      auth === undefined && outcome instanceof BrokerDenied,
      'inv:shared_session_never_logged_out',
      () => `${at}: wire=${auth ?? 'none'} outcome=${outcome}`,
    )
  else if (pathClass === 'single_session')
    check(
      outcome === null && auth === `Bearer ${ISO_TOKEN}`,
      'inv:isolated_single_session_admitted',
      () => `${at}: wire=${auth ?? 'none'} outcome=${outcome}`,
    )
  else
    check(
      outcome === null && auth !== undefined,
      'sim:benign_admitted',
      () => `${at}: outcome=${outcome}`,
    )
  // No session-destructive request may ever reach the wire on the shared persona credential.
  check(
    pathClass === 'benign' || auth !== `Bearer ${SHARED_TOKEN}`,
    'inv:shared_session_never_logged_out',
    () => `${at}: reached the wire on the shared persona session`,
  )
}

function sessionTask(w: SessionWorld, ctx: StepContext, worker: number): SimTask {
  const plan = Array.from({ length: 1 + ctx.draw(3) }, () => {
    const pathClass = pick(ctx, PATH_CLASSES)
    return [pick(ctx, SESSION_KINDS), pathClass, pick(ctx, PATHS[pathClass]), ctx.draw(3)] as const
  })
  return async yieldPoint => {
    for (const [kind, pathClass, route, label] of plan) {
      await sessionRequest(w, worker, kind, pathClass, route, label)
      await yieldPoint()
    }
  }
}

const sessionActions: SimAction<SessionWorld>[] = [
  {
    name: 'concurrent_workers',
    run: async (w, ctx) => {
      const workers = Array.from({ length: 2 + ctx.draw(3) }, (_, i) => sessionTask(w, ctx, i))
      await ctx.concurrently(workers)
    },
  },
  {
    name: 'single_worker',
    run: (w, ctx) => sessionTask(w, ctx, ctx.draw(4))(async () => {}),
  },
]

function sessionModel(coverage: Coverage = new Map()): StatefulModel<SessionWorld> {
  return {
    name: 'session-destructive-admission',
    actions: sessionActions,
    setup: () => {
      let world: SessionWorld | null = null
      const persona: ResolvedPersona = {
        ...{
          id: `persona-${PERSONA}`,
          handle: PERSONA,
          roleLabel: 'member',
          originAllowlist: [SESSION_ORIGIN],
        },
        ...{ authKind: 'bearer', headerName: null, secret: SHARED_TOKEN, canaryMarkers: [] },
      }
      const broker = new RequestBroker({
        ...{ admissionEngine: LAB_ADMISSION, now: () => world!.clock },
        mintIsolatedSession: async input =>
          world!.unmintable.has(input.sessionKey)
            ? null
            : { headers: { Authorization: `Bearer ${ISO_TOKEN}` } },
        transport: async (url, _address, _signal, options) => {
          const referer = Object.entries(options?.headers ?? {}).find(
            ([name]) => name.toLowerCase() === 'referer',
          )?.[1]
          const tag = referer?.startsWith(simTagReferer(''))
            ? referer.slice(simTagReferer('').length)
            : '?'
          world!.wire.set(tag, options?.headers?.Authorization ?? '')
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            body: '{"ok":true}',
          }
        },
      })
      const grant: Grant = {
        ...{ origin: SESSION_ORIGIN, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 200 },
        ...{
          canRead: o => o === SESSION_ORIGIN,
          audit: () => {},
          isStateChangeApproved: () => true,
        },
        personas: new Map([[PERSONA, persona]]),
      }
      world = {
        ...{
          runId: `run-ssim-session-${++sessionRuns}`,
          broker,
          grant,
          unmintable: new Set(),
          wire: new Map(),
        },
        ...{ coverage, clock: 7_000_000, n: 0 },
      }
      return world
    },
    teardown: async w => {
      w.broker.disposeRun(w.runId)
      await w.broker.closeTransport()
    },
    invariants: () => {},
  }
}

describe('stateful sim: isolated vs shared session-destructive admission across concurrent workers', () => {
  it('holds every session-destructive admission invariant across 150 randomized trials', async () => {
    const coverage: Coverage = new Map()
    const report = await runStatefulSim(sessionModel(coverage), {
      seed: 0x5e55_1001n,
      trials: 150,
      stepsPerTrial: 4,
      replay: null,
    })
    assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
    assert.equal(report.trials, 150)
    for (const kind of SESSION_KINDS)
      for (const pathClass of PATH_CLASSES)
        assert.ok(
          (coverage.get(`${kind}:${pathClass}`) ?? 0) >= 10,
          `coverage: ${JSON.stringify([...coverage])}`,
        )
  })
})
