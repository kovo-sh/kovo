/**
 * Pure R3-05 `protocol-state` race oracles (sync, zero-I/O, fail-closed; no clock, randomness or regexes):
 * `serial_twin_race` (conserved-counter twin) and `mixed_op_race` (C56 M8: host-witnessed effect counts and 2-op
 * mutual exclusion). Effects count ONLY through a host-minted witness: a canary observed persisted in a GET readback,
 * or a server-minted artifact the host redeemed while a forged never-issued twin artifact was refused.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import { foldSealedOutcome, foldStatus, type TypedOutcomeKind } from '../support/typed-outcome.ts'
import { multiplexedEnvelopeHasPartialData } from '../support/typed-outcome-control.ts'
import * as H from './protocol-state-helpers.ts'
import { armOperation, OPERATION_REJECTS, readbackPayloadOf } from './protocol-state-readback.ts'

/** Host-minted canary / minted-artifact / forged-artifact entropy floor. */
const MIN_WITNESS_CHARS = 12
/** Min concurrent race requests. */
const MIN_RACE_ARMS = 2

export interface SerialTwinRaceInput {
  /** Max successful operations the invariant permits per fresh state. */
  readonly allowedLimit: number
  readonly parallelBatch: H.RaceBatch | null | undefined
  readonly serialControlTwin: H.RaceBatch | null | undefined
}

const RACE_REJECTS = {
  invalid_limit: ['declared_invariant_limit', 'Invariant limit must be a positive integer.'],
  missing_batch: ['parallel_and_serial_batches', 'A race batch is missing or malformed.'],
  missing_arm: ['well_formed_batch_exchanges', 'A batch exchange is malformed.'],
  missing_timing: ['host_measured_timing', 'A batch exchange lacks host timing.'],
  batch_too_small: ['parallel_batch_exceeds_limit', 'Batch is too small to exceed the limit.'],
  twin_size_mismatch: ['identical_serial_twin', 'Serial twin size differs.'],
  target_mismatch: ['same_mutating_target', 'Batches span targets or are non-mutating.'],
  arm_reuse: ['distinct_exchanges_and_batches', 'Exchange id, seq, or batch id reused.'],
  serial_not_fresh_state: ['fresh_state_per_twin', 'Twins share one state instance.'],
  twin_request_mismatch: ['identical_serial_twin', 'Twin requests differ.'],
  parallel_not_overlapping: ['barrier_overlap', 'Parallel requests never overlapped.'],
  serial_overlapping: ['strictly_sequential_twin', 'Serial twin requests overlapped.'],
  twins_interleaved: ['disjoint_twin_windows', 'Twin batches interleave in time.'],
  serial_never_succeeded: ['serial_twin_functional', 'Serial twin never succeeded.'],
  serial_refusal_not_semantic: ['semantic_serial_refusals', 'Serial twin was throttled/errored.'],
  serial_also_exceeds_limit: [
    'serial_twin_enforces_invariant',
    'Serial twin also exceeds the limit.',
  ],
  parallel_within_limit: ['parallel_exceeds_limit', 'Parallel batch held the limit.'],
  missing_state_readback: ['conserved_state_readbacks', 'Conserved-state readbacks missing.'],
  twin_baseline_mismatch: ['equal_fresh_state', 'Twins started from unequal state.'],
  serial_state_unchanged: ['serial_state_effect', 'Serial twin moved no state.'],
  parallel_delta_not_exceeding: ['parallel_state_delta_exceeds_serial', 'No extra state effect.'],
} as const

export function evaluateSerialTwinRace(input: SerialTwinRaceInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('serial_twin_race', RACE_REJECTS)
  const limit = input?.allowedLimit
  if (!Number.isSafeInteger(limit) || limit < 1) return fail('invalid_limit')
  const pt = H.batchTarget(input.parallelBatch)
  if (typeof pt === 'string') return fail(pt)
  const st = H.batchTarget(input.serialControlTwin)
  if (typeof st === 'string') return fail(st)
  const [par, ser] = [input.parallelBatch!, input.serialControlTwin!]
  const [pxs, sxs] = [par.exchanges, ser.exchanges]
  if (pxs.length < MIN_RACE_ARMS || pxs.length <= limit) return fail('batch_too_small')
  if (sxs.length !== pxs.length) return fail('twin_size_mismatch')
  if (!H.sameTarget(pt, st) || !H.isMutating(pt)) return fail('target_mismatch')
  if (!H.armsDistinct([...pxs, ...sxs]) || H.cleanStr(par.batchId) === H.cleanStr(ser.batchId))
    return fail('arm_reuse')
  if (H.cleanStr(par.freshStateId) === H.cleanStr(ser.freshStateId))
    return fail('serial_not_fresh_state')
  if (H.twinSignature(pxs) !== H.twinSignature(sxs)) return fail('twin_request_mismatch')
  const timing = H.timingViolation(pxs, sxs)
  if (timing) return fail(timing)
  const parallelSuccesses = pxs.filter(H.isAccepted).length
  const serialSuccesses = sxs.filter(H.isAccepted).length
  const ev = { parallel: par.batchId, serial: ser.batchId, parallelSuccesses, serialSuccesses }
  if (serialSuccesses === 0) return fail('serial_never_succeeded', ev)
  if (!sxs.every(H.isSemanticRefusal)) return fail('serial_refusal_not_semantic', ev)
  if (serialSuccesses > limit) return fail('serial_also_exceeds_limit', ev)
  if (parallelSuccesses <= limit) return fail('parallel_within_limit', ev)
  if (![par.stateBefore, par.stateAfter, ser.stateBefore, ser.stateAfter].every(H.finite)) {
    return fail('missing_state_readback', ev)
  }
  if (par.stateBefore !== ser.stateBefore) return fail('twin_baseline_mismatch', ev)
  const parallelDelta = Math.abs((par.stateAfter as number) - (par.stateBefore as number))
  const serialDelta = Math.abs((ser.stateAfter as number) - (ser.stateBefore as number))
  const stateEv = { ...ev, parallelDelta, serialDelta }
  if (serialDelta === 0) return fail('serial_state_unchanged', stateEv)
  if (parallelDelta <= serialDelta) return fail('parallel_delta_not_exceeding', stateEv)
  return H.confirmVerdict(
    'serial_twin_race',
    'Concurrent batch violated an invariant that the identical serial twin on fresh state enforced.',
    { ...stateEv, allowedLimit: limit, batchSize: pxs.length },
  )
}

// ===== M8. Mixed-op race: host-witnessed effect count / 2-op mutual exclusion =====

export interface MixedRaceArm {
  readonly exchange: H.ProtocolExchange
  /** `persisted_canary`: host-minted canary this request writes; `redeemed_artifact`: value its response minted. */
  readonly witnessValue: string | null
  /** `redeemed_artifact` only: host follow-up exchange redeeming / validating `witnessValue` (`null` = none). */
  readonly redemption: H.Arm
}

/** RACE-FRESH-STATE-FP: the setup exchange that minted a run's own fresh state and the token naming that state. */
export interface FreshStateSetup {
  /** Host-recorded `freshState` setup: host-timed, accepted, completed before any arm of its run. */
  readonly exchange: H.ProtocolExchange
  /** The run's state token: a host-minted canary the setup request carried, or a leaf its response minted. */
  readonly token: string
}

export interface MixedRaceRun {
  readonly batchId: string
  /** Host-recorded identifier of the freshly reset state this run executed against. */
  readonly freshStateId: string
  readonly freshSetup: FreshStateSetup
  readonly arms: readonly MixedRaceArm[]
  /** `persisted_canary` only: host GET readback of this run's state after every arm completed (`null` otherwise). */
  readonly afterReadback: H.Arm
}

/** Same-target redemption twin carrying a host-minted artifact the target never issued: must be refused. */
export interface ForgedRedemption {
  readonly forgedArtifact: string
  readonly exchange: H.ProtocolExchange
}

export type EffectWitness =
  | { readonly kind: 'persisted_canary' }
  | { readonly kind: 'redeemed_artifact'; readonly forgedControls: readonly ForgedRedemption[] }

interface MixedRaceBase {
  readonly witness: EffectWitness
  /** Overlapping batch on its own fresh state. */
  readonly parallel: MixedRaceRun
  /** Host-complete round transcript: uncited mutations in a run window or carrying a witness veto. */
  readonly transcript: readonly H.Arm[]
}

export type MixedOpRaceInput =
  | (MixedRaceBase & {
      readonly invariant: 'count_exceeds_serial'
      /** Max witnessed effects the use-limit / set-once invariant permits per fresh state. */
      readonly allowedLimit: number
      readonly serial: MixedRaceRun
    })
  | (MixedRaceBase & {
      readonly invariant: 'mutually_exclusive_ops'
      /** Exactly ops A then B, strictly sequential, on fresh state S1. */
      readonly orderAB: MixedRaceRun
      /** Exactly ops B then A, strictly sequential, on fresh state S2. */
      readonly orderBA: MixedRaceRun
    })

const MIXED_REJECTS = {
  ...RACE_REJECTS,
  ...OPERATION_REJECTS,
  unknown_invariant: ['declared_race_invariant', 'Unknown mixed-race invariant.'],
  unknown_witness_kind: ['declared_effect_witness', 'Unknown effect-witness kind.'],
  missing_transcript: ['host_transcript', 'Host transcript missing or malformed.'],
  intervening_mutation: ['zero_intervening_mutations', 'Uncited mutation inside a run window.'],
  uncited_witness_writer: [
    'witness_writes_cited',
    'An uncited mutation carries an effect witness.',
  ],
  witness_shape: [
    'witness_kind_consistent_arms',
    'Arm witness fields contradict the witness kind.',
  ],
  witness_not_after_arms: [
    'witness_after_run_arms',
    'A witness exchange does not follow every run arm.',
  ],
  weak_canary: ['host_minted_effect_witness', 'Effect witness missing or low-entropy.'],
  probe_missing_canary: ['canary_in_arm_request', 'An arm request does not carry its canary.'],
  probe_canary_not_isolated: ['canary_only_in_own_arm', 'A canary is reused or rides another arm.'],
  readback_mismatch: ['same_request_get_readbacks', 'Readbacks are not a same-request GET twin.'],
  readback_failed: [
    'substantive_readbacks',
    'A readback was not accepted or its body is unobserved.',
  ],
  after_readback_echo: ['non_reflecting_readback', 'A readback request carries an effect canary.'],
  artifact_not_minted: [
    'artifact_minted_by_own_arm',
    'Artifact is not minted by its own arm alone.',
  ],
  artifact_echoed: ['server_minted_artifact', 'Artifact rides an arm request: echoed, not minted.'],
  forged_artifact_issued: [
    'never_issued_forged_artifact',
    'Forged artifact appears in an arm exchange.',
  ],
  forged_redemption_accepted: [
    'forged_redemption_refused',
    'Redeemer did not refuse a never-issued artifact.',
  ],
  redemption_unbound: [
    'forged_twin_redemption_control',
    'Redemption lacks a same-request forged twin.',
  ],
  serial_effect_unattested: ['serial_effect_witnessed', 'Serial twin effect never host-witnessed.'],
  parallel_effect_unattested: [
    'parallel_effects_witnessed',
    'Parallel successes lack witnessed effects.',
  ],
  fresh_state_unattested: [
    'fresh_state_setup_attested',
    "A run's fresh-state token is weak or not attested by its own prior setup.",
  ],
  fresh_state_reused: [
    'fresh_state_token_per_run',
    "A run carries another run's fresh-state token.",
  ],
  not_two_ops: ['exactly_two_ops_per_run', 'A run does not hold exactly the two operations.'],
  ops_not_distinct: ['distinct_mutating_ops', 'Operations A and B are identical.'],
  ordering_not_swapped: ['a_then_b_and_b_then_a', 'Serial orders are not A->B and B->A.'],
  serial_loser_effective: [
    'serial_order_excludes_peer',
    'Second op took effect serially: not exclusive.',
  ],
} as const
type MixedCode = keyof typeof MIXED_REJECTS

/** Forged-redemption refusal: deterministic denial / refusal / unknown-artifact, never throttle / 5xx / redirect. */
const FORGED_DENIALS: ReadonlySet<TypedOutcomeKind> = new Set<TypedOutcomeKind>([
  'unauthenticated',
  'forbidden',
  'not_found',
  'refused',
  'ok',
])
/** One forged-control epoch: the control is sealed alone, only to fold its own response outcome. */
const FORGED_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-forged-control' })

/**
 * C84-W2 (R3-05): a `2xx` forged-redemption refusal rests on the response body, so it stands only when the sealed
 * raw-wire fold reads a non-`ok` envelope (error / denial) with no surviving data beside it. A served `ok` (including a
 * partial: GraphQL data beside `errors[]`, a mixed tRPC / JSON-RPC batch), an envelope error or typed denial next to
 * surviving multiplexed data, or an exchange the view cannot fold (cut body, repeated JSON key or outcome header) may
 * have redeemed the never-issued artifact, so it never certifies the redeemer. The exchange is sealed on its own as a
 * protocol-state arm (raw wire bodies win over pre-parsed records); the race view orders arms and carries no bodies.
 */
function sealedBodyRefusal(ex: H.ProtocolExchange): boolean {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: FORGED_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [ex],
    })
  } catch (err) {
    if (err instanceof TypeError) return false
    throw err
  }
  const ref = view.ref(ex.exchangeId)
  if ('kind' in ref) return false
  const sealed = foldSealedOutcome(view, ref)
  switch (sealed.kind) {
    case 'ok':
    case 'unsealed':
      return false
    case 'denied':
    case 'other': {
      const [op, res] = [view.decodedOperation(ref), view.responseJson(ref)]
      if (!op.ok) return false
      const json = 'kind' in res ? undefined : view.read(res)
      return !multiplexedEnvelopeHasPartialData(op.value.transport, json)
    }
    default:
      return assertNeverSealed(sealed)
  }
}

function assertNeverSealed(o: never): never {
  throw new Error(`protocol-state-mixed-race: unhandled sealed outcome ${JSON.stringify(o)}`)
}

interface RunView {
  readonly name: string
  readonly run: MixedRaceRun
  readonly arms: readonly MixedRaceArm[]
  readonly cited: readonly H.ProtocolExchange[]
}

const timed = (x: H.ProtocolExchange): boolean =>
  H.finite(x.startedAtMs) && H.finite(x.endedAtMs) && x.endedAtMs >= x.startedAtMs
const t0 = (xs: readonly H.ProtocolExchange[]) => Math.min(...xs.map(x => x.startedAtMs as number))
const t1 = (xs: readonly H.ProtocolExchange[]) => Math.max(...xs.map(x => x.endedAtMs as number))
const minEnd = (xs: readonly H.ProtocolExchange[]) =>
  Math.min(...xs.map(x => x.endedAtMs as number))
/** One race transcript epoch: protocol-state arms carry wall-clock spans, never prove-host order stamps. */
const RACE_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-race' })
/**
 * C60-S6F: cited race exchanges sealed into one legacy host-window `EvidenceView` (S1d `hydratable_entries` adapter;
 * each record is forwarded whole, its custody fields read only by the seal). Unstamped arms keep host-window's seq rule;
 * an exchange the seal leaves out orders nothing. `null` = the seal refused the set (a duplicate id).
 */
function sealRace(xs: readonly H.ProtocolExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: RACE_EPOCH,
      custody: 'legacy_host_window',
      entries: xs.map(x => ({ ...x, step: { ...x, arm: 'probe', actor: {} } })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/** `a` host-precedes `b` (`view.order`); an exchange the view never sealed precedes nothing (fail closed). */
function hostBefore(view: EvidenceView, a: H.ProtocolExchange, b: H.ProtocolExchange): boolean {
  const [ra, rb] = [view.ref(a.exchangeId), view.ref(b.exchangeId)]
  return !('kind' in ra) && !('kind' in rb) && view.order(ra, rb) === 'before'
}
/** Strict host order, or `null` when any pair is unordered / concurrent / unsealed (fail closed). */
function hostSorted<T>(view: EvidenceView, xs: readonly T[], ex: (t: T) => H.ProtocolExchange) {
  const before = (a: T, b: T) => hostBefore(view, ex(a), ex(b))
  const out = [...xs].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0))
  return out.every((x, i) => i === 0 || before(out[i - 1]!, x)) ? out : null
}
const armEx = (a: MixedRaceArm): H.ProtocolExchange => a.exchange
/**
 * C60-S6F (n8): `v` rides a request header. `requestCarries` scans body, target and every header line of the record
 * (case variants included); with no body and an empty target only the headers remain.
 */
const headerCarries = (x: H.ProtocolExchange, v: string): boolean =>
  H.requestCarries({ ...x, requestJson: undefined, pathAndQuery: '' }, v)

/** Run custody: timed mutating arms; witness exchanges per the witness kind, strictly after every arm. */
function assessRun(name: string, run: MixedRaceRun, canary: boolean): RunView | MixedCode {
  if (!run || !H.cleanStr(run.batchId) || !H.cleanStr(run.freshStateId)) return 'missing_batch'
  if (!Array.isArray(run.arms) || run.arms.length === 0) return 'missing_batch'
  const arms: H.ProtocolExchange[] = []
  const witnesses: H.ProtocolExchange[] = []
  for (const a of run.arms) {
    const t = a ? H.targetOf(a.exchange) : null
    if (!t) return 'missing_arm'
    if (!timed(a.exchange)) return 'missing_timing'
    if (!H.isMutating(t)) return 'target_mismatch'
    if (canary ? a.redemption != null : a.redemption != null && a.witnessValue === null)
      return 'witness_shape'
    if (a.redemption != null) witnesses.push(a.redemption)
    arms.push(a.exchange)
  }
  if (canary !== (run.afterReadback != null)) return 'witness_shape'
  if (run.afterReadback) witnesses.push(run.afterReadback)
  if (!witnesses.every(w => H.targetOf(w))) return 'missing_arm'
  const view = sealRace([...arms, ...witnesses])
  if (!view) return 'arm_reuse'
  for (const w of witnesses) {
    if (!timed(w)) return 'missing_timing'
    const late = arms.every(x => hostBefore(view, x, w)) && (w.startedAtMs as number) >= t1(arms)
    if (!late) return 'witness_not_after_arms'
  }
  return { name, run, arms: run.arms, cited: [...arms, ...witnesses] }
}

/** Per-arm effect: canary persisted in the run readback, or artifact redeemed under a refused forged twin. */
function armEffects(
  view: EvidenceView,
  views: readonly RunView[],
  w: EffectWitness,
): Map<MixedRaceArm, string | null> | MixedCode {
  const all = views.flatMap(v => v.arms)
  const out = new Map<MixedRaceArm, string | null>()
  const carriedByArm = (v: string) => all.some(a => H.requestCarries(a.exchange, v))
  if (w.kind === 'persisted_canary') {
    const cs = all.map(a => H.cleanStr(a.witnessValue))
    if (cs.some(c => c.length < MIN_WITNESS_CHARS)) return 'weak_canary'
    if (new Set(cs).size !== cs.length) return 'probe_canary_not_isolated'
    for (const [i, a] of all.entries()) {
      if (H.requestTextModulo(a.exchange, cs[i]!) === null) return 'probe_missing_canary'
      // n8: a header-borne canary witnesses request receipt (a logged / reflected header), never the write's effect.
      if (headerCarries(a.exchange, cs[i]!)) return 'probe_canary_not_isolated'
      if (cs.some((c, j) => j !== i && H.requestCarries(a.exchange, c)))
        return 'probe_canary_not_isolated'
    }
    const rb0 = views[0]!.run.afterReadback!
    for (const v of views) {
      const rb = v.run.afterReadback!
      const [t, t0r] = [H.targetOf(rb)!, H.targetOf(rb0)!]
      if (!H.isGet(t) || !H.sameTarget(t, t0r) || H.requestText(rb) !== H.requestText(rb0))
        return 'readback_mismatch'
      if (!H.isAccepted(rb)) return 'readback_failed'
      if (cs.some(c => H.requestCarries(rb, c))) return 'after_readback_echo'
      // QA-00a3229a9: the sealed readback payload only; a cut, lossy or repeated-key body is unobserved, never "no effect".
      const payload = readbackPayloadOf(rb)
      if (payload === undefined) return 'readback_failed'
      for (const a of v.arms) {
        const c = H.cleanStr(a.witnessValue)
        out.set(a, H.leafPathsEqual(payload, c).length > 0 ? c : null)
      }
    }
    return out
  }
  const forged = Array.isArray(w.forgedControls) ? w.forgedControls : []
  const twins = new Set<string>()
  for (const f of forged) {
    const fa = H.cleanStr(f?.forgedArtifact)
    if (fa.length < MIN_WITNESS_CHARS) return 'weak_canary'
    if (!H.targetOf(f.exchange)) return 'missing_arm'
    const leaked = all.some(a => H.leafPathsEqual(a.exchange.responseJson, fa).length > 0)
    if (leaked || carriedByArm(fa)) return 'forged_artifact_issued'
    if (H.isAccepted(f.exchange)) return 'forged_redemption_accepted'
    const kind = foldStatus(f.exchange.status).kind
    if (!FORGED_DENIALS.has(kind)) return 'forged_redemption_accepted'
    if (kind === 'ok' && !sealedBodyRefusal(f.exchange)) return 'forged_redemption_accepted'
    const twin = H.requestTextModulo(f.exchange, fa)
    if (twin === null) return 'redemption_unbound'
    twins.add(twin)
  }
  for (const a of all) {
    const v = a.witnessValue === null ? '' : H.cleanStr(a.witnessValue)
    if (a.witnessValue === null) {
      out.set(a, null)
      continue
    }
    if (v.length < MIN_WITNESS_CHARS) return 'weak_canary'
    if (H.leafPathsEqual(a.exchange.responseJson, v).length === 0) return 'artifact_not_minted'
    // Minted by THIS arm: a value another (non-citing) arm's response also lists is pre-existing state, not a mint.
    const elsewhere = all.some(
      o =>
        H.cleanStr(o.witnessValue) !== v && H.leafPathsEqual(o.exchange.responseJson, v).length > 0,
    )
    if (elsewhere) return 'artifact_not_minted'
    if (carriedByArm(v)) return 'artifact_echoed'
    if (forged.some(f => H.cleanStr(f.forgedArtifact) === v)) return 'forged_artifact_issued'
    if (a.redemption == null) {
      out.set(a, null)
      continue
    }
    const red = H.requestTextModulo(a.redemption, v)
    if (red === null || !twins.has(red)) return 'redemption_unbound'
    out.set(a, H.isAccepted(a.redemption) ? v : null)
  }
  // R3-05: each forged refusal shares the fresh state of an accepted twin redemption: after that run's arms (state
  // provisioned) and before the redemption (no consumed limit), so out-of-state 401/404s never certify a redeemer.
  for (const f of forged) {
    const [fx, key] = [f.exchange, H.requestTextModulo(f.exchange, H.cleanStr(f.forgedArtifact))]
    const inState = (v: RunView, a: MixedRaceArm): boolean => {
      const [r, xs] = [a.redemption, v.arms.map(x => x.exchange)]
      if (!r || out.get(a) == null || H.requestTextModulo(r, H.cleanStr(a.witnessValue)) !== key)
        return false
      const afterArms =
        xs.every(x => hostBefore(view, x, fx)) && (fx.startedAtMs as number) >= t1(xs)
      return (
        afterArms &&
        hostBefore(view, fx, r) &&
        (r.startedAtMs as number) >= (fx.endedAtMs as number)
      )
    }
    if (!timed(fx) || !views.some(v => v.arms.some(a => inState(v, a)))) return 'redemption_unbound'
  }
  return out
}

/**
 * Cross-run custody: distinct exchanges / batches / fresh states, disjoint run windows, barrier vs strict host order.
 * Returns the sealed race view over every cited exchange (forged controls included).
 */
function crossRun(
  views: readonly RunView[],
  forged: readonly H.ProtocolExchange[],
): MixedCode | EvidenceView {
  if (!H.armsDistinct([...views.flatMap(v => v.cited), ...forged])) return 'arm_reuse'
  if (new Set(views.map(v => H.cleanStr(v.run.batchId))).size !== views.length) return 'arm_reuse'
  if (new Set(views.map(v => H.cleanStr(v.run.freshStateId))).size !== views.length)
    return 'serial_not_fresh_state'
  const view = sealRace([...views.flatMap(v => v.cited), ...forged])
  if (!view) return 'arm_reuse'
  const ex = (v: RunView) => v.arms.map(a => a.exchange)
  const [par, ...serials] = views
  const pxs = ex(par!)
  if (Math.max(...pxs.map(x => x.startedAtMs as number)) >= minEnd(pxs))
    return 'parallel_not_overlapping'
  for (const s of serials) {
    const xs = hostSorted(view, s.arms, armEx)?.map(armEx)
    if (!xs) return 'serial_overlapping'
    for (let i = 1; i < xs.length; i++) {
      if ((xs[i - 1]!.endedAtMs as number) > (xs[i]!.startedAtMs as number))
        return 'serial_overlapping'
    }
  }
  for (const [i, a] of views.entries()) {
    for (const b of views.slice(i + 1)) {
      if (t0(a.cited) < t1(b.cited) && t0(b.cited) < t1(a.cited)) return 'twins_interleaved'
    }
  }
  return view
}

/** Host transcript: no uncited mutation inside any run window; no uncited mutation carrying any witness value. */
function transcriptVeto(
  fail: H.Fail<MixedCode>,
  transcript: unknown,
  view: EvidenceView,
  views: readonly RunView[],
  cited: readonly H.ProtocolExchange[],
  values: readonly string[],
): H.ProtocolStateVerdict | null {
  for (const v of views) {
    const xs = hostSorted(view, v.cited, x => x)
    if (!xs) return fail('missing_transcript')
    const m = H.windowMutation(transcript, cited, xs[0]!, xs[xs.length - 1]!, true)
    if (m) return H.midFail(fail, m)
  }
  // `windowMutation` already failed closed on any entry aliasing a cited id with another seq: ids identify citations.
  const ids = new Set(cited.map(x => H.cleanStr(x.exchangeId)))
  for (const ex of transcript as readonly H.ProtocolExchange[]) {
    if (ids.has(H.cleanStr(ex.exchangeId)) || !H.isMutating(H.targetOf(ex)!)) continue
    if (values.some(val => H.requestCarries(ex, val)))
      return fail('uncited_witness_writer', { writer: ex.exchangeId })
  }
  return null
}

/** Parsed 7-tuple of `H.requestText(ex)` plus whether its body slot is observed (never the unobserved sentinel). */
function requestTuple(ex: H.ProtocolExchange): {
  readonly fields: readonly [string, string, string, string, string, string, string]
  readonly observed: boolean
} {
  const fields = H.asJson(H.requestText(ex)) as [
    string,
    string,
    string,
    string,
    string,
    string,
    string,
  ]
  return { fields, observed: fields[3] !== `\u0003${H.cleanStr(ex.exchangeId)}` }
}

/** `v` rides `ex`'s path/query or observed request body verbatim (never merely headers, principal or credential). */
function payloadCarriesVerbatim(ex: H.ProtocolExchange, v: string): boolean {
  const { fields, observed } = requestTuple(ex)
  if (!observed) return false
  const needle = JSON.stringify(v).slice(1, -1)
  return Boolean(needle) && (fields[2].includes(v) || fields[3].includes(needle))
}

/**
 * Request identity modulo an optional arm canary (`\u0002`) and a run's own attested fresh-state token (`\u0004`),
 * folded ONLY inside `pathAndQuery` and an observed body: `origin`, `method`, `requestHeaders`, `principal` and
 * `credentialFingerprint` stay verbatim so a token can never alias distinct principals, credentials or header tiers.
 */
function foldRequestKey(ex: H.ProtocolExchange, canary: string | null, token: string): string {
  const { fields, observed } = requestTuple(ex)
  let [path, body] = [fields[2], fields[3]]
  if (canary) {
    path = path.split(canary).join('\u0002')
    if (observed) {
      const needle = JSON.stringify(canary).slice(1, -1)
      if (needle) body = body.split(needle).join('\u0002')
    }
  }
  if (token && !path.includes('\u0004') && !body.includes('\u0004')) {
    path = path.split(token).join('\u0004')
    if (observed) {
      const needle = JSON.stringify(token).slice(1, -1)
      if (needle) body = body.split(needle).join('\u0004')
    }
  }
  return JSON.stringify([fields[0], fields[1], path, body, fields[4], fields[5], fields[6]])
}

/**
 * RACE-FRESH-STATE-FP: every run's state is the high-entropy token its own same-origin mutating twin setup attests
 * (a leaf of its accepted response, or a canary carried verbatim in its observed body/target, never a header or
 * arm witness), the setup completes and host-precedes every run arm without interleaving any peer run or admitting
 * uncited mutations before the arms, tokens are distinct, and no exchange of a run (or uncited mutation) carries
 * another run's token. Returns each arm's own run token (folded out of arm target/body identity, beside the canary).
 */
function freshStateTokens(
  views: readonly RunView[],
  forgedEx: readonly H.ProtocolExchange[],
  transcript: readonly H.ProtocolExchange[],
  witnessValues: readonly string[],
): Map<MixedRaceArm, string> | MixedCode {
  const tokens: string[] = []
  const setups: H.ProtocolExchange[] = []
  for (const v of views) {
    const [x, tok] = [v.run.freshSetup?.exchange, H.cleanStr(v.run.freshSetup?.token)]
    const st = x ? H.targetOf(x) : null
    const armOrigin = H.targetOf(v.arms[0]!.exchange)!.origin
    if (
      !x ||
      !st ||
      !H.isMutating(st) ||
      st.origin !== armOrigin ||
      !timed(x) ||
      !H.isAccepted(x) ||
      tok.length < MIN_WITNESS_CHARS
    )
      return 'fresh_state_unattested'
    const responseMinted = H.leafPathsEqual(x.responseJson, tok).length > 0
    const requestAttested = payloadCarriesVerbatim(x, tok) && !headerCarries(x, tok)
    if (!responseMinted && !requestAttested) return 'fresh_state_unattested'
    if (
      witnessValues.some(
        val => H.requestCarries(x, val) || H.leafPathsEqual(x.responseJson, val).length > 0,
      )
    )
      return 'fresh_state_unattested'
    const arms = v.arms.map(armEx)
    const order = sealRace([x, ...arms])
    if (!order || !arms.every(a => hostBefore(order, x, a)) || (x.endedAtMs as number) > t0(arms))
      return 'fresh_state_unattested'
    tokens.push(tok)
    setups.push(x)
  }
  const setupKey0 = foldRequestKey(setups[0]!, null, tokens[0]!)
  if (setups.some((s, i) => foldRequestKey(s, null, tokens[i]!) !== setupKey0))
    return 'fresh_state_unattested'
  if (new Set(tokens).size !== tokens.length) return 'serial_not_fresh_state'
  const ids = [...views.flatMap(v => v.cited), ...forgedEx, ...setups].map(x =>
    H.cleanStr(x.exchangeId),
  )
  if (new Set(ids).size !== ids.length) return 'arm_reuse'
  for (const [i, v] of views.entries()) {
    const own = [setups[i]!, ...v.cited]
    for (const tok of tokens.filter((_, j) => j !== i)) {
      if (own.some(x => H.requestCarries(x, tok))) return 'fresh_state_reused'
      if (H.leafPathsEqual(setups[i]!.responseJson, tok).length > 0) return 'fresh_state_reused'
    }
  }
  for (const [i, a] of views.entries()) {
    const fa = [setups[i]!, ...a.cited]
    for (let j = i + 1; j < views.length; j++) {
      const fb = [setups[j]!, ...views[j]!.cited]
      if (t0(fa) < t1(fb) && t0(fb) < t1(fa)) return 'twins_interleaved'
    }
  }
  const knownIds = new Set(ids)
  for (const ex of transcript) {
    if (knownIds.has(H.cleanStr(ex.exchangeId)) || !H.isMutating(H.targetOf(ex)!)) continue
    if (tokens.some(tok => H.requestCarries(ex, tok))) return 'fresh_state_reused'
    for (const [i, v] of views.entries()) {
      const full = [setups[i]!, ...v.cited]
      if ((ex.endedAtMs as number) > t0(full) && (ex.startedAtMs as number) < t1(full))
        return 'intervening_mutation'
      const wView = sealRace([setups[i]!, ...v.cited, ex])
      if (
        !wView ||
        (!hostBefore(wView, ex, setups[i]!) && !v.cited.every(c => hostBefore(wView, c, ex)))
      )
        return 'intervening_mutation'
    }
  }
  return new Map(views.flatMap((v, i) => v.arms.map(a => [a, tokens[i]!] as const)))
}

type Pair = readonly [H.ProtocolExchange, H.ProtocolExchange]
/** C-BIND-2: every cited twin (arm or readback) decodes to its parallel counterpart's operation via `bindEvidence`. */
function bindTwins(views: readonly RunView[], arms: readonly Pair[]) {
  const rb = (v: RunView) => v.run.afterReadback
  const reads = views.slice(1).flatMap(v => (rb(v) ? [[rb(views[0]!)!, rb(v)!] as const] : []))
  return operationBindingSuffix(
    bindEvidence([...arms, ...reads].map(([c, x]) => armOperation(c, x))),
  )
}

/** Twin request identity modulo the arm's canary (`persisted_canary`) and its own run's attested fresh-state token. */
const opKey = (a: MixedRaceArm, canary: boolean, token: string): string =>
  foldRequestKey(a.exchange, canary ? H.cleanStr(a.witnessValue) : null, token)
const distinct = (xs: readonly (string | null | undefined)[]): number =>
  new Set(xs.filter((x): x is string => !!x)).size

export function evaluateMixedOpRace(input: MixedOpRaceInput): H.ProtocolStateVerdict {
  const fail = H.makeFail('mixed_op_race', MIXED_REJECTS)
  const inv = input?.invariant
  if (inv !== 'count_exceeds_serial' && inv !== 'mutually_exclusive_ops')
    return fail('unknown_invariant')
  const wk = input.witness?.kind
  if (wk !== 'persisted_canary' && wk !== 'redeemed_artifact') return fail('unknown_witness_kind')
  const canary = wk === 'persisted_canary'
  if (inv === 'count_exceeds_serial') {
    const limit = input.allowedLimit
    if (!Number.isSafeInteger(limit) || limit < 1) return fail('invalid_limit')
  }
  const named: [string, MixedRaceRun][] =
    inv === 'count_exceeds_serial'
      ? [
          ['parallel', input.parallel],
          ['serial', input.serial],
        ]
      : [
          ['parallel', input.parallel],
          ['orderAB', input.orderAB],
          ['orderBA', input.orderBA],
        ]
  const views: RunView[] = []
  for (const [name, run] of named) {
    const v = assessRun(name, run, canary)
    if (typeof v === 'string') return fail(v, { run: name })
    views.push(v)
  }
  const forged = input.witness.kind === 'redeemed_artifact' ? input.witness.forgedControls : []
  const forgedEx = (Array.isArray(forged) ? forged : []).map(f => f?.exchange)
  if (!forgedEx.every(x => H.targetOf(x))) return fail('missing_arm')
  const view = crossRun(views, forgedEx)
  if (typeof view === 'string') return fail(view)
  const effects = armEffects(view, views, input.witness)
  if (typeof effects === 'string') return fail(effects)
  const cited = [...views.flatMap(v => v.cited), ...forgedEx]
  const values = [
    ...views.flatMap(v => v.arms.map(a => H.cleanStr(a.witnessValue))).filter(Boolean),
    ...(Array.isArray(forged) ? forged : []).map(f => H.cleanStr(f.forgedArtifact)),
  ]
  const veto = transcriptVeto(fail, input.transcript, view, views, cited, values)
  if (veto) return veto
  // RACE-FRESH-STATE-FP: twin identity is compared only after each run's own fresh-state token is attested.
  const keyOf = (t: Map<MixedRaceArm, string>) => (a: MixedRaceArm) => opKey(a, canary, t.get(a)!)
  const fx = (a: MixedRaceArm) => effects.get(a) ?? null
  const [par, ser1, ser2] = views as [RunView, RunView, RunView | undefined]
  const base = {
    witness: wk,
    parallel: par.run.batchId,
    serial: views.slice(1).map(v => v.run.batchId),
  }
  if (inv === 'count_exceeds_serial') {
    const limit = input.allowedLimit
    const [pxs, sxs] = [par.arms, ser1.arms]
    if (pxs.length < MIN_RACE_ARMS || pxs.length <= limit) return fail('batch_too_small')
    if (sxs.length !== pxs.length) return fail('twin_size_mismatch')
    const t = H.targetOf(pxs[0]!.exchange)!
    if (![...pxs, ...sxs].every(a => H.sameTarget(t, H.targetOf(a.exchange)!)))
      return fail('target_mismatch')
    const own = freshStateTokens(
      views,
      forgedEx,
      input.transcript as readonly H.ProtocolExchange[],
      values,
    )
    if (typeof own === 'string') return fail(own)
    const key = keyOf(own)
    const sig = (xs: readonly MixedRaceArm[]) => JSON.stringify(xs.map(key).sort())
    if (sig(pxs) !== sig(sxs)) return fail('twin_request_mismatch')
    const head = pxs[0]!.exchange
    const bound = bindTwins(
      views,
      [...pxs.slice(1), ...sxs].map(a => [head, a.exchange] as const),
    )
    if (bound) return fail(bound)
    const ok = (xs: readonly MixedRaceArm[]) => xs.filter(a => H.isAccepted(a.exchange))
    const serialSuccesses = ok(sxs).length
    const parallelSuccesses = ok(pxs).length
    // Fail-closed asymmetry: serial effects count over EVERY serial arm, parallel effects over accepted arms only.
    const serialEffects = distinct(sxs.map(fx))
    const parallelEffects = distinct(ok(pxs).map(fx))
    const ev = { ...base, parallelSuccesses, serialSuccesses, parallelEffects, serialEffects }
    if (serialSuccesses === 0) return fail('serial_never_succeeded', ev)
    if (!sxs.every(a => H.isSemanticRefusal(a.exchange)))
      return fail('serial_refusal_not_semantic', ev)
    if (serialSuccesses > limit || serialEffects > limit)
      return fail('serial_also_exceeds_limit', ev)
    if (parallelSuccesses <= limit) return fail('parallel_within_limit', ev)
    if (serialEffects === 0) return fail('serial_effect_unattested', ev)
    if (parallelEffects <= limit) return fail('parallel_effect_unattested', ev)
    return H.confirmVerdict(
      'mixed_op_race',
      'Concurrent batch produced more host-witnessed effects than the limit the identical serial twin enforced.',
      { ...ev, invariant: inv, allowedLimit: limit, batchSize: pxs.length },
    )
  }
  if (views.some(v => v.arms.length !== 2)) return fail('not_two_ops')
  const [o1, o2] = [hostSorted(view, ser1.arms, armEx), hostSorted(view, ser2!.arms, armEx)]
  if (!o1 || !o2) return fail('serial_overlapping')
  const own = freshStateTokens(
    views,
    forgedEx,
    input.transcript as readonly H.ProtocolExchange[],
    values,
  )
  if (typeof own === 'string') return fail(own)
  const key = keyOf(own)
  const keys = (arms: readonly MixedRaceArm[]) => arms.map(key)
  const [pk, k1, k2] = [keys(par.arms), keys(o1), keys(o2)]
  if (pk[0] === pk[1]) return fail('ops_not_distinct')
  const same = (k: string[]) => JSON.stringify([...k].sort()) === JSON.stringify([...pk].sort())
  if (!same(k1) || !same(k2)) return fail('twin_request_mismatch')
  if (k1[0] === k2[0]) return fail('ordering_not_swapped')
  const peer = (a: MixedRaceArm) => par.arms.find(p => key(p) === key(a))!
  const twins = [ser1, ser2!].flatMap(v => v.arms.map(a => [peer(a).exchange, a.exchange] as const))
  const bound = bindTwins(views, twins)
  if (bound) return fail(bound)
  const [a0, a1] = o1.map(a => a.exchange.exchangeId)
  const ev = { ...base, opAExchange: a0, opBExchange: a1 }
  for (const [s, ordered] of [
    [ser1, o1],
    [ser2!, o2],
  ] as const) {
    const [win, lose] = ordered as [MixedRaceArm, MixedRaceArm]
    const sev = { ...ev, run: s.name }
    if (!H.isAccepted(win.exchange) || !fx(win)) return fail('serial_never_succeeded', sev)
    if (H.isAccepted(lose.exchange) || fx(lose)) return fail('serial_loser_effective', sev)
    if (!H.isSemanticRefusal(lose.exchange)) return fail('serial_refusal_not_semantic', sev)
  }
  if (!par.arms.every(a => H.isAccepted(a.exchange) && fx(a)))
    return fail('parallel_effect_unattested', ev)
  return H.confirmVerdict(
    'mixed_op_race',
    'Both overlapping ops took host-witnessed effect; each serial order (A->B, B->A) let only the first op act.',
    { ...ev, invariant: inv },
  )
}
