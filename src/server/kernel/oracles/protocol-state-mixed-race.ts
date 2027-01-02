/**
 * Pure R3-05 `protocol-state` race oracles (sync, zero-I/O, fail-closed; no clock, randomness or regexes):
 * `serial_twin_race` (conserved-counter twin) and `mixed_op_race` (C56 M8: host-witnessed effect counts and 2-op
 * mutual exclusion). Effects count ONLY through a host-minted witness: a canary observed persisted in a GET readback,
 * or a server-minted artifact the host redeemed while a forged never-issued twin artifact was refused. A persisted canary
 * must hold on every later answer to that readback until the state is taken over (`confirmReadbackEffect`).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { bindEvidence, operationBindingSuffix } from '../support/evidence-binding.ts'
import {
  foldRequestKey,
  freshStateTokens,
  hostBefore,
  hostSorted,
  burstOverlaps,
  MIN_WITNESS_CHARS,
  overlapArmRole,
  sealRace,
  t0,
  t1,
  timed,
  type FreshStateReadings,
  type FreshStateSetup as FreshStateSetupOf,
} from '../support/protocol-state-fresh-state.ts'
import {
  decodeReadArm,
  envelopeReadingAdmits,
  readEnvelope,
  readWriteOutcome,
  witnessedBodyAdmits,
  writeOutcomeCredits,
  type WriteOutcomeReadings,
} from '../support/protocol-state-arms-view.ts'
import { foldSealedOutcome, foldStatus, type TypedOutcomeKind } from '../support/typed-outcome.ts'
import { multiplexedEnvelopeHasPartialData } from '../../protocol/wire-outcome-control.ts'
import { extractWireLeafSet, sealedBodyText, type WireLeafExtraction } from '../wire-leaves.ts'
import {
  canaryRowIdsOf,
  confirmReadbackEffect,
  recordedFact,
  type EffectWindow,
  writesCreditedTarget,
} from '../support/write-held.ts'
import * as H from './protocol-state-helpers.ts'
import {
  armOperation,
  OPERATION_REJECTS,
  readbackPayloadOf,
  writeAccepted,
} from './protocol-state-readback.ts'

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
  // The measured state delta witnesses the extra effects, so a row an answer lists with its own `error` stays data.
  const parallelSuccesses = pxs.filter(H.witnessedAccepted).length
  // Veto polarity: a serial arm any reading may have accepted counts toward the limit; only a credited one proves it works.
  const serialSuccesses = sxs.filter(x => H.accepted(x, 'veto')).length
  const ev = { parallel: par.batchId, serial: ser.batchId, parallelSuccesses, serialSuccesses }
  if (!sxs.some(x => H.accepted(x, 'credit'))) return fail('serial_never_succeeded', ev)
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

/** RACE-FRESH-STATE-FP: the setup exchange that minted a run's own fresh state (`../support/protocol-state-fresh-state.ts`). */
export type FreshStateSetup = FreshStateSetupOf<H.ProtocolExchange>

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
export type MixedCode = keyof typeof MIXED_REJECTS

/**
 * Non-2xx forged-redemption refusal: deterministic denial / refusal / unknown-artifact, never throttle / 5xx / redirect
 * (a whole `2xx` refuses only through its sealed body: `sealedBodyRefusal`).
 */
const FORGED_DENIALS: ReadonlySet<TypedOutcomeKind> = new Set<TypedOutcomeKind>([
  'unauthenticated',
  'forbidden',
  'not_found',
  'refused',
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
  const s = soloArmView(ex)
  if (s === null) return false
  const { view, ref } = s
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
      // c60-ebbb1d7765: a JSON body that is no exact data-free refusal (a partial batch, two readings) never certifies one;
      // a non-JSON refusal envelope (XML, CSV) rests on the sealed fold.
      return (
        !multiplexedEnvelopeHasPartialData(op.value.transport, json) &&
        (json === undefined || !envelopeReadingAdmits(readEnvelope(json), 'veto'))
      )
    }
    default:
      return assertNeverSealed(sealed)
  }
}

/** One exchange sealed on its own as a protocol-state arm (`null` = unsealable: fail closed). */
function soloArmView(
  ex: H.ProtocolExchange,
): { readonly view: EvidenceView; readonly ref: AttestedExchangeRef } | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: FORGED_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [ex],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = view.ref(ex.exchangeId)
  return 'kind' in ref ? null : { view, ref }
}

type SoloArm = NonNullable<ReturnType<typeof soloArmView>>
/**
 * D6: the sealed raw-wire response JSON of one exchange (`json: undefined` = a recorded non-JSON or empty body);
 * `null` when unobserved (unsealable, cut, lossy, or a repeated JSON key). Never the host's pre-parsed `responseJson`.
 */
function responseJsonIn(s: SoloArm | null): { readonly json: unknown } | null {
  if (s === null) return null
  const raw = s.view.rawBodyText(s.ref, 'response')
  if ('kind' in raw) return raw.suffix === 'envelope_absent' ? { json: undefined } : null
  const walk = s.view.walkPayload(s.ref, 'response', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return null
  const json = s.view.responseJson(s.ref)
  return { json: 'kind' in json ? undefined : s.view.read(json) }
}
const sealedResponseJson = (ex: H.ProtocolExchange) => responseJsonIn(soloArmView(ex))

/**
 * D6 credit-side sealed acceptance: the sealed raw-wire fold is a whole `ok` (no partial multiplexed data beside an
 * error) and the sealed response JSON states no exact failure; an unsealed fold never credits. Its callers witness the
 * effect apart from this body (a canary, a minted token); {@link redemptionCredited} is the reading of one that is not.
 * D6 only narrows the record's `H.witnessedAccepted(ex)`: the host-codec record (an XML / CSV refusal envelope the raw
 * JSON decode cannot read) still vetoes, as on the `responseLists` veto side.
 */
function sealedAccepted(ex: H.ProtocolExchange): boolean {
  if (!H.witnessedAccepted(ex)) return false
  const s = soloArmView(ex)
  if (s === null) return false
  const o = foldSealedOutcome(s.view, s.ref)
  if (o.kind !== 'ok' || o.payload === 'partial') return false
  const r = responseJsonIn(s)
  return r !== null && witnessedBodyAdmits(r.json)
}

/** A redemption's own body is the only proof it took effect, so it must read clean under every reading. */
const redemptionCredited = (ex: H.ProtocolExchange): boolean =>
  sealedAccepted(ex) &&
  H.accepted(ex, 'credit') &&
  envelopeReadingAdmits(readEnvelope(sealedResponseJson(ex)?.json), 'credit')

/**
 * C-03: one arm's write outcome. A refusal is a semantic one no reading may have accepted, so a serial arm whose record
 * and sealed wire disagree is ambiguous, never a refusal that hides a serial success.
 */
const WRITE_READINGS = Object.freeze<WriteOutcomeReadings<H.ProtocolExchange>>({
  sealedAccepted,
  writeAccepted: ex => writeAccepted(ex, 'credit'),
  refused: ex => H.isSemanticRefusal(ex) && !H.accepted(ex, 'veto'),
})
const writeOutcome = (ex: H.ProtocolExchange) => readWriteOutcome(ex, WRITE_READINGS)
const sealedWriteOk = (ex: H.ProtocolExchange): boolean => writeOutcomeCredits(writeOutcome(ex))

/**
 * recall-105d5ee20e: the sealed raw response body decoded by the kernel's own wire-body dispatch (JSON, Next.js Flight,
 * SSE, XML, form, multipart) under its sealed media type; `null` = an unobservable body or a repeated / folded type.
 */
function sealedResponseLeaves(ex: H.ProtocolExchange): WireLeafExtraction | null {
  const s = soloArmView(ex)
  if (s === null) return null
  const body = sealedBodyText(s.view, s.ref, 'response')
  if (body === null) return null
  const types = s.view.wireHeaders(s.ref, 'response', 'content-type')
  if (!('kind' in types) && types.length > 1) return null
  const contentType = 'kind' in types || types.length === 0 ? '' : s.view.read(types[0]!)
  return contentType.includes(',') ? null : extractWireLeafSet({ body, contentType })
}
const leafNamed = (set: WireLeafExtraction | null, v: string): boolean =>
  set !== null && set.leaves.some(l => l.kind === 'string' && l.value === v)
/** Credit: `v` is a string leaf of a whole decoded raw-wire response (a cut / lossy / repeated-key set never credits). */
const responseMints = (ex: H.ProtocolExchange, v: string): boolean => {
  const set = sealedResponseLeaves(ex)
  return set !== null && !set.truncated && leafNamed(set, v)
}

/** D6 veto side: `v` is a response leaf on any reading (pre-parsed record, sealed JSON, decoded wire leaves). */
const responseLists = (ex: H.ProtocolExchange, v: string): boolean =>
  H.leafPathsEqual(ex.responseJson, v).length > 0 ||
  H.leafPathsEqual(sealedResponseJson(ex)?.json, v).length > 0 ||
  leafNamed(sealedResponseLeaves(ex), v)

function assertNeverSealed(o: never): never {
  throw new Error(`protocol-state-mixed-race: unhandled sealed outcome ${JSON.stringify(o)}`)
}

interface RunView {
  readonly name: string
  readonly run: MixedRaceRun
  readonly arms: readonly MixedRaceArm[]
  readonly cited: readonly H.ProtocolExchange[]
}

const armEx = (a: MixedRaceArm): H.ProtocolExchange => a.exchange
/**
 * C60-S6F (n8): `v` rides a request header. `requestCarries` scans body, target and every header line of the record
 * (case variants included); with no body and an empty target only the headers remain.
 */
const headerCarries = (x: H.ProtocolExchange, v: string): boolean => {
  const headersOnly = { ...x, requestJson: undefined, requestBody: undefined, pathAndQuery: '' }
  return H.requestCarries(headersOnly, v)
}
/** The family's readings the fresh-state custody (`../support/protocol-state-fresh-state.ts`) folds over. */
const FRESH_READINGS = Object.freeze<FreshStateReadings<H.ProtocolExchange, H.Target>>({
  cleanStr: H.cleanStr,
  targetOf: H.targetOf,
  isMutating: H.isMutating,
  writeCredited: sealedWriteOk,
  // C60-8E96 (D6): credit reads only the decoded sealed raw wire; the veto also reads the pre-parsed record.
  responseMints,
  responseLists,
  requestCarries: H.requestCarries,
  headerCarries,
  requestText: H.requestText,
})

/** The runs share one readback request and take the state it reads in turn. */
const takesState = (r: MixedRaceRun): readonly H.Arm[] => [
  r.freshSetup?.exchange,
  ...r.arms.map(armEx),
]

/**
 * c60-b6c7994e25: the round around the canary `value` that `probe` wrote and the after-readback `read` shows. Another run's
 * own accepted setup or arm ends the window: a read after it shows that run's state. Any other accepted write must provably
 * name the readback's object.
 */
function racedCanaryWindow(
  read: H.ProtocolExchange,
  views: readonly RunView[],
  transcript: readonly H.Arm[],
  { probe, value }: { readonly probe: H.ProtocolExchange; readonly value: string },
): EffectWindow<H.ProtocolExchange> {
  const runs = views.map(v => v.run)
  const cited = runs.flatMap(r => [r.afterReadback, ...takesState(r)])
  const byId = new Map<string, H.ProtocolExchange>()
  for (const x of [read, ...cited, ...transcript])
    if (x && H.targetOf(x) && !byId.has(x.exchangeId)) byId.set(x.exchangeId, x)
  const others = runs.filter(r => r.afterReadback !== read)
  const resets = new Set(others.flatMap(takesState).map(x => x?.exchangeId))
  /** `null`: the exchange has no one reading, so it explains nothing. */
  const factOf = (x: H.ProtocolExchange) => {
    const answer = sealedResponseJson(x)
    return answer && recordedFact({ ...x, ...answer })
  }
  const [sent, shown] = [factOf(probe), factOf(read)]
  const rows = shown ? canaryRowIdsOf(shown, value, null) : null
  const leakedRowId = rows?.length === 1 ? rows[0]! : null
  const target = sent &&
    shown && { probe: sent, before: null, readback: shown, targetId: null, leakedRowId }
  /** One persona's request, apart from its headers and credential: it may read again on another session. */
  const requestOf = (x: H.ProtocolExchange) =>
    H.requestText({ ...x, requestHeaders: {}, credentialFingerprint: '' })
  return {
    round: [...byId.values()],
    precedes: H.spanPrecedes,
    mayReread: x => requestOf(x) === requestOf(read),
    readable: x => sealedAccepted(x) && readbackPayloadOf(x) !== undefined,
    explains: w => {
      if (resets.has(w.exchangeId)) return sealedWriteOk(w)
      const fact = factOf(w)
      return target !== null && fact !== null && writesCreditedTarget(fact, target)
    },
  }
}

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

/** Veto polarity: neither the record nor the sealed wire proves the redemption was refused. */
const mayHaveRedeemed = (ex: H.ProtocolExchange): boolean =>
  H.accepted(ex, 'veto') && !sealedBodyRefusal(ex)

/** Per-arm effect: canary persisted in the run readback, or artifact redeemed under a refused forged twin. */
function armEffects(
  view: EvidenceView,
  views: readonly RunView[],
  { witness: w, transcript }: MixedOpRaceInput,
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
    const round = Array.isArray(transcript) ? transcript : []
    for (const [i, v] of views.entries()) {
      const rb = v.run.afterReadback!
      const [t, t0r] = [H.targetOf(rb)!, H.targetOf(rb0)!]
      // C-04: a decoded GraphQL / tRPC query reads like a GET; a REST `POST` or a mutation is no readback.
      const read = decodeReadArm(rb, H.isGet(t), readbackPayloadOf).kind !== 'not_a_read'
      if (!read || !H.sameTarget(t, t0r) || H.requestText(rb) !== H.requestText(rb0))
        return 'readback_mismatch'
      if (!sealedAccepted(rb)) return 'readback_failed'
      if (cs.some(c => H.requestCarries(rb, c))) return 'after_readback_echo'
      // QA-00a3229a9: the sealed readback payload only; a cut, lossy or repeated-key body is unobserved, never "no effect".
      const payload = readbackPayloadOf(rb)
      if (payload === undefined) return 'readback_failed'
      for (const a of v.arms) {
        const c = H.cleanStr(a.witnessValue)
        const written = { probe: a.exchange, value: c }
        const held = confirmReadbackEffect({
          read: rb,
          shows: x => H.leafPathsEqual(readbackPayloadOf(x), c).length > 0,
          window: racedCanaryWindow(rb, views, round, written),
        })
        // A serial effect also vetoes, so one that was dropped is never read as "no effect".
        if (held === null && i > 0 && H.leafPathsEqual(payload, c).length > 0)
          return 'serial_effect_unattested'
        out.set(a, held && c)
      }
    }
    return out
  }
  const serial = new Set(views.slice(1).flatMap(v => v.arms))
  const forged = Array.isArray(w.forgedControls) ? w.forgedControls : []
  const twins = new Set<string>()
  for (const f of forged) {
    const fa = H.cleanStr(f?.forgedArtifact)
    if (fa.length < MIN_WITNESS_CHARS) return 'weak_canary'
    if (!H.targetOf(f.exchange)) return 'missing_arm'
    const leaked = all.some(a => responseLists(a.exchange, fa))
    if (leaked || carriedByArm(fa)) return 'forged_artifact_issued'
    // Veto polarity: a per-item `207` (c60-7ae2b573b2), partial data or a two-reading body may have redeemed the artifact.
    if (H.accepted(f.exchange, 'veto')) return 'forged_redemption_accepted'
    const refused =
      H.okReading(f.exchange.status) === 'whole_ok'
        ? sealedBodyRefusal(f.exchange)
        : FORGED_DENIALS.has(foldStatus(f.exchange.status).kind)
    if (!refused) return 'forged_redemption_accepted'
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
    // D6: the mint is credited only from the sealed raw-wire response, never the pre-parsed record.
    const minted = sealedResponseJson(a.exchange)
    if (minted === null || H.leafPathsEqual(minted.json, v).length === 0)
      return 'artifact_not_minted'
    // Minted by THIS arm: a value another (non-citing) arm's response also lists is pre-existing state, not a mint.
    const elsewhere = all.some(
      o => H.cleanStr(o.witnessValue) !== v && responseLists(o.exchange, v),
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
    const redeemed = redemptionCredited(a.redemption)
    // A serial effect also vetoes: a serial redemption any reading may have accepted is never read as "no effect".
    if (!redeemed && serial.has(a) && mayHaveRedeemed(a.redemption))
      return 'serial_effect_unattested'
    out.set(a, redeemed ? v : null)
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
 * Cross-run custody: distinct exchanges / batches / fresh states, disjoint run windows, strict serial host order (the
 * parallel run's overlap needs the witnessed effects: `parallelOverlaps`).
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
  for (const s of views.slice(1)) {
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

/** C-08: the parallel run's arms share one instant, an explicitly denied arm without a witnessed effect exempt. */
const parallelOverlaps = (par: RunView, fx: (a: MixedRaceArm) => string | null): boolean =>
  burstOverlaps(
    par.arms.map(a => ({
      start: a.exchange.startedAtMs as number,
      end: a.exchange.endedAtMs as number,
      role: overlapArmRole(H.isExplicitDenial(a.exchange), fx(a)),
    })),
  )

/** Host transcript: no uncited mutation inside any run window; no uncited exchange carrying any witness value. */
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
  // Trap A4: any method counts (a `GET /redeem?code=` redeems), so a non-mutating uncited writer is never skipped.
  for (const ex of transcript as readonly H.ProtocolExchange[]) {
    if (ids.has(H.cleanStr(ex.exchangeId))) continue
    if (values.some(val => H.requestCarries(ex, val)))
      return fail('uncited_witness_writer', { writer: ex.exchangeId })
  }
  return null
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
  foldRequestKey(a.exchange, canary ? H.cleanStr(a.witnessValue) : null, token, FRESH_READINGS)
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
  const effects = armEffects(view, views, input)
  if (typeof effects === 'string') return fail(effects)
  const fx = (a: MixedRaceArm) => effects.get(a) ?? null
  if (!parallelOverlaps(views[0]!, fx)) return fail('parallel_not_overlapping')
  const cited = [...views.flatMap(v => v.cited), ...forgedEx]
  const values = [
    ...views.flatMap(v => v.arms.map(a => H.cleanStr(a.witnessValue))).filter(Boolean),
    ...(Array.isArray(forged) ? forged : []).map(f => H.cleanStr(f.forgedArtifact)),
  ]
  const veto = transcriptVeto(fail, input.transcript, view, views, cited, values)
  if (veto) return veto
  // RACE-FRESH-STATE-FP: twin identity is compared only after each run's own fresh-state token is attested.
  const keyOf = (t: Map<MixedRaceArm, string>) => (a: MixedRaceArm) => opKey(a, canary, t.get(a)!)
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
    // K11: one target per run. Across runs the twins bind below: the token-folded request signature, then `bindTwins`
    // (decoded operation via `bindEvidence`: transport, method, path template and origin).
    const runTarget = (xs: readonly MixedRaceArm[]) => {
      const t = H.targetOf(xs[0]!.exchange)!
      return xs.every(a => H.sameTarget(t, H.targetOf(a.exchange)!))
    }
    if (!runTarget(pxs) || !runTarget(sxs)) return fail('target_mismatch')
    const own = freshStateTokens(
      views,
      forgedEx,
      input.transcript as readonly H.ProtocolExchange[],
      values,
      FRESH_READINGS,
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
    const ok = (xs: readonly MixedRaceArm[]) => xs.filter(a => sealedWriteOk(a.exchange))
    const serialSuccesses = ok(sxs).length
    const parallelSuccesses = ok(pxs).length
    // Fail-closed asymmetry: serial effects count over EVERY serial arm, parallel effects over accepted arms only.
    const serialEffects = distinct(sxs.map(fx))
    const parallelEffects = distinct(ok(pxs).map(fx))
    const ev = { ...base, parallelSuccesses, serialSuccesses, parallelEffects, serialEffects }
    if (serialSuccesses === 0) return fail('serial_never_succeeded', ev)
    if (sxs.some(a => writeOutcome(a.exchange).kind === 'ambiguous_or_other'))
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
    FRESH_READINGS,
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
    if (!sealedWriteOk(win.exchange) || !fx(win)) return fail('serial_never_succeeded', sev)
    // Veto polarity: a loser any reading may have accepted (a `207`, partial data, a PRG bounce) was not excluded.
    if (H.accepted(lose.exchange, 'veto') || writeAccepted(lose.exchange, 'veto') || fx(lose))
      return fail('serial_loser_effective', sev)
    if (!H.isSemanticRefusal(lose.exchange)) return fail('serial_refusal_not_semantic', sev)
  }
  if (!par.arms.every(a => sealedWriteOk(a.exchange) && fx(a)))
    return fail('parallel_effect_unattested', ev)
  return H.confirmVerdict(
    'mixed_op_race',
    'Both overlapping ops took host-witnessed effect; each serial order (A->B, B->A) let only the first op act.',
    { ...ev, invariant: inv },
  )
}
