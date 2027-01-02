/**
 * PGT-E3: the host producer of the id-addressed `oob_custody` causal request (`layer: verify`). The host assembles an
 * `OobCustodyCausalRequest` from its own custody only, and `kernel.evaluateCausalProof` settles it:
 *  - the round's complete recorded fact ledger (every arm cited by host exchange id);
 *  - the probe / control carriers' host spans (`liveExchangeWallClock` stamps on the fact log);
 *  - each carrier's `HostCanary`, whose entropy comes from the broker's own token grammar (never a claimed value);
 *  - every broker receipt on either token up to the host watch close, with the broker's peer attestation mapped to
 *    `external` only when `peerAttestationAdmits` admits it under the run's target scope (any other is `host_self`);
 *  - the window (`direct_trigger`, or a `stored_trigger` with the probe's and the control's own trigger hops).
 * P2-2B-Pre-5k2: the leaf's `boundary` is the round's sealed K4 boundary evidence (broker readback / sentinel / 3xx
 * receipts, the host-held readback secret, the 2-step readback and direct-internal twin exchange ids, the replay
 * ledger), mapped from host custody alone; the kernel derives the tier itself. P2-2B-5: this settlement is the round's
 * only OOB verdict (`settleRoundOobCausal`). Every producer miss is a named `unarmed` reason; only the kernel settles.
 */
import { tokenPattern } from '../../boundary/transport/canary-broker-callback.ts'
import { liveFactArmIdentityOf } from '../replay/kis-arm-identity.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type {
  HostCanary,
  HostExchangeSpan,
  OobBoundaryEvidence,
  OobListenerHit,
  OobListenerProtocol,
  OobTriggerShape,
} from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { FactBinaryCustody, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { CausalProofFacadeResult, OobCustodyCausalRequest } from '../../kernel/index.ts'
import {
  type OobBoundaryReceipt,
  type OobCustodyInput,
  type OobWriterPrivilege,
  mintedJarOobWriterPrivilegeOf,
  writerPrivilegeOf,
} from './oob/causal-assembly.ts'
import {
  attestOobAddressClass,
  type OobAddressClassAttestation,
} from '../../kernel/support/oob-custody-trigger.ts'
import {
  attestOobExternalBase,
  type OobExternalBaseAttestation,
} from '../../kernel/causal/adapters/oob-boundary-tier.ts'
import {
  factEndMs,
  factStartMs,
  type OobCustodySnapshot,
  type OobTargetScope,
  peerAttestationAdmits,
} from './oob/custody-snapshot.ts'
import type { KernelWitness } from '../inline/kernel-witness-relay.ts'
import { carriedMints, type OobTriggerLineage } from './oob/trigger-lineage.ts'
import type { ProveOobCallback, ProveOobMint } from './prove-host-ports.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { evaluateCausalProofWithKis, type CausalKisCore } from './prove-causal-authz-settlement.ts'
import { mintRefusedAnonymouslyIn } from './prove-auth-jar-account.ts'
import { attestedAuthHeadersOf } from './prove-prior-run-custody.ts'

const HEX_DIGIT_BITS = 4

/**
 * The broker canary a token is: a whole `tokenPattern` match is a host mint whose entropy is its random hex digest
 * (the run of hex digits after the grammar's last `-`); anything else was never minted by the broker.
 */
export function brokerCanaryOf(token: string): HostCanary {
  if (tokenPattern.exec(token)?.[0] !== token) return { kind: 'model_supplied' }
  const digest = token.slice(token.lastIndexOf('-') + 1)
  return { kind: 'host_minted', value: token, entropyBits: digest.length * HEX_DIGIT_BITS }
}

/** One carrier arm: the host canary it carries and the recorded exchange that carried it. */
export interface OobCausalCarrier {
  readonly canary: HostCanary
  /** The broker token receipts are keyed by (equal to a host-minted canary's value). */
  readonly token: string
  readonly exchangeId: string
}

/** The round's window: first order, or a stored write each arm's own trigger hop later fired. */
export type OobCausalWindow =
  | { readonly kind: 'direct_trigger' }
  | {
      readonly kind: 'stored_trigger'
      readonly probeTrigger: string
      readonly controlTrigger: string
    }

/** Everything the host recorded for one OOB round (every field host-recorded or broker-attested). */
export interface OobCausalHostRound {
  readonly runId: string
  /** Every recorded exchange of the round, in round order. */
  readonly facts: readonly Readonly<HostExchangeFact>[]
  readonly probe: OobCausalCarrier
  readonly control:
    | { readonly kind: 'sent'; readonly carrier: OobCausalCarrier }
    | { readonly kind: 'missing' }
  readonly window: OobCausalWindow
  /** Broker receipts read for both tokens at `watchUntilMs` (later receipts are outside the watch). */
  readonly callbacks: readonly ProveOobCallback[]
  readonly watchUntilMs: number
  readonly addressClass: OobAddressClassAttestation
  /** Closed attestation of the external callback base (`attestOobExternalBase`): gates a Tier A full-read. */
  readonly externalBase: OobExternalBaseAttestation
  /** The run's host-attested OOB target scope: a lab peer is external only from one of the lab's target containers. */
  readonly targetScope: OobTargetScope
  /** The round's sealed K4 boundary evidence (`external_blind`: no broker boundary receipt). */
  readonly boundary: OobBoundaryEvidence
  /** The round's monotonic host order stamps per exchange (`roundHostOrder`; unstamped = not dispatched here). */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  /**
   * P2-2B-Pre-5k6: each exchange's broker wire-auth custody plane (`wireAuthCustodyPlane`; `unprojected` names the host
   * reason and seals unattested). The recorded header plane is credential-scrubbed, so the kernel's control-twin
   * `principal` axis reads THIS plane, exactly as every other round settlement's `roundFactExchanges` does.
   */
  readonly wireAuthCustody: (exchangeId: string) => WireAuthCustodyPlane
  /**
   * The raw response bytes the broker held for an exchange whose body is no UTF-8 text (`null`: none held). The fact log
   * keeps that body's text with each other octet spelled `?`, and the kernel judges that text; a row that carries the
   * bytes is an unreadable plane, which fails the round closed. See `heldBytesOf` for the only rows that carry them.
   */
  readonly binaryCustody: (exchangeId: string) => FactBinaryCustody | null
  /** Each exchange's sender privilege, from host auth custody alone (`null`: unattested). */
  readonly writerPrivilege: (fact: Readonly<HostExchangeFact>) => OobWriterPrivilege
}

export type OobCausalUnarmedReason =
  | 'probe_unrecorded'
  | 'control_unrecorded'
  | 'trigger_unrecorded'
  | 'arm_untimed'
  | 'watch_untimed'

/** The arming of one round: a named producer miss, or the kernel request. */
export type OobCustodyCausalArming =
  | { readonly kind: 'unarmed'; readonly reason: OobCausalUnarmedReason }
  | { readonly kind: 'armed'; readonly request: OobCustodyCausalRequest }

const unarmed = (reason: OobCausalUnarmedReason): OobCustodyCausalArming => ({
  kind: 'unarmed',
  reason,
})

/**
 * The held bytes a ledger row carries. A control answered by a redirect vouches for nothing by itself: the round rests on
 * the later readback alone, so an answer sent before the probe's that no text spells must fail it closed. Any other
 * round has a control that settled on its own answer, and there an unrelated image or archive is no veto.
 */
function heldBytesOf(round: OobCausalHostRound): (exchangeId: string) => FactBinaryCustody | null {
  const { control, window: w } = round
  if (control.kind === 'missing') return () => null
  const stored = w.kind === 'stored_trigger'
  const answeredBy = stored ? w.controlTrigger : control.carrier.exchangeId
  const status = round.facts.find(f => f.exchangeId === answeredBy)?.status
  if (status !== 302 && status !== 303) return () => null
  const probeSent = round.hostOrder(stored ? w.probeTrigger : round.probe.exchangeId).sentOrder
  return id => {
    const { sentOrder } = round.hostOrder(id)
    // An unstamped exchange is not known to follow the probe: its bytes stay on the row.
    const afterProbe = sentOrder !== null && probeSent !== null && sentOrder >= probeSent
    return afterProbe ? null : round.binaryCustody(id)
  }
}

/**
 * A recorded fact as the kernel's raw ledger row (round order is the ledger `seq`). P2-2B-Pre-5k3: its causal stamps are
 * the round's monotonic host order (`sentOrder < doneOrder`, distinct even on a 0 ms loopback); its host-ms window
 * (`startedAtMs <= endedAtMs`) is the clock every leaf span and listener receipt shares. The kernel binds each leaf span
 * to both (QA-F25EF5CEB n5), so an unordered or unwindowed fact stays unstamped and binds no span.
 */
const ledgerRowOf =
  (
    round: Pick<OobCausalHostRound, 'hostOrder' | 'wireAuthCustody' | 'writerPrivilege'>,
    heldBytes: OobCausalHostRound['binaryCustody'],
  ) =>
  (f: Readonly<HostExchangeFact>, i: number): RawFactExchangeInput => ({
    exchangeId: f.exchangeId,
    seq: i + 1,
    ...round.hostOrder(f.exchangeId),
    startedAtMs: msOrNull(factStartMs(f)),
    endedAtMs: msOrNull(factEndMs(f)),
    origin: f.origin,
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    // Attested actor custody rides every carrier row (a credential-free pair is one with no actor on either side).
    actorPersona: f.actor,
    tenant: f.actorTenant,
    // The kernel's Tier B writer gate reads this slot as host-attested custody: the auth-custody stamp, or
    // for a `kovo.jar({ bearer, from })` hop that of the persona whose session minted its token.
    role: round.writerPrivilege(f),
    status: f.status,
    requestHeaders: { ...f.requestHeaders },
    // The hop's broker-attested credential header names and wire-auth custody (never the scrubbed header plane).
    attestedAuthHeaders: attestedAuthHeadersOf(f),
    wireAuthCustody: round.wireAuthCustody(f.exchangeId),
    // Arm-identity W1 R3 Part B (c60-cd586bcd7f): the broker's sealed egress identity, explicit on every row (a fact
    // the broker projected none onto reads `fact_log_unbound`, as its KIS capture does; never the pre-W1 legacy marker).
    armIdentity: liveFactArmIdentityOf(f),
    requestBody: f.rawRequestBody,
    responseHeaders: { ...f.responseHeaders },
    responseBody: f.rawResponseBody,
    responseBinary: heldBytes(f.exchangeId),
  })

const msOrNull = (ms: number): number | null => (Number.isSafeInteger(ms) ? ms : null)

/** Broker wire protocol as a listener protocol; an unknown one is non-connecting (it can only veto). */
function listenerProtocolOf(protocol: string): OobListenerProtocol {
  switch (protocol.toLowerCase()) {
    case 'http':
      return 'http'
    case 'https':
      return 'https'
    case 'tcp':
      return 'tcp'
    default:
      return 'dns'
  }
}

/**
 * P2-2B-Pre-5k6: the peer is `external` exactly when the K4 collector's one admission rule admits it
 * (`peerAttestationAdmits`). A `lab` target admits ONLY a preamble MAC-bound to this run from one of the lab's live
 * target containers; a `direct` (non-lab / staging) target has no host container attribution, so its real callback
 * with no preamble rides the run-bound broker token alone. A forged or foreign-run preamble, and any lab callback
 * outside the run's target containers (the host itself, the local broker, a sibling container), is `host_self` and
 * vetoes (`oob_self_hit`).
 */
const listenerHitOf = (c: ProveOobCallback, round: OobCausalHostRound): OobListenerHit => ({
  token: c.token,
  protocol: listenerProtocolOf(c.protocol),
  peer: peerAttestationAdmits(c.peerAttestation, round.runId, round.targetScope)
    ? 'external'
    : 'host_self',
  receivedAtMs: c.receivedAtMs,
})

/** Builds the round's `oob_custody` causal request from host custody alone (pure). */
export function buildOobCustodyCausalRequest(round: OobCausalHostRound): OobCustodyCausalArming {
  const byId = new Map(round.facts.map(f => [f.exchangeId, f]))
  const spanOf = (id: string): HostExchangeSpan | null => {
    const f = byId.get(id)
    if (f === undefined) return null
    const startedAtMs = factStartMs(f)
    const endedAtMs = factEndMs(f)
    return Number.isSafeInteger(startedAtMs) && Number.isSafeInteger(endedAtMs)
      ? { exchangeId: id, startedAtMs, endedAtMs }
      : null
  }
  if (!byId.has(round.probe.exchangeId)) return unarmed('probe_unrecorded')
  const w = round.window
  if (w.kind === 'stored_trigger' && !(byId.has(w.probeTrigger) && byId.has(w.controlTrigger)))
    return unarmed('trigger_unrecorded')
  const shapeOf = (carrierId: string, triggerId: string | null): OobTriggerShape | null => {
    const carrier = spanOf(carrierId)
    if (carrier === null) return null
    if (triggerId === null) return { kind: 'direct_trigger', trigger: carrier }
    const trigger = spanOf(triggerId)
    return trigger === null ? null : { kind: 'stored_trigger', write: carrier, trigger }
  }
  const probeArms = shapeOf(
    round.probe.exchangeId,
    w.kind === 'stored_trigger' ? w.probeTrigger : null,
  )
  if (probeArms === null) return unarmed('arm_untimed')
  let control: OobCustodyCausalRequest['callback']['control'] = { kind: 'missing' }
  let controlTwin: OobCustodyCausalRequest['controlTwin'] = { kind: 'missing' }
  if (round.control.kind === 'sent') {
    const c = round.control.carrier
    if (!byId.has(c.exchangeId)) return unarmed('control_unrecorded')
    const arms = shapeOf(c.exchangeId, w.kind === 'stored_trigger' ? w.controlTrigger : null)
    if (arms === null) return unarmed('arm_untimed')
    control = { kind: 'observed', canary: c.canary, arms }
    // The sealed benign twin cites the same control exchanges the leaf's control spans name (kernel controlTwinGate).
    controlTwin =
      w.kind === 'stored_trigger'
        ? { kind: 'stored_trigger', write: c.exchangeId, trigger: w.controlTrigger }
        : { kind: 'direct_trigger', trigger: c.exchangeId }
  }
  if (!Number.isSafeInteger(round.watchUntilMs)) return unarmed('watch_untimed')
  const tokens = new Set([
    round.probe.token,
    ...(round.control.kind === 'sent' ? [round.control.carrier.token] : []),
  ])
  const hits = round.callbacks
    .filter(c => tokens.has(c.token) && c.receivedAtMs <= round.watchUntilMs)
    .map(c => listenerHitOf(c, round))
  const request: OobCustodyCausalRequest = {
    family: 'oob_custody',
    ledger: round.facts.map(ledgerRowOf(round, heldBytesOf(round))),
    premises: [],
    probe: round.probe.exchangeId,
    window: w.kind === 'stored_trigger' ? { kind: 'stored_trigger', trigger: w.probeTrigger } : w,
    controlTwin,
    callback: {
      canary: round.probe.canary,
      arms: probeArms,
      control,
      addressClass: round.addressClass,
      externalBase: round.externalBase,
      listener: { hits, watchUntilMs: round.watchUntilMs },
      // P2-2B-Pre-5k2: sealed K4 boundary evidence; the kernel derives the tier (blind custody fails closed).
      boundary: round.boundary,
    },
  }
  return { kind: 'armed', request }
}

/**
 * Settles an armed round through `kernel.evaluateCausalProof` (the only verdict source), via the run's KIS tap
 * (`evaluateCausalProofWithKis`): every evaluation, confirmed AND rejected, persists a replayable causal capsule.
 */
export function settleOobCustodyCausal(
  core: CausalKisCore,
  arming: Extract<OobCustodyCausalArming, { readonly kind: 'armed' }>,
): CausalProofFacadeResult {
  return evaluateCausalProofWithKis(core, arming.request)
}

/** A round the producer settled on the kernel, or the named host miss that left it unarmed (no kernel verdict). */
export type OobRoundCausalSettlement =
  | {
      readonly kind: 'unarmed'
      readonly reason: OobCausalUnarmedReason | 'probe_carrier_unbound' | 'probe_custody_absent'
    }
  | {
      readonly kind: 'settled'
      readonly request: OobCustodyCausalRequest
      readonly result: CausalProofFacadeResult
    }

/** The kernel's own `oob_callback` confirmation of a round: what the round's settlement relays, with no second rule. */
export interface OobCausalConfirmation {
  readonly witness: KernelWitness
  readonly tier: OobCallbackEvidence['oobBoundaryTier']
  readonly probeExchangeId: string
  /** The exchanges the request cites by id: both carriers, both trigger hops and the probe's readbacks. */
  readonly judgedExchangeIds: ReadonlySet<string>
}
type OobCallbackEvidence = Extract<
  Extract<CausalProofFacadeResult, { readonly ok: true }>['evidence'],
  { readonly effect: 'oob_callback' }
>

/** The confirmation a settled round carries; `null` when it is unarmed, rejected or discharged another effect. */
export function oobCausalConfirmationOf(r: OobRoundCausalSettlement): OobCausalConfirmation | null {
  if (r.kind !== 'settled' || !r.result.ok || r.result.evidence.effect !== 'oob_callback')
    return null
  const { probe, window, controlTwin, callback } = r.request
  const { boundary } = callback
  const readback = boundary.kind === 'broker_custody' ? boundary.readback : null
  const judgedExchangeIds = new Set([
    ...(controlTwin.kind === 'stored_trigger' ? [controlTwin.write] : []),
    ...(controlTwin.kind === 'missing' ? [] : [controlTwin.trigger]),
    probe,
    ...(window.kind === 'stored_trigger' ? [window.trigger] : []),
    ...(readback?.kind === 'host_held_secret' ? readback.afterRead : []),
  ])
  const { oobBoundaryTier: tier } = r.result.evidence
  return { witness: r.result.verdict, tier, probeExchangeId: probe, judgedExchangeIds }
}

/** The one mint a round exchange carries, or why it binds none. */
type OobCarrierRead =
  | { readonly kind: 'bound'; readonly carrier: OobCausalCarrier }
  | { readonly kind: 'not_selected' | 'exchange_unrecorded' | 'no_mint' | 'several_mints' }

/**
 * P2-2B-5: the round's ONE authoritative OOB verdict. Maps the assembled round (its probe / inert control carriers,
 * trigger lineage and sealed boundary custody) onto the `oob_custody` causal request, with the broker receipts on both
 * carrier tokens and the watch close read from the SAME snapshot the round was assembled from, and settles it through `kernel.evaluateCausalProof` (KIS-tapped). A
 * probe exchange that carries no single live mint, or any producer miss, is a named `unarmed` reason (never a verdict).
 */
export function settleRoundOobCausal(
  round: {
    /** The snapshot `settled` was assembled from. */
    readonly custody: OobCustodySnapshot
    readonly runId: string
    readonly mints: readonly ProveOobMint[]
    readonly facts: readonly Readonly<HostExchangeFact>[]
    readonly settled: { readonly input: OobCustodyInput; readonly lineage: OobTriggerLineage }
    /** The round's 2-step `afterRead` readback exchange ids (host-recorded refs). */
    readonly readbackRefs: readonly string[]
    readonly hostOrder: OobCausalHostRound['hostOrder']
    readonly wireAuthCustody: OobCausalHostRound['wireAuthCustody']
    readonly binaryCustody: OobCausalHostRound['binaryCustody']
    /** The run's fact log: where a jar's token was minted, and whether that mint refuses an anonymous caller. */
    readonly factLog: HostFactLog
  },
  opts: {
    readonly onCounter: ((name: string, delta?: number) => void) | undefined
    readonly causalCore: CausalKisCore
  },
): OobRoundCausalSettlement {
  const { custody, facts, settled } = round
  const carrierOf = (exchangeId: string | undefined, inert: boolean): OobCarrierRead => {
    if (exchangeId === undefined) return { kind: 'not_selected' }
    const fact = facts.find(f => f.exchangeId === exchangeId)
    if (!fact) return { kind: 'exchange_unrecorded' }
    const own = round.mints.filter(m => (m.carrier === 'inert') === inert)
    const [m, ...more] = carriedMints(own, fact)
    if (!m) return { kind: 'no_mint' }
    if (more.length > 0) return { kind: 'several_mints' }
    const carrier = { canary: brokerCanaryOf(m.token), token: m.token, exchangeId }
    return { kind: 'bound', carrier }
  }
  const unarmedRound = (
    reason: Extract<OobRoundCausalSettlement, { kind: 'unarmed' }>['reason'],
  ): OobRoundCausalSettlement => {
    opts.onCounter?.(`coding_prove.oob.causal.unarmed.${reason}`)
    return { kind: 'unarmed', reason }
  }
  const probeRead = carrierOf(settled.input.probe.exchangeId, false)
  if (probeRead.kind !== 'bound') return unarmedRound('probe_carrier_unbound')
  const probe = probeRead.carrier
  const controlRead = carrierOf(settled.input.inertControl?.exchangeId, true)
  // A selected control that binds no single inert mint is still no control to the kernel, but never a silent one.
  if (controlRead.kind !== 'bound' && controlRead.kind !== 'not_selected')
    opts.onCounter?.(`coding_prove.oob.causal.control_unbound.${controlRead.kind}`)
  const control = controlRead.kind === 'bound' ? controlRead.carrier : null
  const l = settled.lineage
  const tokens = [probe.token, ...(control ? [control.token] : [])]
  // The watch closes at the snapshot's instant on the broker's receipt clock; without custody nothing was watched.
  const watched = custody.custodyOf(probe.token)
  if (watched.kind === 'absent') return unarmedRound('probe_custody_absent')
  const watchUntilMs = watched.custody.observedUntilMs
  const boundary = oobBoundaryEvidenceOf(round, probe, control)
  if (boundary.kind === 'receipt_unrecognized')
    opts.onCounter?.('coding_prove.oob.causal.boundary_receipt_unrecognized')
  const arming = buildOobCustodyCausalRequest({
    ...{ runId: round.runId, facts, probe, watchUntilMs, hostOrder: round.hostOrder },
    wireAuthCustody: round.wireAuthCustody,
    binaryCustody: round.binaryCustody,
    writerPrivilege: f =>
      writerPrivilegeOf(f) ??
      mintedJarOobWriterPrivilegeOf(f, round.factLog, mintRefusedAnonymouslyIn(round.factLog)),
    control: control ? { kind: 'sent', carrier: control } : { kind: 'missing' },
    window:
      l.kind === 'stored_trigger_bound'
        ? {
            kind: 'stored_trigger',
            probeTrigger: l.probeTrigger.exchangeId,
            controlTrigger: l.controlTrigger.exchangeId,
          }
        : { kind: 'direct_trigger' },
    callbacks: custody.callbacksOn(tokens),
    addressClass: attestOobAddressClass(custody.addressClass()),
    externalBase: attestOobExternalBase(custody.addressClass()),
    targetScope: custody.targetScope,
    // A lookalike receipt kind fails the whole boundary closed (never re-read as another tier).
    boundary: boundary.kind === 'sealed' ? boundary.evidence : { kind: 'external_blind' },
  })
  if (arming.kind === 'unarmed') return unarmedRound(arming.reason)
  const result = settleOobCustodyCausal(opts.causalCore, arming)
  opts.onCounter?.(oobCausalCounterOf(result, arming.request.callback.boundary.kind))
  return { kind: 'settled', request: arming.request, result }
}

/** The causal reason a settled round rests on: an obligation's `need` code, else the gate / leaf reason. */
export function causalOobReason(
  r: Extract<OobRoundCausalSettlement, { readonly kind: 'settled' }>,
): string {
  if (r.result.ok)
    return r.result.evidence.effect === 'oob_callback'
      ? 'confirmed'
      : `oob_causal_effect_unexpected_${r.result.evidence.effect}`
  const u = r.result.unsat
  return 'cause' in u ? u.code : u.reason
}

/**
 * The settled round's counter. A confirmed `oob_callback` discharge is labelled by the K4 boundary tier the kernel
 * derived from the sealed broker receipts (never the caller's boundary evidence kind); a reject by its code and the
 * sealed boundary evidence kind it was judged on. A confirmed discharge on any other leaf is surfaced, never relabelled.
 */
export function oobCausalCounterOf(
  result: CausalProofFacadeResult,
  boundary: OobBoundaryEvidence['kind'],
): string {
  if (!result.ok) return `coding_prove.oob.causal.rejected.${result.rejectCode}.${boundary}`
  const e = result.evidence
  return e.effect === 'oob_callback'
    ? `coding_prove.oob.causal.confirmed.${e.oobBoundaryTier}`
    : `coding_prove.oob.causal.confirmed_unexpected_effect.${e.effect}`
}

/**
 * The round's sealed K4 boundary evidence from host custody alone (the assembled round's broker receipts, host-held
 * readback secret, direct-internal twin and replay ledger). A receipt on a carrier's assembled custody token is
 * re-keyed to that carrier's broker canary, so the kernel's own-token vetoes still fire.
 */
type BrokerReceipt = Extract<
  OobBoundaryEvidence,
  { readonly kind: 'broker_custody' }
>['sentinelReceipts'][number]

/** The sealed boundary evidence, or a broker receipt whose kind the closed set does not name. */
type OobBoundaryRead =
  | { readonly kind: 'sealed'; readonly evidence: OobBoundaryEvidence }
  | { readonly kind: 'receipt_unrecognized' }

function oobBoundaryEvidenceOf(
  round: {
    readonly facts: readonly Readonly<HostExchangeFact>[]
    readonly settled: { readonly input: OobCustodyInput }
    readonly readbackRefs: readonly string[]
  },
  probe: OobCausalCarrier,
  control: OobCausalCarrier | null,
): OobBoundaryRead {
  const input = round.settled.input
  const b = input.boundary
  if (b === null || b === undefined) return { kind: 'sealed', evidence: { kind: 'external_blind' } }
  const tokenOf = (t: string): string =>
    t === input.probe.token
      ? probe.token
      : control && t === input.inertControl?.token
        ? control.token
        : t
  const receiptOf = (r: OobBoundaryReceipt): BrokerReceipt | null => {
    const kind = r.receiptKind
    return kind === 'readback_served' ||
      kind === 'internal_hit' ||
      kind === 'imds_hit' ||
      kind === 'redirect_served'
      ? { ...r, token: tokenOf(r.token), receiptKind: kind }
      : null
  }
  const sentinels = (b.imdsReceipts ?? []).map(receiptOf)
  const rb = b.readback ? receiptOf(b.readback.receipt) : undefined
  if (rb === null || sentinels.some(r => r === null)) return { kind: 'receipt_unrecognized' }
  // Every host-recorded readback ref after the probe pairs to it (`afterReadBodies` round order).
  const at = round.facts.findIndex(f => f.exchangeId === probe.exchangeId)
  const refs = new Set(round.readbackRefs)
  const afterRead = round.facts
    .slice(at + 1)
    .filter(f => at >= 0 && refs.has(f.exchangeId))
    .map(f => f.exchangeId)
  const d = b.directInternalControl
  const evidence: OobBoundaryEvidence = {
    kind: 'broker_custody',
    runId: input.runId,
    spentTokens: [...(input.consumedTokens ?? [])],
    readback:
      b.readback && rb
        ? {
            kind: 'host_held_secret',
            responseSecret: b.readback.responseSecret,
            receipt: rb,
            afterRead,
          }
        : { kind: 'none' },
    sentinelReceipts: sentinels.filter(r => r !== null),
    directInternal: d
      ? {
          kind: 'refusal_twin',
          exchangeId: d.exchangeId,
          sentinelToken: d.sentinelToken,
          observedUntilMs: d.observedUntilMs,
          listenerReceipts: d.listenerReceipts,
        }
      : { kind: 'none' },
  }
  return { kind: 'sealed', evidence }
}
