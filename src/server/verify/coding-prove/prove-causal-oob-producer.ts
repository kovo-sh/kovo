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
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type {
  HostCanary,
  HostExchangeSpan,
  OobBoundaryEvidence,
  OobListenerHit,
  OobListenerProtocol,
  OobTriggerShape,
} from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { CausalProofFacadeResult, OobCustodyCausalRequest } from '../../kernel/index.ts'
import type { OobBoundaryReceipt, OobCustodyInput } from './support/oob-round-input.ts'
import {
  attestOobAddressClass,
  type OobAddressClassAttestation,
} from '../../kernel/support/oob-custody-trigger.ts'
import {
  attestOobExternalBase,
  type OobExternalBaseAttestation,
} from '../../kernel/causal/adapters/oob-boundary-tier.ts'
import { peerAttestationAdmits, type OobTargetScope } from './oob-round-drain.ts'
import type { ProveOobCallback, ProveOobCustodyPort, ProveOobMint } from './prove-host-ports.ts'
import { carriedMints, type OobTriggerLineage } from './support/oob-trigger-lineage.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { factEndMs, factStartMs, writerPrivilegeOf } from './support/oob-custody-assembly.ts'
import { evaluateCausalProofWithKis, type CausalKisCore } from './prove-causal-authz-settlement.ts'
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
 * A recorded fact as the kernel's raw ledger row (round order is the ledger `seq`). P2-2B-Pre-5k3: its causal stamps are
 * the round's monotonic host order (`sentOrder < doneOrder`, distinct even on a 0 ms loopback); its host-ms window
 * (`startedAtMs <= endedAtMs`) is the clock every leaf span and listener receipt shares. The kernel binds each leaf span
 * to both (QA-F25EF5CEB n5), so an unordered or unwindowed fact stays unstamped and binds no span.
 */
const ledgerRowOf =
  (round: Pick<OobCausalHostRound, 'hostOrder' | 'wireAuthCustody'>) =>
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
    // The kernel's Tier B writer gate reads this slot as host-attested custody: the auth-custody stamp only.
    role: writerPrivilegeOf(f),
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
    ledger: round.facts.map(ledgerRowOf(round)),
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
      readonly reason: OobCausalUnarmedReason | 'probe_carrier_unbound'
    }
  | {
      readonly kind: 'settled'
      readonly request: OobCustodyCausalRequest
      readonly result: CausalProofFacadeResult
    }

/**
 * P2-2B-5: the round's ONE authoritative OOB verdict. Maps the assembled round (its probe / inert control carriers,
 * trigger lineage and sealed boundary custody) onto the `oob_custody` causal request, drains the broker receipts on
 * both carrier tokens up to the watch close, and settles it through `kernel.evaluateCausalProof` (KIS-tapped). A
 * probe exchange that carries no single live mint, or any producer miss, is a named `unarmed` reason (never a verdict).
 */
export async function settleRoundOobCausal(
  round: {
    readonly port: Extract<ProveOobCustodyPort, { readonly kind: 'bound' }>
    readonly runId: string
    readonly mints: readonly ProveOobMint[]
    readonly facts: readonly Readonly<HostExchangeFact>[]
    readonly settled: { readonly input: OobCustodyInput; readonly lineage: OobTriggerLineage }
    /** The round's 2-step `afterRead` readback exchange ids (host-recorded refs). */
    readonly readbackRefs: readonly string[]
    readonly hostOrder: OobCausalHostRound['hostOrder']
    readonly wireAuthCustody: OobCausalHostRound['wireAuthCustody']
  },
  opts: {
    readonly reread: { readonly deadlineMs: number; readonly signal: AbortSignal }
    readonly onCounter: ((name: string, delta?: number) => void) | undefined
    readonly causalCore: CausalKisCore
  },
): Promise<OobRoundCausalSettlement> {
  const { port, facts, settled } = round
  const carrierOf = (exchangeId: string | undefined, inert: boolean) => {
    const fact = facts.find(f => f.exchangeId === exchangeId)
    const own = round.mints.filter(m => (m.carrier === 'inert') === inert)
    const [m, ...more] = fact ? carriedMints(own, fact) : []
    return fact && m && more.length === 0
      ? { canary: brokerCanaryOf(m.token), token: m.token, exchangeId: fact.exchangeId }
      : null
  }
  const probe = carrierOf(settled.input.probe.exchangeId, false)
  if (probe === null) {
    opts.onCounter?.('coding_prove.oob.causal.unarmed.probe_carrier_unbound')
    return { kind: 'unarmed', reason: 'probe_carrier_unbound' }
  }
  const control = carrierOf(settled.input.inertControl?.exchangeId, true)
  const l = settled.lineage
  const tokens = [probe.token, ...(control ? [control.token] : [])]
  const callbacks = await port.drainOobEvents(tokens, opts.reread)
  // The watch closes on the broker's own receipt clock, after the drain (`unarmed: watch_untimed` without custody).
  const collector = port.collector(() => facts)
  const watchUntilMs = collector.custodyOf(probe.token)?.observedUntilMs ?? Number.NaN
  const arming = buildOobCustodyCausalRequest({
    ...{ runId: round.runId, facts, probe, watchUntilMs, hostOrder: round.hostOrder },
    wireAuthCustody: round.wireAuthCustody,
    control: control ? { kind: 'sent', carrier: control } : { kind: 'missing' },
    window:
      l.kind === 'stored_trigger_bound'
        ? {
            kind: 'stored_trigger',
            probeTrigger: l.probeTrigger.exchangeId,
            controlTrigger: l.controlTrigger.exchangeId,
          }
        : { kind: 'direct_trigger' },
    callbacks,
    addressClass: attestOobAddressClass(collector.addressClass()),
    externalBase: attestOobExternalBase(collector.addressClass()),
    targetScope: port.targetScope,
    boundary: oobBoundaryEvidenceOf(round, probe, control),
  })
  if (arming.kind === 'unarmed') {
    opts.onCounter?.(`coding_prove.oob.causal.unarmed.${arming.reason}`)
    return { kind: 'unarmed', reason: arming.reason }
  }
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

function oobBoundaryEvidenceOf(
  round: {
    readonly facts: readonly Readonly<HostExchangeFact>[]
    readonly settled: { readonly input: OobCustodyInput }
    readonly readbackRefs: readonly string[]
  },
  probe: OobCausalCarrier,
  control: OobCausalCarrier | null,
): OobBoundaryEvidence {
  const input = round.settled.input
  const b = input.boundary
  if (b === null || b === undefined) return { kind: 'external_blind' }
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
  // A lookalike receipt kind fails the whole boundary closed (never re-read as another tier).
  if (rb === null || sentinels.some(r => r === null)) return { kind: 'external_blind' }
  // Every host-recorded readback ref after the probe pairs to it (`afterReadBodies` round order).
  const at = round.facts.findIndex(f => f.exchangeId === probe.exchangeId)
  const refs = new Set(round.readbackRefs)
  const afterRead = round.facts
    .slice(at + 1)
    .filter(f => at >= 0 && refs.has(f.exchangeId))
    .map(f => f.exchangeId)
  const d = b.directInternalControl
  return {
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
}
