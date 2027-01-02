/**
 * One OOB round's custody session (`layer: verify`): drain the run's canary broker, snapshot its custody, settle the
 * round on the causal kernel, and (host arms) re-settle it on a fresh carrier when the kernel asks for more.
 *
 *   1. Drain (`drainOobRound`, `round-drain.ts`): await a callback on the carriers THIS settlement added, then capture
 *      every round token in one atomic snapshot (`custody-snapshot.ts`) and settle from that snapshot alone. A
 *      settlement that still needs control-watch time waits exactly that long inside the round's window, then settles
 *      on a new snapshot.
 *   2. Attest (`attestRoundOobCustody`): the causal `oob_custody` settlement. Only a CONFIRMED kernel verdict records the
 *      carrier's callback into the run fact log; its id is cited as `oobEventIds` on the receipt, which the kernel
 *      re-verifies. Callbacks come only from the broker's run-scoped records and a rejection is relayed verbatim, so a
 *      silent target / missing twin / blind webhook confirms nothing (0 FP).
 *   3. Host arms (`attestOobRoundWithHostArms`, `host-arms.ts`), only on the kernel's own rejection codes.
 *
 * Every wait of a round shares one window (`openOobDrainWindow`); no step opens a fresh one.
 */
import { isErr, ok } from '../../../core/fx/result.ts'
import { receiptRuleFor } from '../../../proof-receipt.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../../../run-safety-budgets.ts'
import { type CausalKisCore, nextMoveClause } from '../causal/producer-kit.ts'
import {
  causalOobReason,
  oobCausalConfirmationOf,
  settleRoundOobCausal,
} from '../prove-causal-oob-producer.ts'
import type { FactBinaryCustody } from '../../../kernel/fact-graph/types.ts'
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import type { HostOrderFields } from '../prove-host-order.ts'
import { factHostPersonaOf } from '../prove-host-persona-attribution.ts'
import {
  evidenceFactLog,
  FACT_LOG_UNBOUND,
  type ProveEvidenceBinding,
  type ProveOobCustodyPort,
  type ProveOobMint,
} from '../prove-host-ports.ts'
import { everyModeMints } from '../prove-oracle-routing.ts'
import { wireAuthCustodyPlane } from '../prove-prior-run-custody.ts'
import { OOB_MINT_USAGE, OOB_VERBATIM_URL_HINT } from './carrier-mint.ts'
import {
  assembleOobCustodyFromTrace,
  oobCustodyClass,
  type OobReadbackBodies,
} from './causal-assembly.ts'
import {
  factStartMs,
  OOB_CONFIRMING_PROTOCOLS,
  type OobCustodySnapshot,
} from './custody-snapshot.ts'
import {
  addressClassFact,
  afterReadBodies,
  bindStoredTriggerLineage,
  carriedMints,
  inertMintDiagnostic,
  externalOnlyHint,
  INTERNAL_CONTROL_OVERLAP_HINT,
  lineageCounter,
  noHitCallbackBaseDiagnostic,
  oobTriggerLineageFact,
  pendingControlWatchMs,
} from './trigger-lineage.ts'
import {
  carrierUnplacedReject,
  NO_OOB_ATTESTATION,
  OOB_CALLBACK_UNATTRIBUTED,
  OOB_EXTERNAL_BLIND_WEBHOOK_ONLY,
  OOB_NO_CONNECTION_HIT,
  type OobCarrierRung,
  oobRejectCodeOf,
  oobRoundDrainReject,
  type ProveOobRoundAttestation,
} from './round-attestation.ts'
import { drainOobRound, type OobDrainWindow } from './round-drain.ts'

export {
  attestOobRoundWithHostArms,
  escalateOobArms,
  type OobEscalationPort,
  type OobHostArmPort,
} from './host-arms.ts'
export {
  NO_OOB_ATTESTATION,
  OOB_CALLBACK_UNATTRIBUTED,
  OOB_NO_CONNECTION_HIT,
  type OobCarrierRung,
  type OobCustodyAttestation,
  oobRejectCodeOf,
  type OobRoundDrainIncomplete,
  oobRoundDrainReject,
  type ProveOobRoundAttestation,
} from './round-attestation.ts'
export {
  drainOobRound,
  type OobDrainWindow,
  type OobRoundCapture,
  type OobRoundCaptureRead,
  type OobRoundDrain,
  openOobDrainWindow,
  PROVE_OOB_DRAIN_MS,
  PROVE_OOB_DRAIN_WINDOW,
} from './round-drain.ts'

/** The kernel's reason for an internal-service receipt inside the control's watch. */
const OOB_INTERNAL_CONTROL_OVERLAP = 'oob_internal_control_overlap'
/** The kernel's reason for a carrier whose writer no host fact names. */
const OOB_INTERNAL_WRITER_UNATTESTED = 'oob_internal_writer_unattested'

/**
 * What names the writer of a carrier sent on a `kovo.jar({ bearer, from })` (`mintedJarOobWriterPrivilegeOf`): `''` when
 * no carrier of the round rode one, since the anonymous replay attests no other kind of writer.
 */
const mintedJarWriterHint = (
  mints: readonly ProveOobMint[],
  facts: readonly Readonly<HostExchangeFact>[],
): string =>
  facts.some(
    f =>
      factHostPersonaOf(f)?.incarnation.mintedBearer.kind === 'minted_bearer' &&
      carriedMints(mints, f).length > 0,
  )
    ? 'The URL was sent on a kovo.jar({ bearer, from }) whose token names no writer until the target is seen to refuse ' +
      'its mint without credentials: in the same script, outside the control and probe blocks, send the identical mint ' +
      "request once as kovo.user('anonymous'). Only a 401 counts."
    : ''

const HOST_GATE = Object.freeze({ kind: 'host_gate' } as const)

/** True iff the kernel's own receipt rule for `vulnClass` is the out-of-band rule (needs cited OOB events). */
export function isOobReceiptClass(vulnClass: string): boolean {
  return receiptRuleFor(vulnClass, { oobEventIds: ['oob'] }).rule === 'oob'
}

/**
 * Attest an OOB-rule round: drain the broker, settle the round's recorded exchanges through the causal `oob_custody`
 * kernel (`settleRoundOobCausal`) and, ONLY on a confirmed `oob_callback` discharge, record the carrier's first
 * post-send broker callback into the fact log with the kernel-derived boundary tier. An `oob_custody` round that minted
 * no live canary rejects with `oob_missing_live_mint` (+ mint usage) and one with no bound fact log with
 * `fact_log_unbound`; any other OOB-rule oracle (a `webhook_forgery` delivery) then yields `none`: its own receipt rule
 * settles it.
 */
export async function attestRoundOobCustody(args: {
  readonly port: ProveOobCustodyPort
  readonly evidence: ProveEvidenceBinding
  readonly runId: string
  /** The round's terminal oracle (a round of the `oob_custody` route, by any name, must mint a live canary). */
  readonly oracle: string
  readonly mode: string | undefined
  readonly mints: readonly ProveOobMint[]
  readonly recordedRefs: readonly string[]
  /** Recorded `role: 'afterRead'` exchange ids of the round (2-step readback reads; may be empty). */
  readonly readbackRefs: readonly string[]
  /** The round's ONE drain window (`openOobDrainWindow`, opened once at round close): every attest shares it. */
  readonly drain: OobDrainWindow
  /** The carriers this attest awaits. */
  readonly rung: OobCarrierRung
  /** The run's KIS-tapped causal evaluator (`evaluateCausalProofWithKis`): the round's causal settlement persists too. */
  readonly causalCore: CausalKisCore
  /** The round's monotonic host order stamps (`roundHostOrder`): the causal ledger's order, never wall-clock ms. */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  /** The broker's raw bytes of a recorded response that is no UTF-8 text (`null`: none held). */
  readonly binaryCustody: (exchangeId: string) => FactBinaryCustody | null
  readonly onCounter?: ((name: string, delta?: number) => void) | undefined
}): Promise<ProveOobRoundAttestation> {
  const { port } = args
  if (port.kind === 'unavailable') {
    return {
      kind: 'rejected',
      reasonCode: 'verify_backend_unavailable',
      hint:
        `No host OOB broker backs this prove host (${port.reason}): kovo.mint('oobCanary') is an opaque handle ` +
        'here and an out-of-band callback cannot be observed. Prove this lead on a run with a canary broker.',
      witness: HOST_GATE,
    }
  }
  const factLog = evidenceFactLog(args.evidence)
  const live = args.mints.filter(m => m.carrier !== 'inert')
  const oobRoute = everyModeMints(args.oracle, 'oobCanary')
  if (live.length === 0 && oobRoute) {
    args.onCounter?.('coding_prove.oob.missing_live_mint')
    return {
      kind: 'rejected',
      reasonCode: 'oob_missing_live_mint',
      hint:
        'kovo-run --prove oob_custody needs a live out-of-band canary minted in the proof script: call ' +
        'kovo.mint("oobCanary") and send it in the probe request (plus an inert control twin). ' +
        OOB_MINT_USAGE,
      witness: HOST_GATE,
    }
  }
  if (args.evidence.kind === 'unbound' && oobRoute) {
    args.onCounter?.(`coding_prove.oob.custody_rejected.${FACT_LOG_UNBOUND}`)
    return {
      kind: 'rejected',
      reasonCode: FACT_LOG_UNBOUND,
      hint: `Oracle "${args.oracle}" requires a bound host fact log (${args.evidence.reason}).`,
      witness: HOST_GATE,
    }
  }
  if (!factLog || live.length === 0) return NO_OOB_ATTESTATION
  const facts = factLog.orderedExchanges(args.recordedRefs)
  // Only a live token the round actually sent can call back (none recorded as sent => all).
  const sent = live.filter(m => facts.some(f => carriedMints([m], f).length > 0))
  const armMints = sent.length > 0 ? sent : live
  // The carriers' one target origin (several origins: no unroutable inference, the round drains normally).
  const origins = new Set(facts.filter(f => carriedMints(sent, f).length > 0).map(f => f.origin))
  const { drain } = args
  const vulnClass = oobCustodyClass(args.mode ?? 'ssrf')
  if (vulnClass === null) {
    args.onCounter?.('coding_prove.oob.custody_rejected.oob_unsupported_class')
    return {
      kind: 'rejected',
      reasonCode: 'oob_unsupported_class',
      hint: `oob_custody settles only ssrf / xxe / blind_oob rounds (mode=${args.mode}). ${OOB_MINT_USAGE}`,
      witness: HOST_GATE,
    }
  }
  const settle = ({ custody }: { readonly custody: OobCustodySnapshot }) => {
    const assemble = (readbackBodies?: OobReadbackBodies) =>
      assembleOobCustodyFromTrace(vulnClass, facts, custody, args.runId, readbackBodies)
    const plain = assemble()
    if (isErr(plain)) return plain
    const arms = plain.value.request.input
    const assembled =
      args.readbackRefs.length > 0
        ? assemble(
            afterReadBodies(
              facts,
              args.readbackRefs,
              arms.probe.exchangeId,
              arms.inertControl?.exchangeId,
            ),
          )
        : plain
    if (isErr(assembled)) return assembled
    const { request, inertControl, controlWatchUntilMs } = assembled.value
    // C94 M3: a stored create -> trigger probe re-anchors to its trigger hop (afterRead, 204s kept) or fails closed.
    const { input, lineage } = bindStoredTriggerLineage({
      ...{ input: request.input, facts, triggerRefs: args.readbackRefs, controlWatchUntilMs },
      graceMs: request.input.graceMs ?? OOB_CUSTODY_GRACE_DEFAULT_MS,
    })
    return ok({ input, lineage, inertControl })
  }
  const roundTokens = args.mints.map(m => m.token)
  // A rung is heard on its own carrier alone: an earlier carrier's callback is not the rung's.
  const awaited = args.rung.kind === 'minted' ? [args.rung.mint] : armMints
  const drained = await drainOobRound({
    ...{ port, drain, armMints: awaited },
    probeOrigin: origins.size === 1 ? [...origins][0]! : '',
    capture: () => {
      const custody = port.snapshot(roundTokens, facts)
      const callbacks = custody.callbacksOn(awaited.map(m => m.token))
      return { kind: 'captured', watch: { custody, callbacks } }
    },
    settle: {
      run: settle,
      pendingMs: settled => (isErr(settled) ? null : pendingControlWatchMs(settled.value)),
    },
  })
  if (drained.kind !== 'drained') {
    args.onCounter?.(`coding_prove.oob.custody_rejected.${oobRoundDrainReject(drained)[0]}`)
    return { kind: 'drain_rejected', witness: drained }
  }
  if (isErr(drained.settled)) {
    const [reasonCode, hint] = carrierUnplacedReject(drained.settled.error)
    args.onCounter?.(`coding_prove.oob.custody_rejected.${reasonCode}`)
    return { kind: 'rejected', reasonCode, hint, witness: HOST_GATE }
  }
  const settled = drained.settled.value
  const { callbacks } = drained
  const { custody } = drained.watch
  args.onCounter?.(`coding_prove.oob.drain_${callbacks.length > 0 ? 'hit' : 'silent'}`)
  args.onCounter?.(lineageCounter(settled.lineage))
  // P2-2B-5: the causal `oob_custody` settlement is the round's ONE verdict (KIS-tapped on every evaluation).
  const causal = settleRoundOobCausal(
    {
      ...{ custody, runId: args.runId, mints: args.mints, facts, settled, factLog },
      ...{ readbackRefs: args.readbackRefs, hostOrder: args.hostOrder },
      binaryCustody: args.binaryCustody,
      wireAuthCustody: id => wireAuthCustodyPlane(factLog, factLog.getExchange(id), args.onCounter),
    },
    { onCounter: args.onCounter, causalCore: args.causalCore },
  )
  const confirmation = oobCausalConfirmationOf(causal)
  if (causal.kind === 'unarmed' || confirmation === null) {
    const { probe } = settled.input
    const kernelCode =
      causal.kind === 'unarmed' ? `oob_causal_unarmed_${causal.reason}` : causalOobReason(causal)
    const l = settled.lineage
    // A stored control that never ran its own trigger keeps the host lineage code (its `principal_b` re-trigger arm).
    const reasonCode =
      causal.kind === 'unarmed' && causal.reason === 'probe_carrier_unbound'
        ? 'oob_probe_carrier_unbound'
        : causal.kind === 'unarmed'
          ? 'oob_causal_unarmed'
          : l.kind === 'unbound' && l.reason === 'control_trigger_missing'
            ? 'oob_control_trigger_missing'
            : oobRejectCodeOf(kernelCode, callbacks.length, drained.controlWatchShortfallMs)
    args.onCounter?.(`coding_prove.oob.custody_rejected.${reasonCode}`)
    const diagnostic =
      oobTriggerLineageFact(settled.lineage) +
      (kernelCode === 'oob_control_missing'
        ? inertMintDiagnostic(args.mints, settled.inertControl)
        : kernelCode === 'control_twin_unordered'
          ? 'Send the inert control BEFORE the probe: the kernel credits only a control-first twin.'
          : reasonCode === OOB_CALLBACK_UNATTRIBUTED
            ? 'The broker saw a callback, so outbound reachability is real: send the request that carried the ' +
              'live canary inside kovo.probe(fn) and re-run.'
            : kernelCode === OOB_EXTERNAL_BLIND_WEBHOOK_ONLY
              ? externalOnlyHint(port.internalSentinel())
              : kernelCode === OOB_INTERNAL_CONTROL_OVERLAP
                ? INTERNAL_CONTROL_OVERLAP_HINT
                : kernelCode === 'oob_internal_address_class_unattested'
                  ? addressClassFact(settled.input.boundary?.addressClass)
                  : kernelCode === OOB_INTERNAL_WRITER_UNATTESTED
                    ? mintedJarWriterHint(args.mints, facts)
                    : kernelCode === OOB_NO_CONNECTION_HIT
                      ? noHitCallbackBaseDiagnostic(
                          live,
                          port.internalSentinel(),
                          facts.find(f => f.exchangeId === probe.exchangeId),
                        )
                      : '')
    const settledHint =
      causal.kind === 'unarmed'
        ? `the round never armed a causal request (${causal.reason})`
        : causal.result.ok
          ? `confirmed an unexpected ${causal.result.evidence.effect} effect`
          : `${causal.result.rejectCode} (${kernelCode})${nextMoveClause([causal.result.unsat.nextMove])}`
    return {
      kind: 'rejected',
      reasonCode,
      hint:
        `Kernel oob_custody rejected the round: ${settledHint}. ${diagnostic} ` +
        `Host-observed broker callbacks on this round's live canaries: ${callbacks.length}. ${OOB_MINT_USAGE}`,
      witness: causal,
    }
  }
  const carrier = facts.find(f => f.exchangeId === causal.request.probe)
  const sentAt = carrier ? factStartMs(carrier) : Number.NaN
  const carried = carrier ? carriedMints(live, carrier) : []
  // The kernel-selected carrier's callback, from the same snapshot the kernel judged.
  const hit = custody
    .callbacksOn(carried.map(m => m.token))
    .filter(c => OOB_CONFIRMING_PROTOCOLS.has(c.protocol))
    .filter(c => !Number.isFinite(sentAt) || c.receivedAtMs >= sentAt)
    .sort((a, b) => a.receivedAtMs - b.receivedAtMs)[0]
  if (!carrier || !hit) {
    // The kernel confirmed on a callback the snapshot does not hold on this carrier: never cite an unobserved event.
    return {
      kind: 'rejected',
      reasonCode: OOB_CALLBACK_UNATTRIBUTED,
      hint:
        'The confirming broker callback was not observed on the kernel-selected carrier exchange. ' +
        OOB_VERBATIM_URL_HINT,
      witness: causal,
    }
  }
  const event = factLog.recordOobEvent({
    id: `oob:${hit.token}:${hit.receivedAtMs}`,
    token: hit.token,
    targetOrigin: carrier.origin,
    delivered: true,
    stage: 'immediate',
    receivedAtMs: hit.receivedAtMs,
    ...(Number.isFinite(sentAt)
      ? { injectedAtMs: sentAt, latencyMs: Math.max(0, hit.receivedAtMs - sentAt) }
      : {}),
    custodyBoundary: { tier: confirmation.tier, probeExchangeId: carrier.exchangeId },
  })
  args.onCounter?.('coding_prove.oob.event_recorded')
  return { kind: 'attested', oobEventIds: [event.id], confirmation }
}
