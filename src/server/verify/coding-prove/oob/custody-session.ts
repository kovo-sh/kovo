/**
 * One OOB round's custody session (`layer: verify`): drain the run's canary broker, snapshot its custody, settle the
 * round on the causal kernel, and (host arms) re-settle it on a fresh carrier when the kernel asks for more.
 *
 *   1. Drain (`drainOobRound`): await a callback on the carriers THIS settlement added, then capture every round token
 *      in one atomic snapshot (`custody-snapshot.ts`) and settle from that snapshot alone. A settlement that still needs
 *      control-watch time waits exactly that long inside the round's window, then settles on a new snapshot.
 *   2. Attest (`attestRoundOobCustody`): the causal `oob_custody` settlement. Only a CONFIRMED kernel verdict records the
 *      carrier's callback into the run fact log; its id is cited as `oobEventIds` on the receipt, which the kernel
 *      re-verifies. Callbacks come only from the broker's run-scoped records and a rejection is relayed verbatim, so a
 *      silent target / missing twin / blind webhook confirms nothing (0 FP).
 *   3. Host arms (`attestOobRoundWithHostArms`), only on the kernel's own rejection codes:
 *      - `oob_control_missing`: mint an inert twin and replay the probe with ONLY the live carrier swapped for it. The
 *        kernel is control-first, so the probe flow then re-runs on a fresh live mint. A trigger carrying a value the
 *        create returned is never replayed (it would re-address the original object).
 *      - stored-sink `retrigger_as`: the same re-sequencing with each trigger hop sent as `principal_b`.
 *      - `oob_external_blind_webhook_only`: walk the `planOobEscalation` ladder; the first confirmed rung wins. Each
 *        rung awaits only its OWN carrier: an earlier carrier that never called back cannot hold up a rung whose
 *        callback already landed. A rung whose own carrier stays silent still spends the shared window.
 *
 * Every wait of a round shares one window (`openOobDrainWindow`); no step opens a fresh one.
 */
import { decodeURIComponentSafe } from '../../../core/url/decode-uri-component.ts'
import { abortableDelay } from '../../../core/async/poll-until.ts'
import { isLoopbackLiteral } from '../../../core/ports/floor-and-load.ts'
import {
  attestOobAddressClass,
  type OobAddressClass,
} from '../../../kernel/support/oob-custody-trigger.ts'
import { receiptRuleFor } from '../../../proof-receipt.ts'
import { OOB_CUSTODY_GRACE_DEFAULT_MS } from '../../../run-safety-budgets.ts'
import { assertNever } from '../../../run-status.ts'
import {
  hasCallerAuthHeaders,
  planStoredSinkArm,
  type StoredSinkPersona,
} from '../choreography/stored-sink.ts'
import { STORED_SINK_COUNTER } from '../auto-armer/families/stored-sink.ts'
import { type CausalKisCore, nextMoveClause } from '../causal/producer-kit.ts'
import { plantingWriteCommitOf } from '../prove-browser-planting-write.ts'
import {
  causalOobReason,
  type OobCausalConfirmation,
  oobCausalConfirmationOf,
  type OobRoundCausalSettlement,
  settleRoundOobCausal,
} from '../prove-causal-oob-producer.ts'
import type { HostOrderFields } from '../prove-host-order.ts'
import {
  evidenceFactLog,
  FACT_LOG_UNBOUND,
  type InternalSentinelPort,
  type ProveEvidenceBinding,
  type ProveOobCallback,
  type ProveOobCarrier,
  type ProveOobCustodyPort,
  type ProveOobMint,
} from '../prove-host-ports.ts'
import { everyModeMints } from '../prove-oracle-routing.ts'
import { wireAuthCustodyPlane } from '../prove-prior-run-custody.ts'
import { replayProveWireBody } from '../prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { type ProveHttpRequest, ProveSandboxApiMisuseError } from '../prove-sandbox-api.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from '../support/json-leaves.ts'
import { OOB_MINT_USAGE, OOB_VERBATIM_URL_HINT, planOobEscalation } from './carrier-mint.ts'
import {
  assembleOobCustodyFromTrace,
  oobCustodyClass,
  type OobReadbackBodies,
} from './causal-assembly.ts'
import {
  factStartMs,
  OOB_CONFIRMING_PROTOCOLS,
  type OobCustodyAbsence,
  type OobCustodySnapshot,
  type OobTargetScope,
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

/**
 * Wall-clock a settling OOB round waits for an async broker callback: the registered host OOB custody grace
 * ({@link OOB_CUSTODY_GRACE_DEFAULT_MS}, the kernel `oob_custody` fallback grace), so the host never drops a slow
 * callback the kernel would accept; the drain returns as soon as every carried live token has called back.
 */
export const PROVE_OOB_DRAIN_MS = OOB_CUSTODY_GRACE_DEFAULT_MS
/** This process's drain window: always `PROVE_OOB_DRAIN_MS` in production (only a test suite narrows it). */
let proveOobDrainWindowMs = PROVE_OOB_DRAIN_MS

/**
 * The callback-await window an OOB round settles under (`ms`, read on every round). `narrowForTests(drainMs)` is
 * test-only: it narrows THIS process's callback await so a loopback matrix suite's silent clean twin rejects after
 * `drainMs` instead of the full 15s, returning a `Disposable` that restores the previous window. It never narrows the
 * control watch (`OobDrainWindow.controlWatch`): that wait is the host-computed time the kernel still needs over
 * callbacks already observed, so a narrowed suite settles a slow callback leg exactly as production does. It can only narrow
 * (`0 < drainMs <= PROVE_OOB_DRAIN_MS`), never widen or disable the drain, and production never calls it; `node --test`
 * runs each test file in its own process, so a narrowed window cannot leak into another suite. The canonical full-15s
 * control stays `tests/seam-oob-custody-and-arena-listener.test.ts`.
 */
export const PROVE_OOB_DRAIN_WINDOW = Object.freeze({
  get ms(): number {
    return proveOobDrainWindowMs
  },
  narrowForTests(drainMs: number): Disposable {
    if (!Number.isSafeInteger(drainMs) || drainMs <= 0 || drainMs > PROVE_OOB_DRAIN_MS) {
      throw new RangeError(
        `OOB drain window can only narrow to (0, ${PROVE_OOB_DRAIN_MS}] ms, got ${drainMs}`,
      )
    }
    const previous = proveOobDrainWindowMs
    proveOobDrainWindowMs = drainMs
    return {
      [Symbol.dispose]: () => {
        proveOobDrainWindowMs = previous
      },
    }
  },
})
/** One settling round's OOB drain window (see `openOobDrainWindow`). */
export interface OobDrainWindow {
  /** The callback await: poll until every arm token called back, this deadline passes, or the signal aborts. */
  readonly bound: { readonly deadlineMs: number; readonly signal: AbortSignal }
  /**
   * The registered window (`PROVE_OOB_DRAIN_MS`, never narrowed) over every host-computed control-watch wait: the
   * kernel's latency coverage, a stored trigger's control silence, a drop-watch due instant.
   */
  readonly controlWatch: { readonly signal: AbortSignal; readonly remainingMs: () => number }
}
/**
 * One settling round's OOB drain window: one clock anchor (read once; every deadline and `remainingMs` read the same
 * clock) and one round signal shared by the callback await and every in-window control-watch wait: no settlement
 * re-derives its own deadline. Production awaits callbacks for the whole registered window; only a test's
 * `PROVE_OOB_DRAIN_WINDOW.narrowForTests` shortens the await, never the control watch.
 */
export function openOobDrainWindow(roundSignal: AbortSignal): OobDrainWindow {
  const anchorMs = Date.now()
  const controlSignal = AbortSignal.any([AbortSignal.timeout(PROVE_OOB_DRAIN_MS), roundSignal])
  const awaitMs = PROVE_OOB_DRAIN_WINDOW.ms
  const signal = AbortSignal.any([AbortSignal.timeout(awaitMs), controlSignal])
  const controlDeadlineMs = anchorMs + PROVE_OOB_DRAIN_MS
  return {
    bound: { deadlineMs: anchorMs + awaitMs, signal },
    controlWatch: { signal: controlSignal, remainingMs: () => controlDeadlineMs - Date.now() },
  }
}

/** What one atomic capture of the round must carry: the callbacks routability and the reject code read. */
export interface OobRoundCapture {
  /** Every callback the broker held on the round's tokens at the capture instant. */
  readonly callbacks: readonly ProveOobCallback[]
}

/**
 * A round-close drain outcome, as host facts: `lab_unrelayed` (a lab target with no egress relay), `unroutable` (every
 * arm's callback base is host-loopback, the probe's target origin is not, and the broker recorded no round callback
 * over the whole registered drain window),
 * `custody_missing` (no broker custody over the probe token), or `drained` (the closed watch, every round callback in
 * host receipt order, and the round's final settlement).
 */
export type OobRoundDrain<W extends OobRoundCapture, S> =
  | {
      readonly kind: 'lab_unrelayed'
      readonly bases: readonly string[]
      readonly probeOrigin: string
    }
  | {
      readonly kind: 'unroutable'
      readonly loopbackBases: readonly string[]
      readonly probeOrigin: string
    }
  | { readonly kind: 'custody_missing'; readonly reason: OobCustodyAbsence }
  | {
      readonly kind: 'drained'
      /** The one snapshot `callbacks` and `settled` were both read from. */
      readonly watch: W
      readonly callbacks: readonly ProveOobCallback[]
      readonly settled: S
      /** Control-watch ms the settlement still needed when the registered drain window closed (null: none). */
      readonly controlWatchShortfallMs: number | null
    }

/** One round snapshot, or why the broker holds no custody over the probe token. */
export type OobRoundCaptureRead<W extends OobRoundCapture> =
  | { readonly kind: 'captured'; readonly watch: W }
  | { readonly kind: 'custody_absent'; readonly reason: OobCustodyAbsence }

/** `protocol//host` of a minted URL (not `origin`: a non-special scheme such as `tcp://` has an opaque origin). */
const baseOf = (value: string): string | null => {
  if (!URL.canParse(value)) return null
  const u = new URL(value)
  return `${u.protocol}//${u.host}`
}
const hostnameOf = (origin: string): string | null =>
  URL.canParse(origin) ? new URL(origin).hostname : null

/** The arms' callback bases when EVERY one is host-loopback and the probe target origin is not, else null. */
function loopbackOnlyBases(
  armMints: readonly ProveOobMint[],
  probeOrigin: string,
): readonly string[] | null {
  const probeHost = hostnameOf(probeOrigin)
  if (probeHost === null || isLoopbackLiteral(probeHost) || armMints.length === 0) return null
  const bases = armMints.map(m => baseOf(m.value))
  const loopback = bases.filter(
    (b): b is string => b !== null && isLoopbackLiteral(new URL(b).hostname),
  )
  return loopback.length === bases.length ? [...new Set(loopback)] : null
}

/** Whether the probe hit a lab forwarder of a lab whose containers have no egress relay to the broker. */
const labUnrelayed = (scope: OobTargetScope, probeOrigin: string): boolean =>
  scope.kind === 'lab' && scope.relay === 'absent' && scope.origins.has(probeOrigin.toLowerCase())

const byReceiptOrder = (a: ProveOobCallback, b: ProveOobCallback): number =>
  a.receivedAtMs - b.receivedAtMs || (a.token < b.token ? -1 : a.token > b.token ? 1 : 0)

/**
 * Drain one OOB round at round close, in one fixed order:
 *   1. a lab target with no egress relay can never reach the broker: fail fast (`lab_unrelayed`), no wait;
 *   2. await a callback on each of `armMints`, inside the round's window;
 *   3. capture the round atomically. When every awaited callback base is host-loopback, the probe's target origin is
 *      not, AND the capture holds zero callbacks, the round is `unroutable`: the recorded callbacks are the
 *      reachability fact, so a host-local target addressed by LAN IP or `*.localhost` is always waited for first;
 *   4. settle from the capture; while the settlement needs control-watch time the window covers, wait exactly that
 *      long, then capture and settle again.
 * Callbacks are returned in host receipt order (receivedAtMs, then token), independent of broker poll order.
 */
export async function drainOobRound<W extends OobRoundCapture, S>(args: {
  readonly port: Extract<ProveOobCustodyPort, { kind: 'bound' }>
  /** The carriers this settlement awaits: drained until each token called back. */
  readonly armMints: readonly ProveOobMint[]
  /** The probe's host-recorded target origin. */
  readonly probeOrigin: string
  /** The round's registered drain window (`openOobDrainWindow`), opened at round close. */
  readonly drain: OobDrainWindow
  /** Snapshot the round. */
  readonly capture: () => OobRoundCaptureRead<W>
  /** Settle one snapshot; `pendingMs`: control-watch time a settlement still needs (null: its verdict stands). */
  readonly settle: {
    readonly run: (watch: W) => S
    readonly pendingMs: (settled: S) => number | null
  }
}): Promise<OobRoundDrain<W, S>> {
  const { port, drain } = args
  if (labUnrelayed(port.targetScope, args.probeOrigin)) {
    const bases = args.armMints.map(m => baseOf(m.value)).filter((b): b is string => b !== null)
    return { kind: 'lab_unrelayed', bases: [...new Set(bases)], probeOrigin: args.probeOrigin }
  }
  await port.drainOobEvents(
    args.armMints.map(m => m.token),
    drain.bound,
  )
  const loopback = loopbackOnlyBases(args.armMints, args.probeOrigin)
  const { controlWatch } = drain
  for (;;) {
    const read = args.capture()
    if (read.kind === 'custody_absent') return { kind: 'custody_missing', reason: read.reason }
    const { watch } = read
    if (loopback !== null && watch.callbacks.length === 0)
      return { kind: 'unroutable', loopbackBases: loopback, probeOrigin: args.probeOrigin }
    const settled = args.settle.run(watch)
    const waitMs = args.settle.pendingMs(settled)
    if (waitMs === null || waitMs > controlWatch.remainingMs() || controlWatch.signal.aborted) {
      // A settlement still needing control-watch time here was cut off by the registered window or the round's
      // signal, never by the target (a narrowed callback await never cuts it: the wait is over callbacks already seen).
      const callbacks = [...watch.callbacks].sort(byReceiptOrder)
      return { kind: 'drained', watch, callbacks, settled, controlWatchShortfallMs: waitMs }
    }
    await abortableDelay(waitMs, controlWatch.signal)
  }
}

/** Host code: the registered drain window closed before the control watch the kernel needs (`inconclusive`). */
const OOB_DRAIN_WINDOW_SHORTFALL = 'oob_drain_window_shortfall'
/** The kernel's reason for a callback whose boundary only an external listener witnessed (escalatable). */
const OOB_EXTERNAL_BLIND_WEBHOOK_ONLY = 'oob_external_blind_webhook_only'
/** The kernel's reason for an internal-service receipt inside the control's watch. */
const OOB_INTERNAL_CONTROL_OVERLAP = 'oob_internal_control_overlap'
/** The kernel's control-watch coverage reason. */
const OOB_CONTROL_WINDOW_TOO_SHORT = 'oob_control_window_too_short'

/**
 * Host reject code when the broker observed >= 1 callback the round could not bind to the kernel's probe carrier: a
 * causal `oob_no_connection_hit` with host-observed callbacks, or a kernel-confirmed callback the round snapshot does
 * not hold on the carrier. Outbound reachability was observed, so this must never read as a target refutation (`integrity`).
 */
export const OOB_CALLBACK_UNATTRIBUTED = 'oob_callback_unattributed'
/** The causal `oob_callback` leaf's reason for a probe canary no connecting listener receipt carried. */
export const OOB_NO_CONNECTION_HIT = 'oob_no_connection_hit'

/**
 * The round's reject code after the drain: a no-hit refutes only with zero drained callbacks, and a kernel
 * `oob_control_window_too_short` refutes only when the drain left no control-watch shortfall (a host drain-window
 * cutoff settles as `oob_drain_window_shortfall`, retryable, never a refutation).
 */
export function oobRejectCodeOf(
  code: string,
  callbacks: number,
  shortfallMs: number | null,
): string {
  if (code === OOB_NO_CONNECTION_HIT && callbacks >= 1) return OOB_CALLBACK_UNATTRIBUTED
  return code === OOB_CONTROL_WINDOW_TOO_SHORT && shortfallMs !== null
    ? OOB_DRAIN_WINDOW_SHORTFALL
    : code
}

/** A round-close drain that did not complete: its host facts are the rejection's structured witness. */
export type OobRoundDrainIncomplete = Exclude<
  OobRoundDrain<OobRoundCapture, unknown>,
  { readonly kind: 'drained' }
>

/** The typed `[reasonCode, hint]` of a round whose drain did not complete, rendered from the drain's host facts. */
export function oobRoundDrainReject(
  d: OobRoundDrainIncomplete,
): readonly ['oob_callback_base_unroutable' | 'oob_probe_custody_missing', string] {
  switch (d.kind) {
    case 'lab_unrelayed':
      return [
        'oob_callback_base_unroutable',
        `The probe's target origin ${d.probeOrigin} is a lab container behind a host-loopback forwarder, and this ` +
          `run binds no lab egress relay: the container cannot reach the callback base(s) ${d.bases.join(', ')}, ` +
          'so no callback can arrive. Configure the canary relay socket (KOVO_CANARY_RELAY_SOCKET), then re-run.',
      ]
    case 'unroutable':
      return [
        'oob_callback_base_unroutable',
        `The round's live callback base(s) ${d.loopbackBases.join(', ')} are host-loopback, but the probe's target ` +
          `origin ${d.probeOrigin} is not, and the broker recorded no round callback over the whole drain window: ` +
          'the target likely cannot reach the broker. ' +
          'Configure KOVO_CANARY_PUBLIC_URL to a base the target can reach, then re-run.',
      ]
    case 'custody_missing':
      return [
        'oob_probe_custody_missing',
        `The broker holds no custody over the probe token (${d.reason}).`,
      ]
    default:
      return assertNever(d, 'OobRoundDrain')
  }
}

/** Host attestation of one OOB-rule round (an ADT: `none` = the receipt carries no OOB citation). */
export type ProveOobRoundAttestation =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'attested'
      readonly oobEventIds: readonly string[]
      /** The causal kernel's confirmation: the round's one verdict, relayed as is (no receipt rule re-judges it). */
      readonly confirmation: OobCausalConfirmation
    }
  | {
      readonly kind: 'rejected'
      readonly reasonCode: string
      readonly hint: string
      /** The host gate that refused the round, or the causal settlement the kernel rejected. */
      readonly witness: { readonly kind: 'host_gate' } | OobRoundCausalSettlement
    }
  /** The round-close drain did not complete (`oob_callback_base_unroutable`): the kernel never ran. */
  | { readonly kind: 'drain_rejected'; readonly witness: OobRoundDrainIncomplete }

/** An attestation that owns the round's verdict (`projector/oob-custody-settlement.ts` settles every arm of it). */
export type OobCustodyAttestation = Exclude<ProveOobRoundAttestation, { readonly kind: 'none' }>

export const NO_OOB_ATTESTATION: ProveOobRoundAttestation = Object.freeze({ kind: 'none' })
const HOST_GATE = Object.freeze({ kind: 'host_gate' } as const)

/** True iff the kernel's own receipt rule for `vulnClass` is the out-of-band rule (needs cited OOB events). */
export function isOobReceiptClass(vulnClass: string): boolean {
  return receiptRuleFor(vulnClass, { oobEventIds: ['oob'] }).rule === 'oob'
}

/**
 * What one attest awaits. `script`: every live carrier the script's own round sent. `minted`: only the carrier the
 * host just minted and replayed; the snapshot still reads every round token, so nothing already observed is lost.
 */
export type OobCarrierRung =
  | { readonly kind: 'script' }
  | { readonly kind: 'minted'; readonly mint: ProveOobMint }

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
    const arms = plain.request.input
    const { request, inertControl, controlWatchUntilMs } =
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
    // C94 M3: a stored create -> trigger probe re-anchors to its trigger hop (afterRead, 204s kept) or fails closed.
    const { input, lineage } = bindStoredTriggerLineage({
      ...{ input: request.input, facts, triggerRefs: args.readbackRefs, controlWatchUntilMs },
      graceMs: request.input.graceMs ?? OOB_CUSTODY_GRACE_DEFAULT_MS,
    })
    return { input, lineage, inertControl }
  }
  const roundTokens = args.mints.map(m => m.token)
  const drained = await drainOobRound({
    ...{ port, drain, armMints: args.rung.kind === 'minted' ? [args.rung.mint] : armMints },
    probeOrigin: origins.size === 1 ? [...origins][0]! : '',
    capture: () => {
      const custody = port.snapshot(roundTokens, facts)
      const callbacks = custody.callbacksOn(armMints.map(m => m.token))
      return { kind: 'captured', watch: { custody, callbacks } }
    },
    settle: { run: settle, pendingMs: pendingControlWatchMs },
  })
  if (drained.kind !== 'drained') {
    args.onCounter?.(`coding_prove.oob.custody_rejected.${oobRoundDrainReject(drained)[0]}`)
    return { kind: 'drain_rejected', witness: drained }
  }
  const { callbacks, settled } = drained
  const { custody } = drained.watch
  args.onCounter?.(`coding_prove.oob.drain_${callbacks.length > 0 ? 'hit' : 'silent'}`)
  args.onCounter?.(lineageCounter(settled.lineage))
  // P2-2B-5: the causal `oob_custody` settlement is the round's ONE verdict (KIS-tapped on every evaluation).
  const causal = settleRoundOobCausal(
    {
      ...{ custody, runId: args.runId, mints: args.mints, facts, settled },
      ...{ readbackRefs: args.readbackRefs, hostOrder: args.hostOrder },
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

/**
 * The host-arm I/O of one settling OOB round. `attest` settles the round's current exchanges + mints through the kernel
 * `oob_custody` oracle; `mint` records a broker canary on the round (throws `ProveSandboxApiMisuseError` when the
 * broker cannot mint it); `dispatch` sends + records one host arm into the round.
 */
export interface OobHostArmPort {
  /** The broker's socket-verified internal sentinel (Tier-B and `internal_https` rungs need it `bound`). */
  readonly internalSentinel: () => InternalSentinelPort
  readonly addressClass: () => OobAddressClass
  readonly exchanges: () => readonly RecordedProveExchange[]
  readonly mints: () => readonly ProveOobMint[]
  /** The sandbox handle a script substituted to `mint.value` (the raw request carries the handle), else null. */
  readonly handleOf: (mint: ProveOobMint) => string | null
  readonly mint: (carrier: ProveOobCarrier) => ProveOobMint
  readonly dispatch: (persona: string, req: ProveHttpRequest) => Promise<RecordedProveExchange>
  /** Kernel attestation of the round as it stands, awaiting `rung` inside the round's ONE drain window. */
  readonly attest: (rung: OobCarrierRung) => Promise<ProveOobRoundAttestation>
  /** The round's personas relative to `actor`'s principal (the stored-sink planner's `principal_b` candidates). */
  readonly sinkPersonasOf: (actor: RecordedProveExchange) => readonly StoredSinkPersona[]
  readonly onCounter: (name: string) => void
}

/** Role tag of host-sent arms (never `probe` / `control`: the OOB assembly selects arms by broker custody). */
const HOST_ARM_ROLE_TAG = 'setup'

/** The resolved (handle-substituted, as sent) request planes of a recorded round exchange, lowercased. */
const planesOf = (e: RecordedProveExchange): string[] =>
  [e.pathAndQuery, ...Object.values(e.requestHeaders), e.requestBody ?? ''].map(v =>
    v.toLowerCase(),
  )
const carries = (e: RecordedProveExchange, token: string): boolean =>
  planesOf(e).some(v => v.includes(token))

/**
 * The round's probe carriage: the newest non-readback exchange carrying exactly one live mint, plus the `afterRead`
 * hops recorded after it (`stored_flow`: the create -> trigger flow's trigger / readback hops; none: `single_hop`).
 */
type ProbeCarriage =
  | {
      readonly kind: 'single_hop' | 'stored_flow'
      readonly exchange: RecordedProveExchange
      readonly mint: ProveOobMint
      readonly followUps: readonly RecordedProveExchange[]
    }
  | { readonly kind: 'none' | 'ambiguous' | 'create_bound_trigger' }
type CarriedProbe = Extract<ProbeCarriage, { readonly exchange: RecordedProveExchange }>
const isCarried = (c: ProbeCarriage): c is CarriedProbe =>
  c.kind === 'single_hop' || c.kind === 'stored_flow'
/** Role tag of a replayed stored-flow trigger hop (the OOB trigger lineage binds `afterRead` hops). */
const TRIGGER_ROLE_TAG = 'afterRead'

function probeCarriage(port: OobHostArmPort): ProbeCarriage {
  const live = port.mints().filter(m => m.carrier !== 'inert')
  const xs = port.exchanges()
  const at = xs.findLastIndex(e => e.roleTag !== 'afterRead' && live.some(m => carries(e, m.token)))
  const exchange = xs[at]
  if (!exchange) return { kind: 'none' }
  const carried = live.filter(m => carries(exchange, m.token))
  if (carried.length !== 1) return { kind: 'ambiguous' }
  const followUps = xs.slice(at + 1).filter(e => e.roleTag === TRIGGER_ROLE_TAG)
  if (followUps.length === 0) return { kind: 'single_hop', exchange, mint: carried[0]!, followUps }
  // A verbatim trigger replay re-addresses the ORIGINAL created object when the trigger carries a value the create
  // (or an earlier trigger) returned: the host never re-resolves ids, so such a flow stays a script-side control.
  if (
    followUps.some((t, i) => triggerCarriesResponseValue(t, [exchange, ...followUps.slice(0, i)]))
  )
    return { kind: 'create_bound_trigger' }
  return { kind: 'stored_flow', exchange, mint: carried[0]!, followUps }
}

/** String / number scalar leaves of a JSON document; `null` = unreadable past the verify leaf-depth ceiling. */
function valueLeaves(json: unknown): string[] | null {
  if (json === undefined || json === null) return []
  try {
    return scalarLeaves(json).flatMap(([, v]) => (typeof v === 'boolean' ? [] : [String(v)]))
  } catch (err) {
    if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
    return null
  }
}
/**
 * Whether trigger `t` carries, as an exact decoded path segment, query value, header value or JSON body leaf, a scalar
 * leaf one of `sources` returned in its response. An unreadable plane counts as carrying one (fail closed: no replay).
 */
function triggerCarriesResponseValue(
  t: RecordedProveExchange,
  sources: readonly RecordedProveExchange[],
): boolean {
  const returned = new Set<string>()
  for (const src of sources) {
    const leaves = valueLeaves(src.responseJson ?? tryParseJson(src.responseBody))
    if (leaves === null) return true
    for (const v of leaves) returned.add(v)
  }
  const [path = '', query = ''] = t.pathAndQuery.split('?', 2)
  const body = valueLeaves(tryParseJson(t.requestBody))
  if (body === null) return true
  const sent = [
    ...path.split('/').filter(Boolean).map(decodeURIComponentSafe),
    ...new URLSearchParams(query).values(),
    ...Object.values(t.requestHeaders),
    ...body,
  ]
  return sent.some(v => returned.has(v))
}

/**
 * The probe's raw script request replayed with ONLY the live carrier swapped for `to`: its sandbox handle and its
 * verbatim / URL-encoded value (every other handle re-resolves exactly as on the original send).
 */
function swappedReplay(
  e: RecordedProveExchange,
  from: { readonly value: string; readonly handle: string | null },
  to: string,
  role: string,
): ProveHttpRequest {
  const pairs: [string, string][] = [
    [from.value, to],
    [encodeURIComponent(from.value), encodeURIComponent(to)],
    ...(from.handle ? [[from.handle, to] as [string, string]] : []),
  ]
  const swap = (t: string): string => pairs.reduce((acc, [a, b]) => acc.split(a).join(b), t)
  return {
    method: e.method,
    url: swap(e.rawRequestUrl),
    headers: Object.fromEntries(Object.entries(e.rawRequestHeaders).map(([k, v]) => [k, swap(v)])),
    body: e.rawRequestBody === undefined ? undefined : swap(e.rawRequestBody),
    ...replayProveWireBody(e, swap),
    role,
  }
}

/** Who sends a replayed stored-flow trigger hop: its recorded actor, or the stored-sink armer's `principal_b`. */
type TriggerPersona =
  | { readonly kind: 'recorded' }
  | { readonly kind: 'override'; readonly persona: string }
const RECORDED_TRIGGER: TriggerPersona = Object.freeze({ kind: 'recorded' })

/**
 * Replay the carriage with `next` swapped in, then (stored flow) each recorded trigger hop in order, swapped alike and
 * sent as `trigger` names; true iff the recorded create carries `next` and no longer the probe token. An override
 * persona never replays a flow whose script set its own credential header (nothing is sent): the replay would carry
 * the recorded caller's credential under `principal_b`'s name.
 */
async function replayWith(
  port: OobHostArmPort,
  c: CarriedProbe,
  next: ProveOobMint,
  trigger: TriggerPersona,
): Promise<boolean> {
  if (trigger.kind === 'override' && [c.exchange, ...c.followUps].some(hasCallerAuthHeaders)) {
    port.onCounter(`${STORED_SINK_COUNTER}.rejected.write_carries_caller_auth_headers`)
    return false
  }
  const from = { value: c.mint.value, handle: port.handleOf(c.mint) }
  const sent = await port.dispatch(
    c.exchange.actorPersona,
    swappedReplay(c.exchange, from, next.value, HOST_ARM_ROLE_TAG),
  )
  if (!carries(sent, next.token) || carries(sent, c.mint.token)) return false
  for (const t of c.followUps) {
    const persona = trigger.kind === 'override' ? trigger.persona : t.actorPersona
    await port.dispatch(persona, swappedReplay(t, from, next.value, TRIGGER_ROLE_TAG))
  }
  return true
}

/** A host arm's mint: the run broker's carrier, or the API-misuse refusal naming the base it lacks. */
export type OobArmMint =
  | { readonly kind: 'minted'; readonly mint: ProveOobMint }
  | { readonly kind: 'refused'; readonly why: string }

/** Mint `carrier` on the run broker; a refusal is counted, any other failure throws. */
function mintArm(port: OobHostArmPort, carrier: ProveOobCarrier, counter: string): OobArmMint {
  try {
    return { kind: 'minted', mint: port.mint(carrier) }
  } catch (err) {
    if (!(err instanceof ProveSandboxApiMisuseError)) throw err
    port.onCounter(`${counter}.unminted`)
    return { kind: 'refused', why: err.message }
  }
}

/** The probe's fresh live carrier after its brokered inert control, or the step that left the round unarmed. */
type BrokeredControl =
  | { readonly kind: 'brokered'; readonly mint: ProveOobMint }
  | {
      readonly kind: 'unarmed'
      readonly reason: 'probe_not_replayable' | 'unminted' | 'not_carried'
    }

const unarmedControl = (
  reason: Extract<BrokeredControl, { kind: 'unarmed' }>['reason'],
): BrokeredControl => ({ kind: 'unarmed', reason })

/** Broker the missing inert control, then re-run the probe on a fresh live carrier. */
async function brokerInertControl(
  port: OobHostArmPort,
  trigger: TriggerPersona,
): Promise<BrokeredControl> {
  const c = probeCarriage(port)
  if (!isCarried(c)) {
    port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_skipped`)
    return unarmedControl('probe_not_replayable')
  }
  const inert = mintArm(port, 'inert', 'coding_prove.oob.inert_autobroker')
  if (inert.kind === 'refused') return unarmedControl('unminted')
  if (!(await replayWith(port, c, inert.mint, trigger))) {
    port.onCounter('coding_prove.oob.inert_autobroker.not_carried')
    return unarmedControl('not_carried')
  }
  // Kernel control-first (K4 and the causal `TWIN_FIRST` order alike, P2-2B-Pre-5k5): the control's single hop, or its
  // create + trigger, must end before the probe's first arm starts, so the probe (flow) re-runs after the control on a
  // fresh live mint of its own carrier (the newest live carrier is the probe).
  const live = mintArm(port, c.mint.carrier, 'coding_prove.oob.inert_autobroker')
  if (live.kind === 'refused') return unarmedControl('unminted')
  if (!(await replayWith(port, c, live.mint, trigger))) {
    port.onCounter('coding_prove.oob.inert_autobroker.probe_rerun_not_carried')
    return unarmedControl('not_carried')
  }
  port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_probe_rerun`)
  port.onCounter('coding_prove.oob.inert_control_brokered')
  return { kind: 'brokered', mint: live.mint }
}

/** Escalate a blind-webhook rejection through the OOB auto-armer ladder (single-hop and stored-flow probes). */
async function escalateBlindWebhook(
  port: OobHostArmPort,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const c = probeCarriage(port)
  if (!isCarried(c)) {
    port.onCounter(`coding_prove.auto_armer.oob_escalation.${c.kind}_skipped`)
    return rejected
  }
  const escalation = {
    internalSentinel: port.internalSentinel,
    addressClass: port.addressClass,
    mint: (carrier: ProveOobCarrier) =>
      mintArm(port, carrier, `coding_prove.auto_armer.oob_escalation.${carrier}`),
    replay: (mint: ProveOobMint) => replayWith(port, c, mint, RECORDED_TRIGGER),
    attest: (mint: ProveOobMint) => port.attest({ kind: 'minted', mint }),
    onCounter: port.onCounter,
  }
  return escalateOobArms(escalation, c.mint.carrier, rejected)
}

/**
 * Stored-sink `retrigger_as` (`choreography/stored-sink.ts`): a committed stored flow whose trigger rode the
 * creating actor (`trigger_is_actor`) or whose control ran no trigger (`oob_control_trigger_missing`) is re-sequenced
 * control-first (`inert -> live`), each create sent as its recorded actor (`principal_a`) and every trigger hop as
 * `principal_b`, then re-attested inside the round's ONE drain window. A re-attested rejection moves on to the next
 * planned principal; the last one stands when none confirms. Any other rejection is relayed verbatim.
 */
async function retriggerAsPrincipalB(
  port: OobHostArmPort,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const c = probeCarriage(port)
  // A committed create: `2xx`, or the kernel's same-origin `302` / `303` Post-Redirect-Get (as a browser planting write).
  const committed = c.kind === 'stored_flow' && plantingWriteCommitOf(c.exchange) !== null
  const write = committed ? c.exchange : null
  const plan = planStoredSinkArm({
    rejectCode: rejected.reasonCode,
    write,
    personas: write === null ? [] : port.sinkPersonasOf(write),
    surface: { kind: 'oob', triggers: committed ? c.followUps : [] },
  })
  if (plan.kind === 'declined') {
    port.onCounter(`${STORED_SINK_COUNTER}.declined.${plan.reason}`)
    return rejected
  }
  let standing = rejected
  for (const step of plan.steps) {
    // Browser render / replant steps never plan on an OOB surface.
    if (step.kind !== 'retrigger_as') continue
    const control = await brokerInertControl(port, { kind: 'override', persona: step.persona })
    if (control.kind === 'unarmed') {
      port.onCounter(`${STORED_SINK_COUNTER}.rejected.${control.reason}`)
      continue
    }
    const next = await port.attest({ kind: 'minted', mint: control.mint })
    if (next.kind === 'drain_rejected') {
      port.onCounter(`${STORED_SINK_COUNTER}.rejected.${oobRoundDrainReject(next.witness)[0]}`)
      continue
    }
    port.onCounter(
      `${STORED_SINK_COUNTER}.${next.kind === 'rejected' ? `rejected.${next.reasonCode}` : 'confirmed'}`,
    )
    if (next.kind !== 'rejected') return next
    // The causal kernel's verdict over the re-sequenced round (a clean twin's `oob_no_connection_hit` included).
    standing = next
    // This principal's trigger did call back, only externally: the escalation ladder replays exactly this flow.
    if (next.reasonCode === OOB_EXTERNAL_BLIND_WEBHOOK_ONLY) break
  }
  return standing
}

/** The host-arm I/O of one escalating round (the probe carriage, single-hop or stored flow, is resolved by the caller). */
export interface OobEscalationPort {
  readonly internalSentinel: () => InternalSentinelPort
  readonly addressClass: () => OobAddressClass
  /** Mint `carrier` on the run broker (the caller counts a refusal). */
  readonly mint: (carrier: ProveOobCarrier) => OobArmMint
  /** Replay the probe with `mint` swapped in; true iff the recorded arm carries it and no longer the probe token. */
  readonly replay: (mint: ProveOobMint) => Promise<boolean>
  /** Re-settle the round on the rung's own `mint`, inside its ONE drain window (a rung never reopens it). */
  readonly attest: (mint: ProveOobMint) => Promise<ProveOobRoundAttestation>
  readonly onCounter: (name: string) => void
}

/**
 * Escalate a blind-webhook rejection of a probe flow that carried `probeCarrier`: walk the planned rungs, each a
 * fresh broker mint replayed in the probe's place then re-settled by the kernel; the first non-rejected verdict wins.
 */
export async function escalateOobArms(
  port: OobEscalationPort,
  probeCarrier: ProveOobCarrier,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const att = attestOobAddressClass(port.addressClass())
  const plan = planOobEscalation(probeCarrier, port.internalSentinel(), att)
  if (plan.kind === 'declined') {
    port.onCounter(`coding_prove.auto_armer.oob_escalation_declined.${plan.reason}`)
    return rejected
  }
  const refusals: string[] = []
  for (const step of plan.steps) {
    const counter = `coding_prove.auto_armer.oob_escalation.${step}`
    const minted = port.mint(step)
    if (minted.kind === 'refused') {
      refusals.push(`${step}: ${minted.why}`)
      continue
    }
    const { mint } = minted
    if (!(await port.replay(mint))) {
      port.onCounter(`${counter}.not_carried`)
      continue
    }
    port.onCounter('coding_prove.auto_armer.oob_escalation_sent')
    const next = await port.attest(mint)
    // A rung whose own carrier base cannot route (`drain_rejected`) moves on to the next rung, like a rejection.
    if (next.kind === 'drain_rejected') {
      port.onCounter(`${counter}.${oobRoundDrainReject(next.witness)[0]}`)
      continue
    }
    if (next.kind !== 'rejected') return next
    port.onCounter(`${counter}.${next.reasonCode}`)
  }
  // Every rung rejected: the round settles on the kernel's own verdict over the script's probe. A rung the broker
  // refused to mint was never tried, so the hint names it.
  return refusals.length === 0
    ? rejected
    : { ...rejected, hint: `${rejected.hint} Host escalation not minted: ${refusals.join(' ')}` }
}

/**
 * Settle an OOB round with host arms: the plain kernel attestation, then (only on the rejection codes above) an
 * auto-brokered inert control, the stored-sink `principal_b` re-trigger, and the auto-armer escalation ladder. Any
 * other verdict is relayed verbatim.
 */
export async function attestOobRoundWithHostArms(
  port: OobHostArmPort,
): Promise<ProveOobRoundAttestation> {
  let out = await port.attest({ kind: 'script' })
  if (out.kind === 'rejected' && out.reasonCode === 'oob_control_missing') {
    const control = await brokerInertControl(port, RECORDED_TRIGGER)
    if (control.kind === 'brokered') out = await port.attest({ kind: 'minted', mint: control.mint })
  }
  if (out.kind === 'rejected') out = await retriggerAsPrincipalB(port, out)
  if (out.kind === 'rejected' && out.reasonCode === OOB_EXTERNAL_BLIND_WEBHOOK_ONLY)
    return escalateBlindWebhook(port, out)
  return out
}
