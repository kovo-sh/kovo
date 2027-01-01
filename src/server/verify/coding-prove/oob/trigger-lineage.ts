/**
 * Host OOB probe lineage (`layer: verify`, pure): what an OOB round's live probe carried and what followed it.
 *
 *   - Carriage: the request planes of a recorded exchange and the live mints whose token rides them.
 *   - 2-step readback: the host-timed span + planes of the probe's `role: 'afterRead'` reads (`oobProbeReadbackOf`).
 *   - 2nd-order (stored) trigger lineage (C94 M3 / W1-K2): a create -> trigger flow carries each token only in its arm's
 *     create exchange, so the kernel arm window ends at the create (`endedAtMs + grace`). When the probe's earliest
 *     confirming callback lands past that window, the host forwards (never re-anchors) the host-recorded trigger hop
 *     that started at/before the callback (`204` / body-less triggers included: timing, not bodies, binds them) and
 *     the inert control's own trigger hop as the kernel's `trigger` lineage; the kernel (`oob-custody-trigger.ts`)
 *     verifies the asymmetric windows itself. The control arm's watch is stated as the broker's attested silence
 *     through max(`controlTriggerEndedAtMs + grace`, control create end + probe latency, probe callback + grace);
 *     the kernel also requires the control's create + trigger to precede the probe create. A callback that precedes
 *     every trigger hop (a create-time prefetcher draining late) or outlives the bound trigger's grace forwards
 *     nothing: the kernel input stays create-anchored (fail closed). A control without its own trigger is forwarded
 *     as such (`oob_control_trigger_missing`).
 *   - Raw host facts for a rejected round's hint (`inertMintDiagnostic`, `noHitCallbackBaseDiagnostic`, ...), never a
 *     verdict input.
 */
import { isLoopbackLiteral } from '../../../core/ports/floor-and-load.ts'
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import type {
  OobAddressClass,
  OobTriggerEvidence,
  OobTriggerHopFact,
} from '../../../kernel/support/oob-custody-trigger.ts'
import type { FactBinaryCustody } from '../../../kernel/fact-graph/types.ts'
import {
  type DecodedSentinelScan,
  scanDecodedSentinel,
  sentinelForms,
} from '../../../kernel/support/decoded-sentinel-scan.ts'
import { assertNever } from '../../../run-status.ts'
import type { InternalSentinelPort, ProveOobMint } from '../prove-host-ports.ts'
import {
  type OobCarrierArm,
  type OobCustodyInput,
  type OobInertControlEligibility,
  type OobProbeReadback,
  type OobReadbackBodies,
  recordedBodyScan,
  requestText,
} from './causal-assembly.ts'
import { factEndMs, factStartMs, OOB_CONFIRMING_PROTOCOLS } from './custody-snapshot.ts'
import { scrubRelayedHex } from './relayed-hex-scrub.ts'

/**
 * Every request-plane value of a recorded exchange (path + query, headers, body), lowercased. An unrecorded header plane
 * (systemic-7f3a7c1298) contributes no header values: a carried mint is evidence, so the round reads fewer carriers.
 */
export const requestPlanes = (f: Readonly<HostExchangeFact>): string[] =>
  [f.pathAndQuery, ...Object.values(f.requestHeaders ?? {}), f.rawRequestBody ?? ''].map(v =>
    v.toLowerCase(),
  )

/** Live mints whose token rides a request plane of `fact` (lowercased, as `requestPlanes` lowercases). */
export const carriedMints = (
  live: readonly ProveOobMint[],
  fact: Readonly<HostExchangeFact>,
): ProveOobMint[] => live.filter(m => requestPlanes(fact).some(v => v.includes(m.token)))

/** Callback latency of the probe arm's first confirming post-send hit (`Infinity` when it has none). */
export const probeLatencyMs = (probe: Pick<OobCarrierArm, 'oobHits' | 'startedAtMs'>): number =>
  Math.min(...confirmingHitsMs(probe)) - probe.startedAtMs

/** Receipt times of the arm's confirming-protocol callbacks at/after its send. */
const confirmingHitsMs = (arm: Pick<OobCarrierArm, 'oobHits' | 'startedAtMs'>): number[] =>
  arm.oobHits
    .filter(h => OOB_CONFIRMING_PROTOCOLS.has(h.protocol.toLowerCase()))
    .map(h => h.receivedAtMs)
    .filter(ms => ms >= arm.startedAtMs)

/**
 * The probe's 2-step `afterRead` readback for the kernel: host span (earliest start .. latest end) and request planes
 * of the recorded readback exchanges plus the caller's (relay-scrubbed) `body`. Null without a body or host timing,
 * so the kernel only ever widens the Tier A window on a host-timed readback.
 */
export function oobProbeReadbackOf(
  facts: readonly Readonly<HostExchangeFact>[],
  body: string,
): OobProbeReadback | null {
  const startedAtMs = Math.min(...facts.map(factStartMs))
  const endedAtMs = Math.max(...facts.map(factEndMs))
  if (
    !body ||
    facts.length === 0 ||
    !Number.isSafeInteger(startedAtMs) ||
    !Number.isSafeInteger(endedAtMs)
  )
    return null
  return {
    startedAtMs,
    endedAtMs,
    requestText: facts.map(requestText).join('\n'),
    responseText: body,
  }
}

/** The round's readback exchanges by the arm each pairs to (the pairing rule of {@link afterReadBodies}). */
function pairedReadbacks(
  facts: readonly Readonly<HostExchangeFact>[],
  readbackRefs: readonly string[],
  probeId: string,
  controlId: string | undefined,
) {
  const readbacks = new Set(readbackRefs)
  const probe: Readonly<HostExchangeFact>[] = []
  const control: Readonly<HostExchangeFact>[] = []
  let arm: Readonly<HostExchangeFact>[] | null = null
  for (const f of facts) {
    if (f.exchangeId === probeId) arm = probe
    else if (arm !== probe && controlId !== undefined && f.exchangeId === controlId) arm = control
    else if (arm && readbacks.has(f.exchangeId) && f.rawResponseBody) arm.push(f)
  }
  return { probe, control }
}

/**
 * Whether the control arm's own answers (its response, then its readbacks) show the probe's readback secret: the first
 * that is not provably clean decides. Names why a round's control credits nothing; the kernel scans for itself.
 */
export function controlAnswerScan(
  a: {
    readonly facts: readonly Readonly<HostExchangeFact>[]
    readonly readbackRefs: readonly string[]
    readonly binaryCustody: (exchangeId: string) => FactBinaryCustody | null
  },
  input: OobCustodyInput,
): DecodedSentinelScan | null {
  const controlId = input.inertControl?.exchangeId
  const own = a.facts.find(f => f.exchangeId === controlId)
  const secret = input.boundary?.readback?.responseSecret
  if (own === undefined || secret === undefined) return null
  const { control } = pairedReadbacks(a.facts, a.readbackRefs, input.probe.exchangeId, controlId)
  const forms = sentinelForms(secret)
  const scans = [own, ...control].map(f =>
    scanDecodedSentinel(
      recordedBodyScan(f, a.binaryCustody(f.exchangeId)),
      f.responseHeaders,
      forms,
    ),
  )
  return scans.find(s => s.kind !== 'absent') ?? scans[0]!
}

/** The raw fact of a control answer nothing could read through (`''` for a readable one), never a verdict input. */
export const opaqueControlFact = (scan: DecodedSentinelScan | null): string =>
  scan?.kind === 'opaque'
    ? `controlResponse=opaque (${scan.why}): the inert control's answer could not be read through, so it never ` +
      'shows the fetched body absent. Send the control and the probe to an endpoint that answers in text. '
    : ''

/**
 * 2-step readback bodies in round order: every recorded `role: 'afterRead'` response starting after the probe pairs
 * to the probe (`probeReadback`), even past a later inert control (`probe -> control -> afterRead` is the probe's read);
 * only a read between a preceding inert control and the probe pairs to the control (`controlReadbackBody`). Fail
 * closed: a 128-bit hex value the round requests carried, whole or split, is blanked (a relay proves no fetch).
 */
export function afterReadBodies(
  facts: readonly Readonly<HostExchangeFact>[],
  readbackRefs: readonly string[],
  probeId: string,
  controlId: string | undefined,
): OobReadbackBodies {
  const planes = facts.flatMap(requestPlanes)
  const { probe, control } = pairedReadbacks(facts, readbackRefs, probeId, controlId)
  const bodies = (fs: readonly Readonly<HostExchangeFact>[]): string =>
    fs.map(f => scrubRelayedHex(f.rawResponseBody ?? '', planes)).join('\n')
  return {
    probeReadback: oobProbeReadbackOf(probe, bodies(probe)),
    controlReadbackBody: control.length > 0 ? bodies(control) : null,
  }
}

/** Where an independent inert control goes (single-hop and multi-step create -> trigger rounds alike). */
const INERT_ARM_HINT =
  "Send it bare in its OWN control exchange (kovo.control(fn)) on the probe's route + slot; for a create -> trigger flow run " +
  "the control arm's create (inert token) and its trigger before the probe arm's create (live URL) and trigger."

/**
 * `oob_control_missing` diagnostic straight from the assembly's token-free eligibility (the same carrier scan the
 * kernel arms came from); never echoes a minted token or a target response.
 */
export function inertMintDiagnostic(
  mints: readonly ProveOobMint[],
  eligibility: OobInertControlEligibility,
): string {
  if (!mints.some(m => m.carrier === 'inert'))
    return `No inert control was minted. Mint one with carrier: "inert". ${INERT_ARM_HINT}`
  switch (eligibility.kind) {
    case 'not_sent':
      return `An inert control was minted but never sent in a recorded request. ${INERT_ARM_HINT}`
    case 'live_minted':
      return (
        `The only other carrier (slot ${eligibility.slot}) was minted live. Mint the control with ` +
        `carrier: "inert" and send it verbatim; a 400/403 reject is valid. ${INERT_ARM_HINT}`
      )
    case 'probe_exchange_only':
      return `The inert control rode the probe exchange itself (slot ${eligibility.slot}). ${INERT_ARM_HINT}`
    case 'no_live_carrier':
      return 'No host-minted live carrier was recorded, so no inert control could be paired with a probe.'
    case 'selected':
      return `An inert control arm was assembled from exchange ${eligibility.exchangeId}.`
    default:
      return assertNever(eligibility, 'OobInertControlEligibility')
  }
}

/** One host-recorded trigger hop after an arm's create: any status (a `204` / empty-body trigger is kept). */
export interface OobTriggerHop extends OobTriggerHopFact {
  readonly status: number | null
}

/** Why a stored trigger could not be bound (the kernel input then stays create-anchored). */
export type OobTriggerUnboundReason =
  | 'callback_before_trigger'
  | 'callback_after_trigger_window'
  | 'control_trigger_missing'
  | 'control_silence_unobserved'

/**
 * `first_order`: the earliest confirming callback lands inside the create-anchored window (or none exists): nothing
 * to forward. `stored_trigger_bound`: `probeTrigger` / `controlTrigger` were forwarded as the kernel `trigger`
 * lineage; the control token was watched silent through `controlSilentUntilMs`. `control_silence_pending`: everything
 * binds but the broker watch over the control token has not yet reached that floor (`waitMs` more). `unbound`: fail
 * closed.
 */
export type OobTriggerLineage =
  | { readonly kind: 'first_order' }
  | {
      readonly kind: 'stored_trigger_bound'
      readonly probeTrigger: OobTriggerHop
      readonly controlTrigger: OobTriggerHop
      readonly controlSilentUntilMs: number
    }
  | { readonly kind: 'control_silence_pending'; readonly waitMs: number }
  | { readonly kind: 'unbound'; readonly reason: OobTriggerUnboundReason }

/**
 * The recorded trigger hops (`triggerRefs`) after `armId` in round order, stopping at `stopId` (the other arm's
 * create when it follows). Only host-timed hops (safe-integer start / end) can bind a window.
 */
export function triggerHopsAfter(
  facts: readonly Readonly<HostExchangeFact>[],
  triggerRefs: ReadonlySet<string>,
  armId: string,
  stopId: string | null,
): OobTriggerHop[] {
  const hops: OobTriggerHop[] = []
  let open = false
  for (const f of facts) {
    if (f.exchangeId === armId) open = true
    else if (open && f.exchangeId === stopId) break
    else if (open && triggerRefs.has(f.exchangeId)) {
      const startedAtMs = factStartMs(f)
      const endedAtMs = factEndMs(f)
      if (Number.isSafeInteger(startedAtMs) && Number.isSafeInteger(endedAtMs))
        hops.push({
          ...{ exchangeId: f.exchangeId, origin: f.origin, status: f.status },
          ...{ startedAtMs, endedAtMs },
        })
    }
  }
  return hops
}

/** The trigger lineage of an assembled `oob_custody` input plus the (possibly re-anchored) input itself. */
export interface OobLineageBinding {
  readonly input: OobCustodyInput
  readonly lineage: OobTriggerLineage
}

/**
 * Bind (or refuse) the 2nd-order trigger lineage of an assembled `oob_custody` input (see the module doc).
 * `controlWatchUntilMs` is the broker's raw watch close over the control token (never the kernel arm's possibly
 * clipped `observedUntilMs`); every control callback up to it is already in the control arm's `oobHits`.
 */
export function bindStoredTriggerLineage(a: {
  readonly input: OobCustodyInput
  readonly facts: readonly Readonly<HostExchangeFact>[]
  readonly triggerRefs: readonly string[]
  readonly graceMs: number
  readonly controlWatchUntilMs: number | null
}): OobLineageBinding {
  const { input, graceMs } = a
  const probe = input.probe
  const unchanged = (lineage: OobTriggerLineage): OobLineageBinding => ({ input, lineage })
  const hits = confirmingHitsMs(probe)
  if (hits.length === 0) return unchanged({ kind: 'first_order' })
  const firstHitMs = Math.min(...hits)
  if (firstHitMs <= probe.endedAtMs + graceMs) return unchanged({ kind: 'first_order' })
  const order = new Map(a.facts.map((f, i) => [f.exchangeId, i]))
  const ctrl = input.inertControl ?? null
  const ctrlFirst =
    ctrl !== null && (order.get(ctrl.exchangeId) ?? -1) < (order.get(probe.exchangeId) ?? -1)
  const refs = new Set(a.triggerRefs)
  const probeHops = triggerHopsAfter(
    a.facts,
    refs,
    probe.exchangeId,
    ctrlFirst ? null : (ctrl?.exchangeId ?? null),
  )
  const bound = probeHops.filter(t => t.startedAtMs <= firstHitMs).at(-1)
  if (!bound) return unchanged({ kind: 'unbound', reason: 'callback_before_trigger' })
  if (firstHitMs > bound.endedAtMs + graceMs)
    return unchanged({ kind: 'unbound', reason: 'callback_after_trigger_window' })
  const ctrlTrigger = ctrl
    ? triggerHopsAfter(a.facts, refs, ctrl.exchangeId, ctrlFirst ? probe.exchangeId : null).at(-1)
    : undefined
  const stored = (controlTrigger: OobTriggerHop | null): OobTriggerEvidence => ({
    kind: 'stored_trigger',
    probeTrigger: bound,
    controlTrigger,
  })
  if (!ctrl) return unchanged({ kind: 'unbound', reason: 'control_trigger_missing' })
  if (!ctrlTrigger)
    return {
      input: { ...input, trigger: stored(null) },
      lineage: { kind: 'unbound', reason: 'control_trigger_missing' },
    }
  // Kernel watch floor: the control's trigger + grace, its create END + the probe's create-relative latency, and the
  // probe callback + grace (a wall-clock / queue-drain pass); latency = the last confirming callback inside the bound
  // trigger window, so the kernel's HTTP-callback re-check is covered too. The kernel also requires the control's
  // create + trigger to have completed before the probe create (control-first).
  const lastHitMs = Math.max(...hits.filter(ms => ms <= bound.endedAtMs + graceMs))
  const controlSilentUntilMs = Math.max(
    ctrlTrigger.endedAtMs + graceMs,
    ctrl.endedAtMs + (lastHitMs - probe.startedAtMs),
    lastHitMs + graceMs,
  )
  if (a.controlWatchUntilMs === null || !Number.isSafeInteger(a.controlWatchUntilMs))
    return unchanged({ kind: 'unbound', reason: 'control_silence_unobserved' })
  if (a.controlWatchUntilMs < controlSilentUntilMs)
    return unchanged({
      kind: 'control_silence_pending',
      waitMs: controlSilentUntilMs - a.controlWatchUntilMs,
    })
  // The broker watched the control token through `controlWatchUntilMs` >= `controlSilentUntilMs` (every callback up
  // to it is already in `oobHits`); the arm states that attested silence, never past the raw watch.
  const control: OobCarrierArm = {
    ...ctrl,
    observedUntilMs: Math.max(ctrl.observedUntilMs, controlSilentUntilMs),
  }
  return {
    input: { ...input, inertControl: control, trigger: stored(ctrlTrigger) },
    lineage: {
      kind: 'stored_trigger_bound',
      probeTrigger: bound,
      controlTrigger: ctrlTrigger,
      controlSilentUntilMs,
    },
  }
}

/**
 * Raw host fact about a refused stored-trigger lineage (`''` when nothing was refused), never a verdict input: the
 * kernel window stayed anchored at the probe's create, so a late callback reads as out of window.
 */
export function oobTriggerLineageFact(lineage: OobTriggerLineage): string {
  switch (lineage.kind) {
    case 'first_order':
    case 'stored_trigger_bound':
      return ''
    case 'control_silence_pending':
      return (
        `storedTriggerLineage=control_silence_pending (${lineage.waitMs}ms short): the broker had not watched the ` +
        'inert control token through its trigger + grace before the drain closed. '
      )
    case 'unbound':
      return (
        `storedTriggerLineage=${lineage.reason}: the probe's callback landed past its create window and could not ` +
        "be bound to a recorded afterRead trigger hop (kovo.control('afterRead', fn)) that started before it, followed " +
        'by a silent inert ' +
        'control that ran its own create -> trigger first. '
      )
    default:
      return assertNever(lineage, 'OobTriggerLineage')
  }
}

/**
 * The control-watch time (ms > 0) an assembled OOB round still needs before it can settle: an asymmetric stored
 * trigger's control silence (`control_silence_pending`), or the causal leaf's latency coverage (the broker watch must
 * outlive the probe's first callback by that callback's own latency, else `oob_control_window_too_short`); else null.
 */
export function pendingControlWatchMs(settled: {
  readonly input: OobCustodyInput
  readonly lineage: OobTriggerLineage
}): number | null {
  const { probe } = settled.input
  const ms =
    settled.lineage.kind === 'control_silence_pending'
      ? settled.lineage.waitMs
      : probe.startedAtMs + 2 * probeLatencyMs(probe) - probe.observedUntilMs
  return Number.isFinite(ms) && ms > 0 ? Math.ceil(ms) : null
}

/** The per-round trigger-lineage counter (`stored_trigger_bound` only when the kernel input was re-anchored). */
export function lineageCounter(lineage: OobTriggerLineage): string {
  switch (lineage.kind) {
    case 'first_order':
      return 'coding_prove.oob.first_order'
    case 'stored_trigger_bound':
      return 'coding_prove.oob.stored_trigger_bound'
    case 'control_silence_pending':
      return 'coding_prove.oob.stored_trigger_unbound.control_silence_pending'
    case 'unbound':
      return `coding_prove.oob.stored_trigger_unbound.${lineage.reason}`
    default:
      return assertNever(lineage, 'OobTriggerLineage')
  }
}

/**
 * `oob_no_connection_hit` (0 broker callbacks): raw host facts about the round, never a verdict input.
 *
 *   - `probeRejectedHttpStatus=4xx, mintedCarrierScheme=<scheme>` when the kernel's probe exchange itself drew a 4xx.
 *   - The live callback bases: the secret-free origin of each live mint's substituted URL (the broker's effective
 *     callback base; token + path stripped), flagged when host-loopback, plus `loopbackFallback=true` when that loopback
 *     base was handed to a probe whose own target origin is NOT loopback (a containerized / remote target cannot route
 *     to it; a target on host loopback alongside the broker is the legitimate local case and gets no such fact).
 *   - `internalSentinelAvailable`: whether this broker can mint the internal carriers.
 *   - The blocks a configure-then-trigger flow puts its second request in, and the oracle of a target that opens files.
 */
export function noHitCallbackBaseDiagnostic(
  live: readonly ProveOobMint[],
  sentinel: InternalSentinelPort,
  probe: Readonly<HostExchangeFact> | undefined,
): string {
  // `protocol//host`, not `origin`: a non-special scheme (`tcp://`) has an opaque `'null'` origin.
  const baseOf = (u: URL): string => `${u.protocol}//${u.host}`
  const origins = [
    ...new Set(live.flatMap(m => (URL.canParse(m.value) ? [baseOf(new URL(m.value))] : []))),
  ]
  const loopback = origins.filter(o => isLoopbackLiteral(new URL(o).hostname))
  const probeHost = probe && URL.canParse(probe.origin) ? new URL(probe.origin).hostname : null
  const fallback = loopback.length > 0 && probeHost !== null && !isLoopbackLiteral(probeHost)
  const baseFact =
    `Live callback base(s) the target was given: ${origins.join(', ') || 'none recorded'}` +
    (loopback.length > 0 ? ` (host-loopback: ${loopback.join(', ')}).` : '.') +
    (fallback ? ` loopbackFallback=true, probeTargetOrigin=${probe?.origin}.` : '')
  return `${probeRejectionFact(live, probe)}${baseFact} ${internalSentinelFact(sentinel)} ${FOLLOW_UP_TRIGGER_HINT} ${FILE_BOUNDARY_PIVOT}`
}

/** Where the delivery request of a two-step flow goes, for an endpoint that only stores the callback URL. */
const FOLLOW_UP_TRIGGER_HINT =
  'If this endpoint only saves the URL and a second request triggers delivery, put that trigger in ' +
  "kovo.control('afterRead', () => trigger()) after the control and in " +
  'kovo.probe(() => configure(live), { after: () => trigger() }).'

/** Where a URL the target opens without calling back is proved: a `file:` URL never reaches a listener. */
const FILE_BOUNDARY_PIVOT =
  "If the target opens the URL itself and returns what it read, prove file_boundary instead: save 'file://' + s.path of " +
  "s = kovo.mint('fsSentinel', { webRoot }) and read the result back in kovo.probe."

const internalSentinelFact = (sentinel: InternalSentinelPort): string =>
  `internalSentinelAvailable=${sentinel.kind === 'bound'}.`

/** The proofs that can still settle a blind callback; a blind internal-service hit never does, in any block layout. */
const CONFIRMABLE_OOB_PATHS =
  'For a blind fetch use the metadata carrier, one state-changing request per block: ' +
  "await kovo.control(() => send(kovo.mint('oobCanary', { carrier: 'inert' }))), then " +
  "await kovo.probe(() => send(kovo.mint('oobCanary', { carrier: 'imds' }))). " +
  'Send both as a viewer, member or anonymous user: a readback or a metadata, internal or redirect hit never ' +
  'confirms when an admin or owner wrote the URL. ' +
  "If a response returns the fetched body, probe with a plain kovo.mint('oobCanary') and read that body back " +
  '(this readback settles only on a private callback base). ' +
  'If the target reads or writes a file, prove file_boundary instead.'

/** Fix of a control watch that also holds an internal-service receipt (`oob_internal_control_overlap`). */
export const INTERNAL_CONTROL_OVERLAP_HINT =
  "An internal-service hit landed inside the control's watch, which stays open past the probe: a blind internal or " +
  `redirect hit cannot confirm, and splitting or reordering the blocks does not change that. ${CONFIRMABLE_OOB_PATHS}`

/** Fix of a callback only an external listener saw; the metadata carrier is named only where this run can mint it. */
export const externalOnlyHint = (sentinel: InternalSentinelPort): string =>
  internalSentinelFact(sentinel) + (sentinel.kind === 'bound' ? ` ${CONFIRMABLE_OOB_PATHS}` : '')

/** The host-verified address class the kernel read (`oob_internal_address_class_unattested`), as raw facts. */
export const addressClassFact = (c: OobAddressClass | null | undefined): string =>
  `externalIsPrivate=${c?.externalIsPrivate ?? null}, internalIsPrivate=${c?.internalIsPrivate ?? null}.`

/** The 4xx probe-rejection fact (`''` unless the kernel's probe exchange drew a 4xx), naming the carried URL scheme. */
function probeRejectionFact(
  live: readonly ProveOobMint[],
  probe: Readonly<HostExchangeFact> | undefined,
): string {
  if (!probe || probe.status === null || probe.status < 400 || probe.status > 499) return ''
  const carried = carriedMints(live, probe)
  const schemes = [
    ...new Set(
      (carried.length > 0 ? carried : live).flatMap(m =>
        URL.canParse(m.value) ? [new URL(m.value).protocol.slice(0, -1)] : [],
      ),
    ),
  ]
  return `probeRejectedHttpStatus=${probe.status}, mintedCarrierScheme=${schemes.join('|') || 'unknown'}. `
}
