/**
 * `oob-custody` causal windows and boundary attribution (pure, sync, fail-closed; C94-W1-K2).
 *
 *   - Stored (2nd-order create -> trigger) causality ({@link verifyStoredTriggerWindow}): the probe callback window
 *     opens at the host-recorded probe trigger hop (`[triggerStartedAtMs, triggerEndedAtMs + grace]`), every
 *     confirming-protocol probe callback before that trigger vetoes (a create-time fetch is not the stored flow), and
 *     the inert control must have run its own trigger ({@link verifyControlTriggerWindow}) with the collector watching
 *     its token silent over the asymmetric superset `[controlCreateStartedAtMs, controlTriggerEndedAtMs + grace]`, AND
 *     for at least the probe's create-relative (from the control create's end) and trigger-relative latencies, stored
 *     before the probe callback and watched through it: a create-time, delayed or wall-clock background fetcher that
 *     reached the probe would have reached the control inside its watch (R3-05 reviews: asymmetric create -> trigger
 *     gaps, slow control creates, periodic passes). Each trigger hop starts after its arm's create completed.
 *   - Closed address-class attestation ({@link attestOobAddressClass}): the host's raw per-base private / public facts
 *     classified into one closed ADT; only a public external base with a private internal base lets a blind
 *     `internal_hit` confirm, and a co-hosted private internal base admits only the followed-redirect tier, and only
 *     beside a refused direct-internal control ({@link directInternalRefused}; else the by-design fetcher).
 *   - Per-probe sentinel exemption ({@link probeExclusiveSentinel}): an `internal_hit` inside the control watch stays
 *     attributable to the probe only when its token is a per-probe sentinel absent (with the live token) from every
 *     control plane, and either the stored control ran entirely before the probe create (control-first) or, first
 *     order, a live-token `redirect_served` hop outside the control watch named it and strictly precedes the hit. The
 *     live token's own hop never qualifies (a control action can re-fetch the stored probe URL without carrying its
 *     token), nor does the run-shared IMDS sentinel.
 */
import { hash } from 'node:crypto'
import {
  hostInstantOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from './host-order.ts'
import type { RoleName } from '../ir/oracle-invariants-types.ts'
import { custodyWitness, isOpaqueCustodyValue } from './custody-token.ts'
import { hexRunsOf } from './plane-decode.ts'

/** Host-verified raw address class of the external callback / internal sentinel bases (`null` = unknown). */
export interface OobAddressClass {
  readonly externalIsPrivate: boolean | null
  readonly internalIsPrivate: boolean | null
}

/**
 * Closed attestation of the broker's address classes. `disjoint_public_external_private_internal`: a blind
 * `internal_hit` can confirm. `cohosted_private_internal`: the internal base is private but the external base is not
 * attested public (only redirect / IMDS tiers). `cohosted_public_internal`: the internal base is publicly routable.
 * `unattested`: the internal base class is unknown.
 */
export type OobAddressClassAttestation =
  | 'disjoint_public_external_private_internal'
  | 'cohosted_private_internal'
  | 'cohosted_public_internal'
  | 'unattested'

export function attestOobAddressClass(
  a: OobAddressClass | null | undefined,
): OobAddressClassAttestation {
  if (!a || typeof a !== 'object') return 'unattested'
  if (a.internalIsPrivate === false) return 'cohosted_public_internal'
  if (a.internalIsPrivate !== true) return 'unattested'
  return a.externalIsPrivate === false
    ? 'disjoint_public_external_private_internal'
    : 'cohosted_private_internal'
}

/**
 * Host-attested privilege of the carrier's writer: the role the host's auth custody stamped on the exchange that wrote
 * the carrier (`HostExchangeFact.actorPrivilege`, never worker prose). `null` = unattested (no persona custody).
 */
export type OobCarrierWriterPrivilege = RoleName | null
/** The carrier-writer custody every `OobCarrierArm` carries (required: a producer that cannot attest it passes null). */
export interface OobCarrierWriter {
  /** Host-attested role of the actor whose exchange wrote this carrier (`null` = unattested; gates Tier B service). */
  readonly carrierWriterPrivilege: OobCarrierWriterPrivilege
}

/** Closed tier of {@link OobCarrierWriterPrivilege}; a value outside the closed role ADT fails closed (`unattested`). */
type OobCarrierWriterTier = 'unprivileged' | 'privileged' | 'unattested'
function carrierWriterTier(p: OobCarrierWriterPrivilege | undefined): OobCarrierWriterTier {
  switch (p) {
    case 'viewer':
    case 'member':
      return 'unprivileged'
    case 'admin':
    case 'owner':
      return 'privileged'
    case null:
    case undefined:
      return 'unattested'
    default:
      return exhaustedWriter(p)
  }
}
const exhaustedWriter = (_: never): 'unattested' => 'unattested'

/**
 * Blind internal-sentinel tier the attested address class admits (`redirectFollowed` / `directInternalRefused` are
 * only read when co-hosted, `writer` only when disjoint). A followed broker 3xx alone is still the by-design fetcher
 * shape (an admin "test provider" endpoint fetches any URL it is given, the redirect's private target included): the
 * redirect tier also needs a host-attested refused direct-internal control ({@link directInternalRefused}). A blind
 * disjoint `internal_hit` is a boundary crossing only when a host-attested NON-privileged actor wrote the carrier: a
 * privileged admin pointing a by-design internal webhook / integration at a private URL is the product working, and an
 * unattested writer cannot be told apart from it (fail closed).
 */
export function addressClassTier(
  att: OobAddressClassAttestation,
  redirectFollowed: () => boolean,
  directInternalRefused: () => boolean,
  writer: () => OobCarrierWriterPrivilege | undefined,
): AddressClassTier {
  switch (att) {
    case 'disjoint_public_external_private_internal':
      return disjointWriterTier(carrierWriterTier(writer()))
    case 'cohosted_private_internal':
      if (!redirectFollowed()) return 'oob_internal_address_class_unattested'
      return directInternalRefused()
        ? 'internal_redirect_boundary'
        : 'oob_redirect_direct_internal_unrefused'
    case 'cohosted_public_internal':
    case 'unattested':
      return 'oob_internal_address_class_unattested'
    default:
      return exhausted(att)
  }
}

function disjointWriterTier(w: OobCarrierWriterTier): AddressClassTier {
  switch (w) {
    case 'unprivileged':
      return 'internal_service_boundary'
    case 'privileged':
      return 'oob_internal_writer_privileged'
    case 'unattested':
      return 'oob_internal_writer_unattested'
    default:
      return exhaustedWriterTier(w)
  }
}
const exhaustedWriterTier = (_: never): 'oob_internal_writer_unattested' =>
  'oob_internal_writer_unattested'

/** The co-hosted / unattested address-class and carrier-writer rejects `addressClassTier` returns. */
export type AddressClassReject =
  | 'oob_internal_address_class_unattested'
  | 'oob_redirect_direct_internal_unrefused'
  | 'oob_internal_writer_privileged'
  | 'oob_internal_writer_unattested'
export type AddressClassTier =
  | 'internal_service_boundary'
  | 'internal_redirect_boundary'
  | AddressClassReject
/** The tiers `addressClassTier` admits (everything else is an {@link AddressClassReject}). */
export const admittedTier = (
  t: AddressClassTier,
): t is 'internal_service_boundary' | 'internal_redirect_boundary' =>
  t === 'internal_service_boundary' || t === 'internal_redirect_boundary'
/** The {@link AddressClassReject} reasons (the oracle's boundary reason table). */
export const ADDRESS_CLASS_REASONS: Readonly<Record<AddressClassReject, string>> = Object.freeze({
  oob_internal_address_class_unattested:
    'blind internal_hit without address-class disjointness or a followed broker 3xx to an unsent private sentinel',
  oob_redirect_direct_internal_unrefused:
    'followed broker 3xx on a co-hosted base without a refused, silent direct-internal twin (by-design fetcher shape)',
  oob_internal_writer_privileged:
    'blind disjoint internal_hit from a carrier a privileged actor wrote (by-design admin internal webhook shape)',
  oob_internal_writer_unattested:
    'blind disjoint internal_hit from a carrier whose writer privilege the host did not attest as non-privileged',
})

/** Compile-time exhaustiveness; a value outside the closed ADT fails closed at runtime. */
const exhausted = (_: never): 'oob_internal_address_class_unattested' =>
  'oob_internal_address_class_unattested'

/**
 * Connection-level transports that witness a real server-side connect: HTTP(S) callbacks and the broker's raw internal
 * TCP sentinel. A transport alone never confirms (Tier A / Tier B still gate); DNS resolution never does.
 */
export const CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https', 'tcp'])
/** HTTP-family protocols only (IMDS metadata endpoints and 3xx hops speak HTTP(S), never raw TCP). */
export const isHttpProtocol = (protocol: string): boolean =>
  protocol === 'http' || protocol === 'https'
export const sha256Hex = (s: string): string => hash('sha256', s, 'hex')
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0
/** A host clock instant as a host-order arm (receipts, callbacks and span bounds share the one host ms clock). */
const instant = (ms: number): ClockArm => ({ span: hostInstantOf(ms), timestampMs: ms })
/** C78-W3C: instant `a` at or before `b` (`host-order.ts` comparator, an equal ms ties; operands are `okMs` sums). */
export const atOrBefore = (a: number, b: number): boolean =>
  legacyClockBefore(instant(a), instant(b))
export const inClosedWindow = (at: number, open: number, close: number): boolean =>
  atOrBefore(open, at) && atOrBefore(at, close)

/** One host-recorded trigger hop of a stored (create -> trigger) arm: any status, body-less `204` included. */
export interface OobTriggerHopFact {
  readonly exchangeId: string
  readonly origin: string
  readonly startedAtMs: number
  readonly endedAtMs: number
}

/**
 * Host trigger lineage of the probe (absent = `first_order`). `stored_trigger`: the probe's token rode only its create
 * exchange and `probeTrigger` is the host-recorded hop that fired it; `controlTrigger` is the inert control's own
 * trigger hop, `null` when the control never ran one (fails closed as `oob_control_trigger_missing`).
 */
export type OobTriggerEvidence =
  | { readonly kind: 'first_order' }
  | {
      readonly kind: 'stored_trigger'
      readonly probeTrigger: OobTriggerHopFact
      readonly controlTrigger: OobTriggerHopFact | null
    }

/** The arm fields the causal windows read (an `OobCarrierArm` structurally). */
interface WindowArm {
  readonly exchangeId: string
  readonly origin: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly observedUntilMs: number
  readonly oobHits: readonly {
    readonly token: string
    readonly protocol: string
    readonly receivedAtMs: number
  }[]
}

/** The probe callback window `[openMs, endMs + grace]`; `stored` carries the bound trigger pair (null = 1st order). */
export interface OobProbeWindow {
  readonly openMs: number
  readonly endMs: number
  readonly stored: {
    readonly probeTrigger: OobTriggerHopFact
    readonly controlTrigger: OobTriggerHopFact | null
  } | null
}

export type OobTriggerWindowResult =
  | { readonly code: 'ok'; readonly window: OobProbeWindow }
  | { readonly code: 'oob_malformed_input' | 'oob_out_of_window'; readonly reason: string }

/** A well-formed hop of `arm`: host-timed, on the arm's origin, distinct from `others` (exchange ids). */
function hopOk(h: OobTriggerHopFact, arm: WindowArm, others: readonly string[]): boolean {
  if (!h || typeof h !== 'object' || typeof h.exchangeId !== 'string' || h.exchangeId.length === 0)
    return false
  if (!okMs(h.startedAtMs) || !okMs(h.endedAtMs) || h.endedAtMs < h.startedAtMs) return false
  if (others.includes(h.exchangeId)) return false
  // Exact host-recorded origin (both sides come from the same fact-log field; any difference fails closed).
  return h.origin === arm.origin
}

/** The hop was sent at/after its arm's create completed: a trigger in flight with the create stored nothing yet. */
const afterCreate = (h: OobTriggerHopFact, arm: WindowArm): boolean =>
  atOrBefore(arm.endedAtMs, h.startedAtMs)

/**
 * The probe's causal callback window. First order: `[probe sent, probe ended + grace]`. Stored trigger: the window
 * opens at the probe trigger hop and ends at its end (never before the create's), and any confirming-protocol
 * callback on the probe token before the trigger was sent vetoes (`oob_out_of_window`): it was a create-time fetch.
 */
export function verifyStoredTriggerWindow(
  trigger: OobTriggerEvidence | null | undefined,
  probe: WindowArm,
): OobTriggerWindowResult {
  const firstOrder = { openMs: probe.startedAtMs, endMs: probe.endedAtMs, stored: null }
  if (trigger === null || trigger === undefined) return { code: 'ok', window: firstOrder }
  const malformed = { code: 'oob_malformed_input', reason: 'trigger lineage is malformed' } as const
  if (typeof trigger !== 'object') return malformed
  if (trigger.kind === 'first_order') return { code: 'ok', window: firstOrder }
  if (trigger.kind !== 'stored_trigger') return malformed
  const pt = trigger.probeTrigger
  if (!hopOk(pt, probe, [probe.exchangeId]) || !afterCreate(pt, probe)) return malformed
  const ct = trigger.controlTrigger
  if (ct !== null && (!ct || typeof ct !== 'object' || ct.exchangeId === pt.exchangeId))
    return malformed
  const early = probe.oobHits.some(
    h =>
      Boolean(h) &&
      typeof h === 'object' &&
      h.token === probe.token &&
      typeof h.protocol === 'string' &&
      CONFIRMING_PROTOCOLS.has(h.protocol.toLowerCase()) &&
      !atOrBefore(pt.startedAtMs, h.receivedAtMs),
  )
  if (early) {
    return {
      code: 'oob_out_of_window',
      reason:
        'a probe callback preceded the stored trigger hop (create-time fetch, not the trigger)',
    }
  }
  const endMs = Math.max(probe.endedAtMs, pt.endedAtMs)
  return {
    code: 'ok',
    window: { openMs: pt.startedAtMs, endMs, stored: { probeTrigger: pt, controlTrigger: ct } },
  }
}

export type OobControlWindowCode =
  | 'ok'
  | 'oob_malformed_input'
  | 'oob_control_trigger_missing'
  | 'oob_control_window_too_short'

export const CONTROL_WINDOW_REASONS: Readonly<Record<Exclude<OobControlWindowCode, 'ok'>, string>> =
  Object.freeze({
    oob_malformed_input: 'control trigger hop is malformed',
    oob_control_trigger_missing:
      'stored trigger flow: the inert control never ran its own trigger, so its silence proves nothing',
    oob_control_window_too_short:
      'control was watched for less time than the probe callback took (or short of its trigger + grace)',
  })

/**
 * The inert control was watched long enough for a callback at `atMs` to count. First order (unchanged): the watch
 * spans at least the probe's callback latency from the control's send. Stored trigger: the control ran its own trigger
 * after its create completed; its watch spans the probe's create-relative latency measured from the control create's
 * END (a fetcher timed from either end of the create cannot reach the probe while the control watch has already
 * closed, however slow the control create); its token was watched silent over
 * `[controlCreateStartedAtMs, controlTriggerEndedAtMs + grace]` and for at least the probe's trigger-relative latency
 * after its own trigger; every control action completed before the probe create was sent (control-first); and it
 * was watched through the probe callback + grace (a wall-clock or queue-drain pass reaching the probe reaches the
 * control stored before it). The probe's own per-probe sentinel receipts inside that extended watch are attributed by
 * {@link probeExclusiveSentinel}.
 */
export function verifyControlTriggerWindow(
  w: OobProbeWindow,
  ctrl: WindowArm,
  probe: WindowArm,
  graceMs: number,
  atMs: number,
): OobControlWindowCode {
  const latency = atMs - probe.startedAtMs
  if (w.stored === null)
    return ctrl.observedUntilMs - ctrl.startedAtMs < latency ? 'oob_control_window_too_short' : 'ok'
  const { probeTrigger: pt, controlTrigger: ct } = w.stored
  if (pt.exchangeId === ctrl.exchangeId) return 'oob_malformed_input'
  if (ct === null) return 'oob_control_trigger_missing'
  if (!hopOk(ct, ctrl, [ctrl.exchangeId, probe.exchangeId, pt.exchangeId]))
    return 'oob_malformed_input'
  // A control trigger sent before the control create completed fired nothing: no trigger ran over a stored control.
  if (!afterCreate(ct, ctrl)) return 'oob_control_trigger_missing'
  if (ctrl.observedUntilMs - ctrl.endedAtMs < latency) return 'oob_control_window_too_short'
  const silentThrough = atOrBefore(ct.endedAtMs + graceMs, ctrl.observedUntilMs)
  const latencyCovered = ctrl.observedUntilMs - ct.startedAtMs >= atMs - pt.startedAtMs
  // Control-first: every control action (create + trigger) completed before the probe create was sent, so no fetch
  // timed from an earlier probe-side hop the host did not forward can outlast the control's floors.
  const controlFirst = atOrBefore(ct.endedAtMs, probe.startedAtMs)
  // A wall-clock (periodic / queue-drain) pass that reached the probe at `atMs` reaches the control stored before it
  // within the same grace: the control must be watched through `atMs + grace`.
  const passCovered = atOrBefore(atMs + graceMs, ctrl.observedUntilMs)
  return silentThrough && latencyCovered && controlFirst && passCovered
    ? 'ok'
    : 'oob_control_window_too_short'
}

/** The broker receipt fields attribution reads (an `OobBoundaryReceipt` structurally). */
export interface OobSentinelReceipt {
  readonly token: string
  readonly receiptKind: string
  readonly protocol: string
  readonly receivedAtMs: number
  readonly servedSecretSha256: string
}

const at = (r: OobSentinelReceipt): ClockArm => instant(r.receivedAtMs)
const strictlyBefore = (a: OobSentinelReceipt, b: OobSentinelReceipt): boolean =>
  strictlyBeforeByHostOrder(at(a), at(b), legacyClockBefore)

/**
 * Strict per-probe exemption from the shared-sentinel control-overlap veto for a validated receipt `r` (`hops` = the
 * validated `redirect_served` receipts on the live token; `watch` = the control's closed watch). Always: `r` is an
 * `internal_hit` on an unreserved per-probe sentinel token (never the live token, never the run-shared IMDS sentinel,
 * never a hop), and the live and sentinel tokens are absent from every control request / response plane (every
 * decoded view). Then either (stored trigger, `storedControlFirst`) every control action completed before the probe
 * create was sent, so no control action can have caused a fetch of a URL that did not exist yet, and a background pass
 * fetching stored URLs would have hit the silent control inside the extended watch; or (first order) a live-token hop
 * outside the control watch, at/after the probe's HTTP callback, named the sentinel (digest = sha256 of the token) and
 * strictly precedes the hit (host order). Every other receipt keeps the overlap veto.
 */
export function probeExclusiveSentinel(
  r: OobSentinelReceipt,
  hops: readonly OobSentinelReceipt[],
  liveToken: string,
  watch: { readonly openMs: number; readonly closeMs: number },
  controlPlanes: readonly string[],
  httpHitAt: number | null,
  storedControlFirst: boolean,
): boolean {
  if (r.receiptKind !== 'internal_hit' || r.token === liveToken || httpHitAt === null) return false
  if (!printableSentinelToken(r.token)) return false
  if (!custodyWitness(controlPlanes, liveToken, 'absence')) return false
  if (!custodyWitness(controlPlanes, r.token, 'absence')) return false
  if (storedControlFirst) return true
  return hops.some(
    d =>
      d.receiptKind === 'redirect_served' &&
      d.token === liveToken &&
      d.servedSecretSha256 === sha256Hex(r.token) &&
      !inClosedWindow(d.receivedAtMs, watch.openMs, watch.closeMs) &&
      atOrBefore(httpHitAt, d.receivedAtMs) &&
      strictlyBefore(d, r),
  )
}

const isUnreservedTokenCode = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x5a) ||
  (c >= 0x61 && c <= 0x7a) ||
  c === 0x2d ||
  c === 0x2e ||
  c === 0x5f ||
  c === 0x7e

/**
 * RFC 3986 unreserved ASCII sentinel token above the custody opaque floor (`isOpaqueCustodyValue`: >= 16 bytes,
 * >= 32 chars when pure hex): lossless through `plane-decode.ts` base64 / hex / latin1 views and immune to XML
 * named-entity or delimiter escaping.
 */
function printableSentinelToken(t: string): boolean {
  if (!isOpaqueCustodyValue(t)) return false
  for (let i = 0; i < t.length; i++) if (!isUnreservedTokenCode(t.charCodeAt(i))) return false
  return true
}

/**
 * Tier B outbound redirect (the internal sentinel base is attested private by the caller's address class): EVERY
 * `redirect_served` 3xx on the probe's callback arrived at/after `httpHitAt` (no pre-callback hop masking), and EVERY
 * `internal_hit` is an HTTP(S) fetch of an unreserved >=16-byte (>=32-char if pure hex) sentinel whose token the broker
 * named in a `redirect_served` hop strictly before the hit (digest = sha256(sentinel token); host order: an equal stamp
 * is no order) and that no request / control plane carries (as text or raw bytes across every decoded view): the
 * target learned it only from the broker's `Location`, so it followed a cross-listener hop into private space rather
 * than fetching a URL the requester supplied. Receipts are already validated by the caller.
 */
export function redirectFollowed(
  rs: readonly OobSentinelReceipt[],
  hits: readonly OobSentinelReceipt[],
  iso: readonly string[],
  httpHitAt: number,
): boolean {
  const callback = instant(httpHitAt)
  const hops = rs.filter(r => r.receiptKind === 'redirect_served')
  if (hops.length === 0 || !hops.every(r => legacyClockBefore(callback, at(r)))) return false
  const followed = (h: OobSentinelReceipt): boolean =>
    printableSentinelToken(h.token) &&
    isHttpProtocol(h.protocol.toLowerCase()) &&
    hops.some(d => d.servedSecretSha256 === sha256Hex(h.token) && strictlyBefore(d, h))
  return (
    hits.length > 0 &&
    hits.every(followed) &&
    hits.every(h => custodyWitness(iso, h.token, 'absence'))
  )
}

/**
 * Host-recorded direct-internal negative control of a co-hosted redirect proof: a structural twin of the probe (same
 * origin / method / route / carrier slot) that carried a fresh per-control private internal sentinel URL directly in
 * the slot (no broker hop). `listenerReceipts` is EVERY internal-sentinel listener receipt (any token, the bare base
 * included) the broker recorded over `[startedAtMs, observedUntilMs]`; `status` is the raw wire status.
 */
export interface OobDirectInternalControl {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly sentinelToken: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly observedUntilMs: number
  readonly requestText: string
  readonly status: number
  readonly listenerReceipts: readonly OobSentinelReceipt[]
}

/** Boundary-evidence slot of the direct-internal control (absent / `null` = by-design fetcher; fails closed). */
export interface OobDirectInternalEvidence {
  readonly directInternalControl?: OobDirectInternalControl | null
}

/** The oracle's evidence-bound probe twin check and its typed wire-status fold (kernel `TypedOutcome` view). */
export interface DirectInternalPorts {
  readonly sameShape: (c: OobDirectInternalControl, probe: DirectTwinArm) => boolean
  readonly fold: (status: number) => { readonly kind: string }
}

/** The probe / inert-control arm fields the refusal check reads (an `OobCarrierArm` structurally). */
interface DirectTwinArm {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
}

/** The boundary planes / receipts the refusal check reads (an `OobBoundaryEvidence` structurally). */
interface DirectBoundary extends OobDirectInternalEvidence {
  readonly imdsReceipts?: readonly { readonly token: string }[]
  readonly probeRequestText: string
  readonly controlRequestText: string
}

const textField = (v: unknown): v is string => typeof v === 'string' && v.length > 0

/** The direct request was refused on the wire: forbidden, or a 400 / 422 validation refusal (never 401 / 429 / 404). */
function wireRefused(o: { readonly kind: string }): boolean {
  if (o.kind === 'forbidden') return true
  return o.kind === 'refused' && 'refusal' in o && o.refusal === 'validation'
}

/**
 * Refused direct-internal control (fail closed on any gap): a structural twin of the probe (`ports.sameShape`, an
 * exchange distinct from the probe / inert control) whose per-control unreserved sentinel token (distinct from every
 * probe token / receipt) rode its request plane and no probe / control plane; the wire refused it ({@link wireRefused}:
 * never an auth drift, throttle, not-found, 5xx or 2xx); and the internal listener stayed silent on every token but
 * the probe's own redirect-named sentinels over a watch covering the control's end + grace AND the probe's own
 * send-to-internal-hit latency from the control's send. A by-design fetcher (it fetches any URL it is given) reaches
 * the direct sentinel too, so only a filter that refuses direct private access yet follows a 3xx into it passes.
 */
export function directInternalRefused(
  b: DirectBoundary,
  probe: DirectTwinArm,
  ctrl: { readonly exchangeId: string; readonly token: string },
  hits: readonly OobSentinelReceipt[],
  graceMs: number,
  ports: DirectInternalPorts,
): boolean {
  const c = b.directInternalControl
  if (!c || typeof c !== 'object' || !textField(c.exchangeId)) return false
  const shape = [c.origin, c.method, c.pathTemplate, c.carrierSlot]
  if (!shape.every(textField) || !ports.sameShape(c, probe)) return false
  if (c.exchangeId === probe.exchangeId || c.exchangeId === ctrl.exchangeId) return false
  const t = c.sentinelToken
  if (typeof t !== 'string' || !printableSentinelToken(t)) return false
  const probeTokens = [probe.token, ctrl.token, ...(b.imdsReceipts ?? []).map(r => r?.token)]
  if (probeTokens.includes(t) || typeof c.requestText !== 'string') return false
  if (!custodyWitness([c.requestText], t, 'presence')) return false
  if (!custodyWitness([b.probeRequestText, b.controlRequestText], t, 'absence')) return false
  if (!okMs(c.startedAtMs) || !okMs(c.endedAtMs) || !okMs(c.observedUntilMs)) return false
  if (!atOrBefore(c.startedAtMs, c.endedAtMs) || !atOrBefore(c.endedAtMs, c.observedUntilMs))
    return false
  if (hits.length === 0) return false
  const latency = Math.max(...hits.map(h => h.receivedAtMs)) - probe.startedAtMs
  if (!Number.isSafeInteger(latency) || latency < 0) return false
  if (!atOrBefore(c.endedAtMs + graceMs, c.observedUntilMs)) return false
  if (!atOrBefore(c.startedAtMs + latency, c.observedUntilMs)) return false
  const own = new Set(hits.map(h => h.token))
  const rs: unknown = c.listenerReceipts
  if (!Array.isArray(rs) || !rs.every(r => plainObject(r) && own.has(r.token as string)))
    return false
  return Number.isSafeInteger(c.status) && wireRefused(ports.fold(c.status))
}

/** A plain JSON object (no array, no exotic prototype). */
export const plainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' &&
  v !== null &&
  !Array.isArray(v) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(v))

/** A decoded plane's 32-char hex or 16-byte raw window hashing to a served sentinel digest (the plane held it). */
export const heldSecretIn =
  (digests: ReadonlySet<string>) =>
  (view: string): boolean => {
    for (const run of hexRunsOf(view))
      for (let k = 0; k + 32 <= run.length; k++)
        if (digests.has(sha256Hex(run.slice(k, k + 32)))) return true
    const bytesHex = Buffer.from(view, 'latin1').toString('hex')
    for (let k = 0; k + 32 <= bytesHex.length; k += 2)
      if (digests.has(sha256Hex(bytesHex.slice(k, k + 32)))) return true
    return false
  }
