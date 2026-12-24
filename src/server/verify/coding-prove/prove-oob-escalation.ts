/**
 * Host OOB host-arms + Tier-B escalator for `CodingProveHost` OOB rounds (C94 M3, `layer: verify`, host-only).
 *
 *   - Missing inert control: when the kernel rejects `oob_control_missing`, the host mints an inert twin on the
 *     run broker and replays the probe exchange with ONLY the live carrier value swapped for it (same persona, route
 *     and slot), then re-settles. A stored (create -> trigger) probe replays its recorded `afterRead` trigger hops after
 *     the swapped create, so the control runs its own trigger; the kernel requires the control to finish before the
 *     probe starts, so the probe flow then re-runs on a fresh live mint of the same carrier after the control. A
 *     trigger that carries a value the create (or an earlier trigger) returned is never replayed: a verbatim replay
 *     would re-address the original object, so that flow keeps its script-side control diagnostic.
 *   - Blind-webhook escalation: when the kernel rejects `oob_external_blind_webhook_only` (the target demonstrably
 *     fetched the live callback but no boundary was attested), the host replays the probe flow (create, then any stored
 *     trigger hops) through the OOB
 *     auto-armer ladder (`auto-armer/families/oob.ts`: Tier A `live -> json`, then Tier B `redirect -> imds ->
 *     internal` gated by the socket-verified internal sentinel); the first kernel-confirmed step wins. Every carrier
 *     value is a broker mint (zero hand-written link-local / internal URLs), and every verdict is the untouched kernel's.
 *
 * The host-arm I/O (mint, dispatch, attest) arrives as an explicit {@link OobHostArmPort}: this module never imports
 * the dispatch or custody runtime, so `prove-oob-custody.ts` may import its diagnostics without an import cycle.
 */
import { isPrivateOrInternalHost } from '../../boundary/transport/canary-broker-listeners.ts'
import { decodeURIComponentSafe } from '../../core/dedup/dedupe.ts'
import type { OobAddressClass } from '../../kernel/support/oob-custody-trigger.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { escalateOobArms } from './auto-armer/families/oob.ts'
import {
  planStoredSinkArm,
  STORED_SINK_COUNTER,
  hasCallerAuthHeaders,
  type StoredSinkPersona,
} from './auto-armer/families/stored-sink.ts'
import { plantingWriteCommitOf } from './prove-browser-planting-write.ts'
import type { InternalSentinelPort, ProveOobCarrier, ProveOobMint } from './prove-host-ports.ts'
import type { ProveOobRoundAttestation } from './prove-oob-custody.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { type ProveHttpRequest, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { replayProveWireBody } from './prove-wire-body.ts'
import { oobRoundDrainReject } from './oob-round-drain.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'

/** Operator knob naming the broker's isolated internal metadata base (the `carrier: 'imds'` prerequisite). */
export const IMDS_BASE_ENV = 'KOVO_OOB_IMDS_BASE_URL'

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
  /** Kernel attestation of the round as it stands, inside the round's ONE drain window (re-attests never reopen it). */
  readonly attest: () => Promise<ProveOobRoundAttestation>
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

/** Mint `carrier` on the run broker, or null when the broker cannot (an API-misuse refusal, counted). */
function mintOrNull(
  port: OobHostArmPort,
  carrier: ProveOobCarrier,
  counter: string,
): ProveOobMint | null {
  try {
    return port.mint(carrier)
  } catch (err) {
    if (!(err instanceof ProveSandboxApiMisuseError)) throw err
    port.onCounter(`${counter}.unminted`)
    return null
  }
}

async function brokerInertControl(port: OobHostArmPort, trigger: TriggerPersona): Promise<boolean> {
  const c = probeCarriage(port)
  if (!isCarried(c)) {
    port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_skipped`)
    return false
  }
  const inert = mintOrNull(port, 'inert', 'coding_prove.oob.inert_autobroker')
  if (!inert) return false
  if (!(await replayWith(port, c, inert, trigger))) {
    port.onCounter('coding_prove.oob.inert_autobroker.not_carried')
    return false
  }
  // Kernel control-first (K4 and the causal `TWIN_FIRST` order alike, P2-2B-Pre-5k5): the control's single hop, or its
  // create + trigger, must end before the probe's first arm starts, so the probe (flow) re-runs after the control on a
  // fresh live mint of its own carrier (the newest live carrier is the probe).
  const live = mintOrNull(port, c.mint.carrier, 'coding_prove.oob.inert_autobroker')
  if (!live) return false
  if (!(await replayWith(port, c, live, trigger))) {
    port.onCounter('coding_prove.oob.inert_autobroker.probe_rerun_not_carried')
    return false
  }
  port.onCounter(`coding_prove.oob.inert_autobroker.${c.kind}_probe_rerun`)
  port.onCounter('coding_prove.oob.inert_control_brokered')
  return true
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
      mintOrNull(port, carrier, `coding_prove.auto_armer.oob_escalation.${carrier}`),
    replay: (mint: ProveOobMint) => replayWith(port, c, mint, RECORDED_TRIGGER),
    attest: port.attest,
    onCounter: port.onCounter,
  }
  return escalateOobArms(escalation, c.mint.carrier, rejected)
}

/**
 * Stored-sink `retrigger_as` (`auto-armer/families/stored-sink.ts`): a committed stored flow whose trigger rode the
 * creating actor (`trigger_is_actor`) or whose control ran no trigger (`oob_control_trigger_missing`) is re-sequenced
 * control-first (`inert -> live`), each create sent as its recorded actor (`principal_a`) and every trigger hop as
 * `principal_b`, then re-attested inside the round's ONE drain window. Any other rejection is relayed verbatim.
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
  for (const step of plan.steps) {
    // Browser render / replant steps never plan on an OOB surface.
    if (step.kind !== 'retrigger_as') continue
    if (!(await brokerInertControl(port, { kind: 'override', persona: step.persona }))) {
      port.onCounter(`${STORED_SINK_COUNTER}.rejected.not_carried`)
      continue
    }
    const next = await port.attest()
    if (next.kind === 'drain_rejected') {
      port.onCounter(`${STORED_SINK_COUNTER}.rejected.${oobRoundDrainReject(next.witness)[0]}`)
      continue
    }
    port.onCounter(
      `${STORED_SINK_COUNTER}.${next.kind === 'rejected' ? `rejected.${next.reasonCode}` : 'confirmed'}`,
    )
    // The causal kernel's verdict over the re-sequenced round (a clean twin's `oob_no_connection_hit` included).
    return next
  }
  return rejected
}

/**
 * Settle an OOB round with host arms: the plain kernel attestation, then (only on the rejection codes above) an
 * auto-brokered inert control, the stored-sink `principal_b` re-trigger, and the auto-armer escalation ladder. Any
 * other verdict is relayed verbatim.
 */
export async function attestOobRoundWithHostArms(
  port: OobHostArmPort,
): Promise<ProveOobRoundAttestation> {
  let out = await port.attest()
  if (out.kind === 'rejected' && out.reasonCode === 'oob_control_missing') {
    if (await brokerInertControl(port, RECORDED_TRIGGER)) out = await port.attest()
  }
  if (out.kind === 'rejected') out = await retriggerAsPrincipalB(port, out)
  if (out.kind === 'rejected' && out.reasonCode === 'oob_external_blind_webhook_only')
    return escalateBlindWebhook(port, out)
  return out
}

/**
 * `oob_external_blind_webhook_only`: name the K4 boundary tier this broker can actually mint for the next round, the
 * `carrier: 'redirect'` hop for a redirect-following webhook, and `egress_exfil` for a webhook that delivers data.
 */
export function blindWebhookDiagnostic(sentinel: InternalSentinelPort): string {
  const egress =
    " If the webhook delivers another principal's data to the callback, prove it with the egress_exfil oracle " +
    '(victimCanary + oobCanary) instead: a by-design webhook fetch alone is no oob_custody boundary.'
  return sentinel.kind === 'bound'
    ? 'A callback alone proves no boundary. If the target fetches but never echoes, re-run the probe with ' +
        "kovo.mint('oobCanary', { carrier: 'imds' }) (internal metadata sentinel, Tier B; carrier: 'internal' for " +
        "a fetcher that POSTs or appends its own path; carrier: 'redirect' for a webhook that follows a 3xx: the " +
        'broker redirects it into a host-held private sentinel); if it echoes the ' +
        "fetched body, keep the live / carrier: 'json' readback and bind the echoing read with kovo.bind({ afterRead: res })." +
        egress
    : 'A callback alone proves no boundary, and this broker has no isolated internal metadata base ' +
        `(${IMDS_BASE_ENV}), so carrier: 'imds' / 'redirect' are unavailable: prove a readback instead (the target ` +
        "must echo the fetched body; use carrier: 'json' for JSON-only importers, kovo.bind({ afterRead: res }) for a later read)." +
        egress
}

/**
 * `oob_internal_address_class_unattested`: the host-verified address class the kernel read (raw facts, never a verdict
 * input). A blind internal sentinel hit proves a boundary only across disjoint bases, so a private / unknown external
 * callback base (a target that can reach the broker's own network) leaves the secret readback as the only route.
 */
export function internalAddressClassDiagnostic(
  addressClass: OobAddressClass | null | undefined,
): string {
  const fact = (v: boolean | null | undefined): string => (v === undefined ? 'null' : String(v))
  return (
    `externalIsPrivate=${fact(addressClass?.externalIsPrivate)}, ` +
    `internalIsPrivate=${fact(addressClass?.internalIsPrivate)}: a blind internal sentinel hit confirms only when ` +
    'the broker attests a non-private external callback base and a private internal base. Prove a readback ' +
    "instead: have the target echo the carrier: 'internal' response body (directly or on a kovo.bind({ afterRead: res }) read)."
  )
}

/** Structured `http(s)` URL leaves of a probe's request (`leafDepthExceeded`: the JSON body nests past the ceiling). */
export interface OobProbeUrlLeaves {
  readonly urls: readonly URL[]
  readonly leafDepthExceeded: boolean
}

/**
 * A leaf as an `http(s)` URL: verbatim, then percent-decoded (a URL-encoded URL value; `+` / `&` stay literal and a
 * malformed escape stays as-is, so decoding never throws); `[]` when neither parses.
 */
function httpUrlsOfLeaf(leaf: string): URL[] {
  const raw = leaf.trim()
  const escaped = raw.replaceAll('&', '%26').replaceAll('+', '%2B')
  const decoded = [...new URLSearchParams(`v=${escaped}`).values()]
  return [...new Set([raw, ...decoded])].flatMap(v => {
    const url = URL.canParse(v) ? new URL(v) : null
    return url && (url.protocol === 'http:' || url.protocol === 'https:') ? [url] : []
  })
}

/**
 * Candidate diagnostic URLs a probe carried, read from structured request leaves only (never a free-text scrape): the
 * path suffix after each segment, the string leaves of the universal Operation IR args (`decodeProtocolRequest`:
 * decoded query values, JSON body leaves with `\/` already unescaped by `JSON.parse`, form values, multipart fields),
 * a JSON-valued string leaf's own leaves, and the whole body as one leaf. Args nested past
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` contribute no leaves and are surfaced as `leafDepthExceeded` (never silently dropped).
 */
export function oobProbeUrlLeaves(
  probe: Pick<
    HostExchangeFact,
    'origin' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'rawRequestBody'
  >,
): OobProbeUrlLeaves {
  let leafDepthExceeded = false
  const stringLeaves = (json: unknown): string[] => {
    try {
      return scalarLeaves(json).flatMap(([, v]) => (typeof v === 'string' ? [v] : []))
    } catch (err) {
      if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
      leafDepthExceeded = true
      return []
    }
  }
  const body = probe.rawRequestBody ?? ''
  const { args } = decodeProtocolRequest({
    origin: probe.origin,
    method: probe.method,
    path: probe.pathAndQuery,
    // An unrecorded header plane decodes the request line and body only (diagnostic URL leaves, never a verdict).
    ...(probe.requestHeaders !== null ? { headers: probe.requestHeaders } : {}),
    ...(body ? { body } : {}),
  })
  const q = probe.pathAndQuery.indexOf('?')
  const segments = (q < 0 ? probe.pathAndQuery : probe.pathAndQuery.slice(0, q)).split('/')
  const leaves = [
    ...segments.map((_, i) => segments.slice(i).join('/')),
    ...stringLeaves(args).flatMap(v => {
      const json = tryParseJson(v)
      return json === undefined ? [v] : stringLeaves(json)
    }),
    body,
  ]
  const urls = new Map(leaves.flatMap(httpUrlsOfLeaf).map(u => [u.href, u]))
  return { urls: [...urls.values()], leafDepthExceeded }
}

/**
 * The loopback / internal fact (`''` unless it applies): a structured path / query / body leaf of the probe
 * (`oobProbeUrlLeaves`) is an `http(s)` URL whose
 * host is loopback / private / internal (`isPrivateOrInternalHost === true`) and whose origin is no live mint's origin
 * (the target's own loopback origin included: a self-fetch is invisible too). The broker observes callbacks only on
 * its minted URLs, so a fetch of a hand-written internal URL is invisible to it: name the host internal sentinel.
 */
export function handWrittenInternalUrlFact(
  live: readonly ProveOobMint[],
  probe: Readonly<HostExchangeFact> | undefined,
  sentinel: InternalSentinelPort,
): string {
  if (!probe) return ''
  const minted = new Set(
    live.flatMap(m => (URL.canParse(m.value) ? [new URL(m.value).origin] : [])),
  )
  const leaves = oobProbeUrlLeaves(probe)
  const depthFact = leaves.leafDepthExceeded
    ? 'probeBodyLeafDepthExceeded=true: the probe JSON body nests past the verify leaf-depth ceiling, so its URL ' +
      'leaves were not inspected. '
    : ''
  const origins = [
    ...new Set(
      leaves.urls.flatMap(u => (isPrivateOrInternalHost(u.hostname) === true ? [u.origin] : [])),
    ),
  ].filter(o => !minted.has(o))
  if (origins.length === 0) return depthFact
  const instead =
    sentinel.kind === 'bound'
      ? "send kovo.mint('oobCanary', { carrier: 'internal' }) (internal service sentinel; carrier: 'imds' for the " +
        'metadata path) in its place, then re-run. '
      : "carrier: 'internal' / 'imds' need an isolated internal base this broker lacks, so prove the internal " +
        'fetch through a readback the target echoes (kovo.bind({ afterRead: res })) instead. '
  return (
    `${depthFact}probeInternalUrlUnminted=${origins.join(', ')}: the probe carried a loopback / internal URL that is not a ` +
    'host OOB canary; the broker observes callbacks only on its minted relay / sentinel URLs, so a fetch of a ' +
    `hand-written internal URL is never observed: ${instead}`
  )
}
