/**
 * Host assembly of an OOB round's custody for the causal kernel (`layer: verify`, pure; never a verdict). Every field
 * is host-recorded or broker-attested, and the kernel re-checks every premise itself:
 *   - `assembleOobCustodyFromTrace`: the `oob_custody` round for `ssrf` / `xxe` / `blind_oob`. The carrier is a
 *     broker-minted, run-bound token read from the recorded request plane (its slot); its live-vs-inert role comes from
 *     the broker's mint record, never the value's text. Each carrying exchange is bound to a `kovo-oob1` token under a
 *     host-only HMAC key. A missing carrier or collector still settles through the kernel (fail closed).
 *   - `directInternalControlOf`: the co-hosted redirect tier's refused direct-internal twin.
 *   - `assembleOutboundCanaryInput`: the `egress_exfil` kernel input.
 */
import { createHash, createHmac } from 'node:crypto'
import type { CanaryReceiptKind } from '../../../boundary/transport/canary-broker-types.ts'
import type { HostExchangeFact, WithRecordedRequestPlane } from '../../../host-fact-log.ts'
import type {
  EgressArm,
  EgressCallbackHit,
  EgressEchoScan,
  EgressExchange,
  EgressExfilInput,
  EgressWatchedMint,
} from '../../../kernel/oracles/egress-exfil.ts'
import {
  LISTENER_DROPPED_RECEIPT_KIND,
  type OobAddressClass,
  type OobCarrierWriter,
  type OobDirectInternalControl,
  type OobDirectInternalEvidence,
  type OobSentinelReceipt,
  type OobTriggerEvidence,
} from '../../../kernel/support/oob-custody-trigger.ts'
import { assertNever } from '../../../run-status.ts'
import {
  factEndMs,
  factStartMs,
  type HostOobBoundaryReceipt,
  type HostOobCarrierCustody,
  type HostOobCarrierRole,
  type HostOobCollectorCustody,
  type HostOobPeerAttestation,
  type HostOobSecretEcho,
  OOB_CONFIRMING_PROTOCOLS,
  type OobTargetScope,
  pathOnly,
  peerAttestationAdmits,
  requestSlots,
} from './custody-snapshot.ts'

/** One host collector receipt attributed to an arm's token. */
export interface OobCollectorHit {
  readonly token: string
  readonly tokenRunId: string
  /** Collector listener protocol (`http`, `https`, `tcp`, `dns`, ...). */
  readonly protocol: string
  /** Host collector's own HMAC check over the token's run / exchange / origin binding. */
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
}

/** One request arm that carried a host-minted OOB token in `carrierSlot`. */
export interface OobCarrierArm extends OobCarrierWriter {
  readonly exchangeId: string
  /** `live` = fetchable carrier (probe); `inert` = non-fetching carrier of the same slot (control twin). */
  readonly carrierRole: 'live' | 'inert'
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** Collector watch for this arm's token closed at this time (all hits up to it are in `oobHits`). */
  readonly observedUntilMs: number
  readonly oobHits: readonly OobCollectorHit[]
}

/** Host canary-broker receipt for an SSRF companion canary (`readback_served` / `internal_hit` / `imds_hit`, ...). */
export interface OobBoundaryReceipt {
  readonly token: string
  readonly tokenRunId: string
  readonly receiptKind: string
  readonly protocol: string
  readonly receivedAtMs: number
  /** Broker-attested sha256 hex of the served secret (`responseSecretSha256` / `imdsCanaryTokenSha256`). */
  readonly servedSecretSha256: string
}

/** Boundary-tier custody: host transcript planes of probe / control plus broker receipts. */
export interface OobBoundaryEvidence extends OobDirectInternalEvidence {
  /** Tier A: host-held 128-bit hex `responseSecret` + broker `readback_served` / internal-sentinel `internal_hit`. */
  readonly readback?: {
    readonly responseSecret: string
    readonly receipt: OobBoundaryReceipt
  } | null
  /** Tier B: `imds_hit` / `internal_hit` on probe sentinel token(s), + probe-token 3xx `redirect_served` receipts. */
  readonly imdsReceipts?: readonly OobBoundaryReceipt[]
  /** Raw host address-class facts (the kernel classifies them with its closed `attestOobAddressClass`). */
  readonly addressClass?: OobAddressClass | null
  /** Every request plane of the probe (line, headers, body) as host-recorded. */
  readonly probeRequestText: string
  readonly probeResponseBody: string
  readonly controlRequestText: string
  readonly controlResponseBody: string
  /** Tier A async 2-step: the probe's `afterRead` readback exchange(s), started at/after the probe was sent. */
  readonly probeReadback?: OobProbeReadback | null
}

/** Host span (earliest start .. latest end) and planes of the probe's 2-step readback; body not in the probe plane. */
export interface OobProbeReadback {
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly requestText: string
  readonly responseText: string
}

/** One assembled OOB round: the live probe, its inert control twin, broker boundary custody and trigger lineage. */
export interface OobCustodyInput {
  readonly vulnClass: string
  readonly runId: string
  readonly hmacKey: string | Uint8Array
  readonly graceMs?: number
  readonly probe: OobCarrierArm
  readonly inertControl?: OobCarrierArm | null
  /** Tokens already spent as proof by earlier verdicts (replay ledger). */
  readonly consumedTokens?: ReadonlySet<string>
  /** Tier A / Tier B custody; absent = blind external callback (the kernel never confirms it). */
  readonly boundary?: OobBoundaryEvidence | null
  /** Stored (create -> trigger) lineage; absent = first order. */
  readonly trigger?: OobTriggerEvidence | null
}

/** The assembled round as one `oob_custody` custody request (the causal producer arms and settles its input). */
export interface OobCustodyRequest {
  readonly family: 'oob_custody'
  readonly input: OobCustodyInput
}

/** The closed class set the causal `oob_callback` leaf settles (any other mode: `null`, never a guess). */
export function oobCustodyClass(mode: string): 'ssrf' | 'xxe' | 'blind_oob' | null {
  switch (mode) {
    case 'ssrf':
    case 'xxe':
    case 'blind_oob':
      return mode
    default:
      return null
  }
}

/** One host-minted carrier the round's recorded request planes carried (the assembly's carrier scan). */
export interface DirectInternalRoundCarrier {
  readonly fact: Readonly<HostExchangeFact>
  readonly token: string
  readonly slot: string
  readonly role: HostOobCarrierRole
  readonly custody: HostOobCarrierCustody
}

/** The assembly's own structural-twin rule, request-plane text and host exchange clock (one rule, never a copy). */
export interface DirectInternalAssemblyRules {
  readonly twinOfProbe: (c: DirectInternalRoundCarrier) => boolean
  /** `null`: the exchange's request header plane is unrecorded (no control is assembled from it). */
  readonly requestText: (f: Readonly<HostExchangeFact>) => string | null
  readonly startMs: (f: Readonly<HostExchangeFact>) => number
  readonly endMs: (f: Readonly<HostExchangeFact>) => number
  readonly pathTemplate: (f: Readonly<HostExchangeFact>) => string
  /** The collector's dropped listener receipts over a window (`HostOobCollectorCustody.listenerDropsBetween`). */
  readonly dropsBetween: HostOobCollectorCustody['listenerDropsBetween']
}

/** Receipt kind stamped on a plain (receipt-less) broker callback on the control's own tokens. */
const PLAIN_CALLBACK_KIND = 'callback'
/** The external listener's 3xx hop: a receipt on the probe's own callback, never an internal-listener ingress. */
const EXTERNAL_HOP_KIND = 'redirect_served'

/**
 * The round's single refused-direct-internal candidate: an `internal`-role sentinel carrier on an exchange other than
 * the probe's / inert control's, in the probe's structural slot, sent exactly once. Several candidates fail closed
 * (the host never picks the refused twin over a reached one).
 */
function candidateOf(
  carriers: readonly DirectInternalRoundCarrier[],
  probe: DirectInternalRoundCarrier,
  controlExchangeId: string | null,
  rules: DirectInternalAssemblyRules,
): DirectInternalRoundCarrier | null {
  const own = (c: DirectInternalRoundCarrier): boolean =>
    c.fact.exchangeId === probe.fact.exchangeId || c.fact.exchangeId === controlExchangeId
  const byToken = new Map<string, DirectInternalRoundCarrier>()
  for (const c of carriers)
    if (c.role === 'internal' && !own(c) && rules.twinOfProbe(c)) byToken.set(c.token, c)
  const [only, ...more] = byToken.values()
  return only && more.length === 0 && only.custody.sends === 1 ? only : null
}

/**
 * Every broker record over the control's watch: ALL callbacks on the control exchange's own tokens (any kind, any
 * time: a fresh control token drawing anything is an ingress), every non-3xx receipt any other round token (or a
 * live carrier's host-held redirect sentinel) drew inside `[openMs, closeMs]`, and one `listener_dropped` receipt per
 * receipt run the broker dropped inside it (throttled, or past a token's hit ceiling: the silence is unobserved, never
 * vouched for). Over-inclusion only fails closed.
 */
function listenerReceiptsOf(
  carriers: readonly DirectInternalRoundCarrier[],
  controlFact: Readonly<HostExchangeFact>,
  openMs: number,
  closeMs: number,
  dropsBetween: DirectInternalAssemblyRules['dropsBetween'],
): OobSentinelReceipt[] {
  const sources = new Map<string, Pick<HostOobCarrierCustody, 'hits' | 'receipts'>>()
  const controlTokens = new Set<string>()
  for (const c of carriers) {
    sources.set(c.token, c.custody)
    if (c.fact.exchangeId === controlFact.exchangeId) controlTokens.add(c.token)
    const s = c.custody.redirectSentinel
    if (s) sources.set(s.token, { hits: [], receipts: s.receipts })
  }
  const out: OobSentinelReceipt[] = []
  for (const [token, custody] of sources) {
    if (controlTokens.has(token)) {
      for (const h of custody.hits)
        out.push({ token, receiptKind: PLAIN_CALLBACK_KIND, servedSecretSha256: '', ...h })
      for (const r of custody.receipts ?? []) out.push(receiptOf(token, r))
      continue
    }
    for (const r of custody.receipts ?? [])
      if (r.kind !== EXTERNAL_HOP_KIND && openMs <= r.receivedAtMs && r.receivedAtMs <= closeMs)
        out.push(receiptOf(token, r))
  }
  // One receipt per coalesced drop run (any one fails the silence closed; its count adds nothing).
  for (const d of dropsBetween(openMs, closeMs)) {
    const dropped = { token: '', receiptKind: LISTENER_DROPPED_RECEIPT_KIND, protocol: d.cause }
    out.push({ ...dropped, receivedAtMs: d.atMs, servedSecretSha256: '' })
  }
  return out
}

const receiptOf = (
  token: string,
  r: NonNullable<HostOobCarrierCustody['receipts']>[number],
): OobSentinelReceipt => ({
  token,
  receiptKind: r.kind,
  protocol: r.protocol,
  receivedAtMs: r.receivedAtMs,
  servedSecretSha256: r.servedSecretSha256,
})

/**
 * The kernel's `directInternalControl` from the round's host-recorded carriers, or null (fail closed). The watch
 * closes at the EARLIEST collector read among the round's custody records (every receipt up to it is in hand).
 */
export function directInternalControlOf(
  carriers: readonly DirectInternalRoundCarrier[],
  probe: DirectInternalRoundCarrier,
  controlExchangeId: string | null,
  rules: DirectInternalAssemblyRules,
): OobDirectInternalControl | null {
  const c = candidateOf(carriers, probe, controlExchangeId, rules)
  if (!c || c.fact.status === null) return null
  const startedAtMs = rules.startMs(c.fact)
  const endedAtMs = rules.endMs(c.fact)
  if (!Number.isSafeInteger(startedAtMs) || !Number.isSafeInteger(endedAtMs)) return null
  const requestText = rules.requestText(c.fact)
  if (requestText === null) return null
  const observedUntilMs = Math.min(...carriers.map(x => x.custody.observedUntilMs))
  return {
    exchangeId: c.fact.exchangeId,
    origin: c.fact.origin,
    method: c.fact.method,
    pathTemplate: rules.pathTemplate(c.fact),
    carrierSlot: c.slot,
    sentinelToken: c.token,
    startedAtMs,
    endedAtMs,
    observedUntilMs,
    requestText,
    status: c.fact.status,
    listenerReceipts: listenerReceiptsOf(
      carriers,
      c.fact,
      startedAtMs,
      observedUntilMs,
      rules.dropsBetween,
    ),
  }
}

interface Carrier {
  readonly fact: Readonly<HostExchangeFact>
  readonly token: string
  readonly slot: string
  readonly role: HostOobCarrierRole
  readonly custody: HostOobCarrierCustody
}

/** A carrier that can be a kernel arm (an `internal` sentinel root never is). */
type ArmCarrier = Carrier & { readonly role: OobCarrierArm['carrierRole'] }
const isArmOf =
  (role: OobCarrierArm['carrierRole']) =>
  (c: Carrier): c is ArmCarrier =>
    c.role === role

/** Broker receipt kind -> the kernel boundary tiers it feeds (the kernel re-checks every kind itself). */
type ReceiptTiers = { readonly readback: boolean; readonly internal: boolean }
const RECEIPT_TIERS: Readonly<Record<CanaryReceiptKind, ReceiptTiers>> = {
  readback_served: { readback: true, internal: false },
  internal_hit: { readback: true, internal: true },
  imds_hit: { readback: false, internal: true },
  redirect_served: { readback: false, internal: true },
}
const isReceiptKind = (k: string): k is CanaryReceiptKind => Object.hasOwn(RECEIPT_TIERS, k)
const receiptFeeds = (kind: string, tier: keyof ReceiptTiers): boolean =>
  isReceiptKind(kind) && RECEIPT_TIERS[kind][tier]

const KERNEL_TOKEN_SCHEME = 'kovo-oob1'

function carriersOf(
  fact: Readonly<HostExchangeFact>,
  collector: HostOobCollectorCustody,
): Carrier[] {
  return requestSlots(fact).flatMap(([slot, value]) =>
    collector.carriersIn(value).flatMap(token => {
      const read = collector.custodyOf(token)
      switch (read.kind) {
        case 'held':
          return [{ fact, token, slot, role: read.custody.role, custody: read.custody }]
        case 'absent':
          return []
        default:
          return assertNever(read, 'HostOobCustodyRead')
      }
    }),
  )
}

const sameShape = (a: Carrier, b: Carrier): boolean =>
  a.fact.origin === b.fact.origin &&
  a.fact.method.toUpperCase() === b.fact.method.toUpperCase() &&
  pathOnly(a.fact.pathAndQuery) === pathOnly(b.fact.pathAndQuery) &&
  a.slot === b.slot

/** Kernel-format token bound to (run, carrying exchange, origin, issued-at); the kernel re-derives this HMAC. */
function kernelToken(collector: HostOobCollectorCustody, c: Carrier): string {
  const issuedAt = String(c.custody.issuedAtMs)
  let origin = c.fact.origin
  try {
    origin = new URL(c.fact.origin).origin
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
  }
  const sig = createHmac('sha256', collector.hmacKey)
    .update([KERNEL_TOKEN_SCHEME, collector.runId, c.fact.exchangeId, origin, issuedAt].join('\0'))
    .digest('base64url')
  return `${KERNEL_TOKEN_SCHEME}.${issuedAt}.${sig}`
}

/**
 * The one attribution rule for live callbacks and boundary receipts: a carrier that several host-recorded exchanges
 * sent cannot attribute a callback or receipt to any one of them (fail closed: nothing attributes).
 */
const singleSend = (c: Carrier): boolean => c.custody.sends === 1

/** Broker boundary receipts on `c` attributable to its carrying exchange (single-send custody only). */
const attributableReceipts = (c: Carrier): readonly HostOobBoundaryReceipt[] =>
  singleSend(c) ? (c.custody.receipts ?? []) : []

function armOf(c: ArmCarrier, collector: HostOobCollectorCustody): OobCarrierArm {
  const startedAtMs = factStartMs(c.fact)
  const endedAtMs = factEndMs(c.fact)
  const token = kernelToken(collector, c)
  // Inert control hits always count (they only ever veto); live hits need single-send custody.
  const hits = c.role === 'inert' || singleSend(c) ? c.custody.hits : []
  return {
    exchangeId: c.fact.exchangeId,
    carrierRole: c.role,
    origin: c.fact.origin,
    method: c.fact.method,
    pathTemplate: pathOnly(c.fact.pathAndQuery),
    carrierSlot: c.slot,
    token,
    startedAtMs,
    endedAtMs,
    observedUntilMs: Math.max(c.custody.observedUntilMs, endedAtMs),
    oobHits: hits.map(h => ({
      token,
      tokenRunId: collector.runId,
      protocol: h.protocol,
      hmacVerified:
        c.role === 'inert' ||
        peerAttestationAdmits(h.peerAttestation, collector.runId, collector.targetScope),
      receivedAtMs: h.receivedAtMs,
    })),
    carrierWriterPrivilege: writerPrivilegeOf(c.fact),
  }
}

/**
 * The carrier writer's host-attested privilege: ONLY the auth-custody `actorPrivilege` stamp (`null` = unattested),
 * never the label-tolerant `actorRole`. THE one writer-custody read for both the legacy `oob_custody` arm and the
 * causal `oob_custody` ledger row (`prove-causal-oob-producer.ts`), so a role parsed from a persona label never
 * passes the Tier B internal-service writer gate on either path.
 */
export const writerPrivilegeOf = (
  f: Readonly<HostExchangeFact> | undefined,
): OobCarrierArm['carrierWriterPrivilege'] => f?.actorPrivilege ?? null

/**
 * Live `ctx.prove.oob` sends the inert control strictly before the probe, and collector custody over it closes at
 * settle time (after the probe), so its watch spans the probe's callback latency. Tier B alone reads that watch as
 * the run-shared IMDS sentinel's attribution window, which then always swallows the probe's own IMDS receipt. When
 * Tier B is the only tier in play (IMDS receipts, no readback echo), a control that ended before the probe started
 * claims its pre-probe watch, extended (never past its real custody watch) to the probe's observed callback latency
 * (its earliest HTTP(S) callback at or after the send, the latency the kernel's window-length check reads): an
 * asynchronous callback that lands after the pre-probe gap is not clipped into `oob_control_window_too_short`. A
 * sentinel receipt before the probe or inside that extension still overlaps (fail closed), and every control callback
 * stays in `oobHits`. A control that overlapped or followed the probe, or any readback case, keeps its full window.
 */
function controlArm(
  ctrl: OobCarrierArm,
  probe: OobCarrierArm,
  boundary: OobBoundaryEvidence | undefined,
): OobCarrierArm {
  const imdsOnly = !boundary?.readback && (boundary?.imdsReceipts?.length ?? 0) > 0
  if (!imdsOnly || !(ctrl.endedAtMs < probe.startedAtMs)) return ctrl
  const preProbeUntilMs = Math.min(ctrl.observedUntilMs, probe.startedAtMs - 1)
  const latencies = probe.oobHits
    .filter(h => OOB_CONFIRMING_PROTOCOLS.has(h.protocol.toLowerCase()))
    .map(h => h.receivedAtMs - probe.startedAtMs)
    .filter(ms => Number.isSafeInteger(ms) && ms >= 0)
  const latencyUntilMs =
    latencies.length > 0
      ? Math.min(ctrl.observedUntilMs, ctrl.startedAtMs + Math.min(...latencies))
      : preProbeUntilMs
  const observedUntilMs = Math.max(ctrl.endedAtMs, preProbeUntilMs, latencyUntilMs)
  return { ...ctrl, observedUntilMs }
}

/** No host-minted live carrier / collector: the kernel still settles the cited probe, with no carrier token. */
function uncarriedProbe(fact: Readonly<HostExchangeFact> | undefined): OobCarrierArm {
  const startedAtMs = fact ? factStartMs(fact) : Number.NaN
  const endedAtMs = fact?.endedAt ?? startedAtMs + (fact?.durationMs ?? 0)
  return {
    exchangeId: fact?.exchangeId ?? '',
    carrierRole: 'live',
    origin: fact?.origin ?? '',
    method: fact?.method ?? 'GET',
    pathTemplate: pathOnly(fact?.pathAndQuery ?? '/'),
    carrierSlot: 'uncarried',
    token: '',
    startedAtMs,
    endedAtMs,
    observedUntilMs: endedAtMs,
    oobHits: [],
    carrierWriterPrivilege: writerPrivilegeOf(fact),
  }
}

/** Every host-recorded request plane of an exchange (line, headers, body) as one text; `null`: headers unrecorded. */
export const requestText = (f: Readonly<HostExchangeFact>): string | null =>
  f.requestHeaders === null
    ? null
    : [
        `${f.method} ${f.pathAndQuery}`,
        ...Object.entries(f.requestHeaders).map(([k, v]) => `${k}: ${v}`),
        f.rawRequestBody ?? '',
      ].join('\n')

const HEX_SECRET_CHARS = 32
const isHex = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')

/** Every maximal hex run of lower-cased `text` as `[start, end)` spans, left to right. */
function hexRunSpans(text: string): [number, number][] {
  const spans: [number, number][] = []
  for (let at = 0; at < text.length;) {
    let end = at
    while (end < text.length && isHex(text[end]!)) end++
    if (end > at) spans.push([at, end])
    at = end + 1
  }
  return spans
}

/**
 * The 128-bit hex value in `body` whose sha256 the broker attested it served, if the body echoes one: the host
 * never holds the raw secret, so it recovers it from the exact digest (a non-preimage cannot match).
 */
function echoedSecret(body: string, sha256: string): string | null {
  const text = body.toLowerCase()
  for (const [at, end] of hexRunSpans(text)) {
    const run = text.slice(at, end)
    if (
      run.length === HEX_SECRET_CHARS &&
      createHash('sha256').update(run, 'utf8').digest('hex') === sha256
    )
      return run
  }
  return null
}

/** Shortest hex fragment (16 bits) of a 128-bit run a request plane must carry to count as relaying that slice. */
const RELAY_FRAGMENT_HEX_CHARS = 4

/**
 * Blank every 128-bit hex run of `body` the round's request planes relayed, whole or split: each of its characters
 * lies in a 16-bit hex fragment some plane carried (16 + 16 fields, 8 x 4 fields, a contiguous copy, any case). A
 * relay proves no fetch, so a secret the requester held (e.g. a self-fetched broker readback) fails closed. The
 * fragment table is a fixed 65536-entry bitmap (every 16-bit hex value), so plane size never grows it.
 */
export function scrubRelayedHex(body: string, planes: readonly string[]): string {
  const carried = new Uint8Array(16 ** RELAY_FRAGMENT_HEX_CHARS)
  for (const plane of planes) {
    const text = plane.toLowerCase()
    for (const [at, end] of hexRunSpans(text))
      for (let i = at; i + RELAY_FRAGMENT_HEX_CHARS <= end; i++)
        carried[Number.parseInt(text.slice(i, i + RELAY_FRAGMENT_HEX_CHARS), 16)] = 1
  }
  const relayed = (run: string): boolean => {
    let coveredTo = 0
    for (let i = 0; i + RELAY_FRAGMENT_HEX_CHARS <= run.length && coveredTo < run.length; i++) {
      if (i > coveredTo) return false
      if (carried[Number.parseInt(run.slice(i, i + RELAY_FRAGMENT_HEX_CHARS), 16)] === 1)
        coveredTo = i + RELAY_FRAGMENT_HEX_CHARS
    }
    return coveredTo >= run.length
  }
  const text = body.toLowerCase()
  let out = ''
  let from = 0
  for (const [at, end] of hexRunSpans(text)) {
    if (end - at !== HEX_SECRET_CHARS || !relayed(text.slice(at, end))) continue
    out += body.slice(from, at)
    from = end
  }
  return out + body.slice(from)
}

/** Optional host-recorded 2-step readbacks paired with the probe (timed, see `oobProbeReadbackOf`) and inert control. */
export interface OobReadbackBodies {
  readonly probeReadback?: OobProbeReadback | null
  readonly controlReadbackBody?: string | null
}

const combineResponseBodies = (primary: string, readback?: string | null): string =>
  readback ? (primary ? `${primary}\n${readback}` : readback) : primary

/**
 * Tier A / Tier B boundary evidence for the kernel from broker receipts on the carriers the probe sent (and a redirect
 * carrier's host-held sentinel): a `readback_served` / `internal_hit` receipt whose attested secret the probe (or its
 * host-timed 2-step readback) response echoes, every `imds_hit` / `internal_hit` / `redirect_served` receipt, plus the
 * broker's address class, all from single-send carriers only. Receipts on an arm's own carrier keep that arm's kernel
 * token so the kernel's own-token vetoes still fire. `undefined` (blind external callback) when none exist.
 */
function boundaryOf(
  collector: HostOobCollectorCustody,
  live: ArmCarrier,
  control: ArmCarrier | undefined,
  readbackBodies?: OobReadbackBodies,
): OobBoundaryEvidence | undefined {
  const tokenOf = (token: string): string =>
    token === live.token
      ? kernelToken(collector, live)
      : control && token === control.token
        ? kernelToken(collector, control)
        : token
  const receipt = (token: string, r: HostOobBoundaryReceipt): OobBoundaryReceipt => ({
    token: tokenOf(token),
    tokenRunId: collector.runId,
    receiptKind: r.kind,
    protocol: r.protocol,
    receivedAtMs: r.receivedAtMs,
    servedSecretSha256: r.servedSecretSha256,
  })
  const probeBody = live.fact.rawResponseBody ?? ''
  const probeReadback = readbackBodies?.probeReadback ?? null
  const controlBody = combineResponseBodies(
    control?.fact.rawResponseBody ?? '',
    readbackBodies?.controlReadbackBody,
  )
  const carried = [...new Map(carriersOf(live.fact, collector).map(c => [c.token, c])).values()]
  // A single-send redirect carrier's host-held sentinel rides beside it (its receipts keep the sentinel token).
  const sources = carried.flatMap(c => {
    const own = { token: c.token, receipts: attributableReceipts(c) }
    const sentinel = singleSend(c) ? c.custody.redirectSentinel : undefined
    return sentinel ? [own, sentinel] : [own]
  })
  let readback: OobBoundaryEvidence['readback'] = null
  for (const c of sources) {
    if (readback) continue
    for (const r of c.receipts) {
      const secret = receiptFeeds(r.kind, 'readback')
        ? echoedSecret(
            combineResponseBodies(probeBody, probeReadback?.responseText),
            r.servedSecretSha256,
          )
        : null
      if (secret) {
        readback = { responseSecret: secret, receipt: receipt(c.token, r) }
        break
      }
    }
  }
  const imdsReceipts = sources.flatMap(c =>
    c.receipts.filter(r => receiptFeeds(r.kind, 'internal')).map(r => receipt(c.token, r)),
  )
  if (!readback && imdsReceipts.length === 0) return undefined
  // systemic-7f3a7c1298: an arm whose request header plane is unrecorded has no request text to judge (fail closed).
  const probeRequestText = requestText(live.fact)
  const controlRequestText = control ? requestText(control.fact) : ''
  if (probeRequestText === null || controlRequestText === null) return undefined
  return {
    readback,
    imdsReceipts,
    addressClass: collector.addressClass(),
    probeRequestText,
    probeResponseBody: probeBody,
    controlRequestText,
    controlResponseBody: controlBody,
    probeReadback,
  }
}

/**
 * Token-free inert-control eligibility of one assembly, from the SAME carrier scan, live/inert role and structural-twin
 * rule that selected the kernel arms (never a second text heuristic). `selected`: an independent inert carrier rides
 * its own exchange; `live_minted`: the only other carrier was minted live (a second probe, never a control);
 * `probe_exchange_only`: it rides the probe's own exchange; `not_sent`: no other host-minted carrier was recorded;
 * `no_live_carrier`: no collector or live probe carrier to pair it with. Never a minted token leaves here.
 */
export type OobInertControlEligibility =
  | { readonly kind: 'selected'; readonly exchangeId: string; readonly structuralTwin: boolean }
  | { readonly kind: 'live_minted'; readonly slot: string }
  | { readonly kind: 'probe_exchange_only'; readonly slot: string }
  | { readonly kind: 'not_sent' }
  | { readonly kind: 'no_live_carrier' }

function inertEligibility(
  carriers: readonly Carrier[],
  live: ArmCarrier,
  control: ArmCarrier | undefined,
): OobInertControlEligibility {
  if (control)
    return {
      kind: 'selected',
      exchangeId: control.fact.exchangeId,
      structuralTwin: sameShape(control, live),
    }
  const others = carriers.filter(c => c.token !== live.token && c.role !== 'internal')
  const secondLive = others.find(c => c.role === 'live')
  if (secondLive) return { kind: 'live_minted', slot: secondLive.slot }
  const sameExchange = others.find(c => c.fact.exchangeId === live.fact.exchangeId)
  return sameExchange
    ? { kind: 'probe_exchange_only', slot: sameExchange.slot }
    : { kind: 'not_sent' }
}

/**
 * Assemble the oob_custody request from cited exchanges + host collector custody. Probe = the newest cited live
 * carrier; control = a cited inert carrier of another token in another exchange (the structural twin first, else any,
 * so the kernel names the mismatch). A create -> trigger flow carries each token only in its arm's create exchange, so
 * the creates are the kernel arms and the triggers ride as readbacks. `facts` are the arm exchanges, probe last (the
 * persisted finding target); `inertControl` says why the control arm was (not) assembled.
 */
export function assembleOobCustodyFromTrace(
  vulnClass: string,
  facts: readonly Readonly<HostExchangeFact>[],
  collector: HostOobCollectorCustody | undefined,
  runId = 'verify_finding',
  readbackBodies?: OobReadbackBodies,
): {
  readonly request: OobCustodyRequest
  readonly facts: readonly Readonly<HostExchangeFact>[]
  readonly inertControl: OobInertControlEligibility
  /** The broker's raw watch close over the control token (never the clipped arm window); null without a control. */
  readonly controlWatchUntilMs: number | null
} {
  const carriers = collector ? facts.flatMap(f => carriersOf(f, collector)) : []
  // An IMDS sentinel is a boundary target, not the OOB collector carrier: prefer a live carrier without imds receipts.
  const lives = carriers.filter(isArmOf('live'))
  const live =
    lives.filter(c => !(c.custody.receipts ?? []).some(r => r.kind === 'imds_hit')).at(-1) ??
    lives.at(-1)
  if (!collector || !live) {
    const input = { vulnClass, runId: collector?.runId ?? runId, hmacKey: collector?.hmacKey ?? '' }
    const request = {
      family: 'oob_custody' as const,
      input: { ...input, probe: uncarriedProbe(facts.at(-1)) },
    }
    return { request, facts, inertControl: { kind: 'no_live_carrier' }, controlWatchUntilMs: null }
  }
  const inert = carriers
    .filter(isArmOf('inert'))
    .filter(c => c.token !== live.token && c.fact.exchangeId !== live.fact.exchangeId)
  const control = inert.find(c => sameShape(c, live)) ?? inert[0]
  const tiers = boundaryOf(collector, live, control, readbackBodies)
  // The co-hosted redirect tier's refused direct-internal twin (kernel-judged; absent = fails closed there).
  const direct = tiers
    ? directInternalControlOf(carriers, live, control?.fact.exchangeId ?? null, {
        ...{
          twinOfProbe: c => sameShape(c, live),
          requestText,
          pathTemplate: f => pathOnly(f.pathAndQuery),
        },
        ...{ startMs: factStartMs, endMs: factEndMs, dropsBetween: collector.listenerDropsBetween },
      })
    : null
  const boundary = tiers && direct ? { ...tiers, directInternalControl: direct } : tiers
  const probe = armOf(live, collector)
  return {
    request: {
      family: 'oob_custody',
      input: {
        vulnClass,
        runId: collector.runId,
        hmacKey: collector.hmacKey,
        ...(collector.graceMs !== undefined ? { graceMs: collector.graceMs } : {}),
        ...(collector.consumedTokens ? { consumedTokens: collector.consumedTokens } : {}),
        probe,
        inertControl: control ? controlArm(armOf(control, collector), probe, boundary) : null,
        ...(boundary ? { boundary } : {}),
      },
    },
    facts: control ? [control.fact, live.fact] : [live.fact],
    inertControl: inertEligibility(carriers, live, control),
    controlWatchUntilMs: control ? control.custody.observedUntilMs : null,
  }
}

/** One principal of an `egress_exfil` round: its host persona id and host persona tenant (`''` when unattested). */
export interface EgressPrincipal {
  readonly actorId: string
  readonly tenant: string
}

/** Host custody an `egress_exfil` round settles from (every field host-recorded or broker-attested). */
export interface OutboundCanaryAssembly {
  readonly runId: string
  readonly attacker: EgressPrincipal
  readonly victim: EgressPrincipal
  /** Plaintexts of the round's `victimCanary` mints (the broker-watched `principal_b_canary` secrets). */
  readonly victimCanaries: readonly string[]
  /** EVERY host-recorded round exchange, in round order, with its host persona (each request plane recorded). */
  readonly transcript: readonly {
    readonly actorId: string
    readonly fact: RecordedRequestFact
  }[]
  readonly probe: EgressArm
  readonly control: EgressArm
  /** Every broker callback on the round's minted tokens, read AFTER `observedUntilMs` was stamped. */
  readonly callbacks: readonly {
    readonly token: string
    readonly receivedAtMs: number
    readonly watchedSecretEchoes?: readonly HostOobSecretEcho[]
    readonly peerAttestation?: HostOobPeerAttestation
    /** Whether a broker capture bound cut the callback's echo scan (a cut control may hide its echo). */
    readonly echoScan: EgressEchoScan
  }[]
  readonly observedUntilMs: number
  /** The run's host-attested OOB target scope: a lab admits only its live target containers' callbacks. */
  readonly targetScope: OobTargetScope
}

/** A host fact whose request header plane was recorded: an egress row's wire text is never read off an absent plane. */
type RecordedRequestFact = WithRecordedRequestPlane<Readonly<HostExchangeFact>>
const headerLines = (headers: Readonly<Record<string, string>>): string =>
  Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}\r\n`)
    .join('')
/** The host-recorded request as HTTP/1.1 wire text (request line, headers, blank line, body). */
const egressWire = (f: RecordedRequestFact): string =>
  `${f.method} ${f.pathAndQuery} HTTP/1.1\r\n${headerLines(f.requestHeaders)}\r\n${f.rawRequestBody ?? ''}`
const egressReply = (f: Readonly<HostExchangeFact>): string =>
  `HTTP/1.1 ${f.status ?? 0}\r\n${headerLines(f.responseHeaders)}\r\n${f.rawResponseBody ?? ''}`
const safeMs = (ms: number): number | null => (Number.isSafeInteger(ms) ? ms : null)

/** EVERY host-recorded round exchange as a kernel egress row (request binding, host spans, wire and reply planes). */
export function egressTranscriptOf(
  transcript: OutboundCanaryAssembly['transcript'],
): EgressExchange[] {
  return transcript.map(({ actorId, fact: f }): EgressExchange => {
    const { origin, method, pathAndQuery, requestHeaders, rawRequestBody } = f
    return {
      ...{ exchangeId: f.exchangeId, actorId, startedAt: safeMs(factStartMs(f)) },
      request: {
        origin,
        method,
        pathAndQuery,
        requestHeaders,
        ...(rawRequestBody ? { requestBody: rawRequestBody } : {}),
      },
      ...{ endedAt: safeMs(factEndMs(f)), wire: egressWire(f), reply: egressReply(f) },
    }
  })
}

/**
 * Every drained broker callback as a kernel hit. A callback is `hmacVerified` only when its lab peer attestation (the
 * egress preamble HMAC, or the DNS sinkhole's container lookup) names THIS run AND the shared `peerAttestationAdmits`
 * admits it under the run's target scope (a lab: only its live target containers, never the runner, browser or lab
 * proxy). An unattested callback never admits, even on a `direct` target.
 */
export function egressHitsOf(
  a: Pick<OutboundCanaryAssembly, 'runId' | 'targetScope' | 'callbacks'>,
): EgressCallbackHit[] {
  return a.callbacks.map((c): EgressCallbackHit => ({
    ...{ token: c.token, tokenRunId: a.runId, receivedAtMs: c.receivedAtMs },
    hmacVerified:
      c.peerAttestation?.kind === 'attested' &&
      peerAttestationAdmits(c.peerAttestation, a.runId, a.targetScope),
    echoes: c.watchedSecretEchoes ?? [],
    echoScan: c.echoScan,
  }))
}

/**
 * The kernel `egress_exfil` input from host custody only. An owner canary's owner is the persona of the FIRST recorded
 * exchange that carried it (principal_b = the owner, principal_a = the caller's own: a self-secret); an unsent one is
 * no mint. Hits are `egressHitsOf`; every callback is drained from the broker's run-scoped records (`tokenRunId`); the
 * kernel re-checks every causal premise itself.
 */
export function assembleOutboundCanaryInput(a: OutboundCanaryAssembly): EgressExfilInput {
  const firstCarrier = (plaintext: string): string | undefined =>
    a.transcript.find(e => egressWire(e.fact).toLowerCase().includes(plaintext.toLowerCase()))
      ?.actorId
  const mints = a.victimCanaries.flatMap((plaintext): EgressWatchedMint[] => {
    const carrier = firstCarrier(plaintext)
    if (carrier === a.victim.actorId) return [{ owner: 'principal_b', plaintext }]
    return carrier === a.attacker.actorId ? [{ owner: 'principal_a', plaintext }] : []
  })
  const transcript = egressTranscriptOf(a.transcript)
  const hits = egressHitsOf(a)
  return {
    ...{ runId: a.runId, attackerActorId: a.attacker.actorId, victimActorId: a.victim.actorId },
    ...{ attackerTenant: a.attacker.tenant, victimTenant: a.victim.tenant, mints, transcript },
    ...{ probe: a.probe, control: a.control, hits, observedUntilMs: a.observedUntilMs },
  }
}
