/**
 * Mode A (`exchangeIds`) / Mode B (`scriptRunId`) host assembly of the `oob_custody` kernel input for `ssrf` /
 * `xxe` / `blind_oob`, from the run's live host OOB collector (the canary broker). Never fabricates custody: the
 * carrier is a broker-minted, run-bound token read from the cited exchanges' recorded request plane (its slot), its
 * live-vs-inert role comes from the broker's own mint custody record (never the value's text), and callback receipts come only from the broker's own run-scoped records. The host
 * binds each carrying exchange to a kernel-format `kovo-oob1` token under a host-only HMAC key, so the untouched
 * kernel re-verifies the (run, exchange, origin, issued-at) binding itself. A missing carrier or collector still
 * settles through the kernel (fail-closed), with real exchange timing instead of NaN / empty-key placeholders.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { tokenPattern } from '../../../boundary/transport/canary-broker-callback.ts'
import type { CanaryReceiptKind } from '../../../boundary/transport/canary-broker-types.ts'
import type { HostExchangeFact } from '../../../host-fact-log.ts'
import type {
  OobAddressClass,
  OobBoundaryEvidence,
  OobBoundaryReceipt,
  OobCarrierArm,
  OobProbeReadback,
} from '../../../kernel/oracles/oob-custody.ts'
import type {
  EgressArm,
  EgressCallbackHit,
  EgressExchange,
  EgressExfilInput,
  EgressWatchedMint,
} from '../../../kernel/oracles/egress-exfil.ts'
import type { NonAuthzCustodyRequest } from '../../inline/non-authz-dispatch.ts'
import { scalarLeaves, tryParseJson } from './json-leaves.ts'
import { directInternalControlOf } from './oob-direct-internal-control.ts'
import { peerAttestationAdmits } from '../oob-round-drain.ts'
import type { ProveOobCallback } from '../prove-host-ports.ts'

/**
 * Mint-time custody role: `live` / `inert` kernel arms, or an `internal` sentinel root (a boundary target whose
 * `internal_hit` receipts feed Tier A / Tier B, never a probe or control arm).
 */
export type HostOobCarrierRole = OobCarrierArm['carrierRole'] | 'internal'

/** Collector custody over one host-minted carrier token (never worker prose). */
export interface HostOobCarrierCustody {
  /** Mint-time carrier role from the broker's custody record (an inert twin may ride a non-routable URL). */
  readonly role: HostOobCarrierRole
  /** Earliest host-recorded send of the carrier (it provably existed by then): the kernel token's issued-at. */
  readonly issuedAtMs: number
  /** Host-recorded exchanges that carried the carrier; a live callback is attributable only when exactly one did. */
  readonly sends: number
  /** Collector watch over the carrier closed at this time (every receipt up to it is in `hits`). */
  readonly observedUntilMs: number
  /** Broker callbacks on the carrier, with their digest echoes + lab egress preamble verdict as recorded. */
  readonly hits: readonly Omit<ProveOobCallback, 'token'>[]
  /** Broker boundary receipts on this token (`readback_served` / `internal_hit` / `imds_hit`) with attested digests. */
  readonly receipts?: readonly HostOobBoundaryReceipt[]
  /** A live `redirect` carrier's host-held internal sentinel (never carried: resolved via the broker's redirect plan). */
  readonly redirectSentinel?: {
    readonly token: string
    readonly receipts: readonly HostOobBoundaryReceipt[]
  }
}

/** One broker-attested secret-serving receipt (never the raw secret: only its sha256). */
export interface HostOobBoundaryReceipt {
  readonly kind: string
  readonly protocol: string
  readonly receivedAtMs: number
  readonly servedSecretSha256: string
}

/** Host OOB collector custody: host-only HMAC key, run binding, carrier recognition and run-scoped receipts. */
export interface HostOobCollectorCustody {
  readonly runId: string
  readonly hmacKey: Uint8Array
  readonly graceMs?: number
  readonly consumedTokens?: ReadonlySet<string>
  /** Host-minted carrier tokens appearing in one request-plane value, left to right. */
  readonly carriersIn: (value: string) => readonly string[]
  /** Custody over one carrier, or null when the collector never minted it for this run. */
  readonly custodyOf: (token: string) => HostOobCarrierCustody | null
  /** Host-verified address class of the external callback / internal sentinel bases (blind `internal_hit` premise). */
  readonly addressClass: () => OobAddressClass
}

/** A registered run secret a broker callback echoed pre-redaction: its kind and sha256 only (never the raw value). */
export interface HostOobSecretEcho {
  readonly secretKind: string
  readonly secretSha256: string
}

/** The broker's verdict on a callback's host-HMAC'd lab egress preamble (`attested`: the HMAC-bound run). */
export type HostOobPeerAttestation =
  | { readonly kind: 'attested'; readonly runId: string }
  | { readonly kind: 'unattested'; readonly reason: 'missing' | 'forged' | 'foreign_run' }

/** Run-scoped view of the host canary broker (`CanaryBroker.checkCanary`). */
export interface HostOobBrokerView {
  checkCanary(
    token: string,
    options?: { runId?: string },
  ): {
    readonly found: boolean
    readonly hits: readonly {
      readonly protocol: string
      readonly timestamp?: number
      readonly receiptKind?: string
      readonly responseSecretSha256?: string
      readonly imdsCanaryTokenSha256?: string
      readonly redirectSentinelTokenSha256?: string
      readonly watchedSecretEchoes?: readonly HostOobSecretEcho[]
      readonly peerAttestation?: HostOobPeerAttestation
    }[]
  }
  /** Mint-time carrier role of a token `runId` minted (`CanaryBroker.carrierRoleOf`), else null. */
  carrierRoleOf(token: string, runId: string): HostOobCarrierRole | null
  /** Host-held sentinel a live `redirect` carrier of `runId` names (`CanaryBroker.redirectSentinelOf`), else null. */
  redirectSentinelOf(token: string, runId: string): string | null
  /** Raw address class of the external callback base and the internal-route base (`CanaryBroker.addressClass`). */
  addressClass(): OobAddressClass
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
const HMAC_KEY_BYTES = 32
/** One host-only signing key per collector (stable across verify_finding calls, never sent to a worker). */
const collectorKeys = new WeakMap<object, Uint8Array>()

const pathOnly = (pathAndQuery: string): string => pathAndQuery.split('?')[0] ?? pathAndQuery

/** Every request-plane value of an exchange, keyed by its structural slot. */
function requestSlots(fact: Readonly<HostExchangeFact>): [string, string][] {
  const out: [string, string][] = []
  const q = fact.pathAndQuery.indexOf('?')
  if (q >= 0)
    for (const [k, v] of new URLSearchParams(fact.pathAndQuery.slice(q + 1)))
      out.push([`query:${k}`, v])
  out.push(['path', pathOnly(fact.pathAndQuery)])
  for (const [k, v] of Object.entries(fact.requestHeaders))
    out.push([`header:${k.toLowerCase()}`, v])
  const body = fact.rawRequestBody ?? ''
  if (!body) return out
  const json = tryParseJson(body)
  const form = (fact.requestHeaders['content-type'] ?? '').includes('x-www-form-urlencoded')
  if (json !== null && typeof json === 'object')
    for (const [path, v] of scalarLeaves(json)) out.push([`json:${path.join('.')}`, String(v)])
  else if (form) for (const [k, v] of new URLSearchParams(body)) out.push([`form:${k}`, v])
  else out.push(['body', body])
  return out
}

/** Host wall-clock window of one live exchange, as stamped on `HostExchangeFact.startedAt` / `endedAt`. */
export interface LiveExchangeWallClock {
  readonly startedAt: number
  readonly endedAt: number
}

/**
 * The one host primitive every live HTTP recording path uses to stamp `startedAt` / `endedAt` on the fact log:
 * `custodyOf` / `armOf` bind carrier sends and callback receipts to this clock, so a fact without it can never carry
 * OOB custody. `sentAtMs` is a host reading taken immediately before the request left (a sound lower bound: no
 * callback can precede it); without one the start is derived from the transport-measured duration. Always returns
 * safe integers with `startedAt <= endedAt` (never NaN timing).
 */
export function liveExchangeWallClock(input: {
  readonly durationMs?: number
  readonly sentAtMs?: number
  readonly endedAtMs?: number
}): LiveExchangeWallClock {
  const now = input.endedAtMs ?? Date.now()
  const endedAt = Number.isFinite(now) ? Math.max(0, Math.round(now)) : Date.now()
  const sent = input.sentAtMs
  if (sent !== undefined && Number.isSafeInteger(sent) && sent >= 0 && sent <= endedAt)
    return { startedAt: sent, endedAt }
  const d = input.durationMs
  const duration = d !== undefined && Number.isFinite(d) ? Math.max(0, Math.ceil(d)) : 0
  return { startedAt: Math.max(0, endedAt - duration), endedAt }
}

function carriersOf(
  fact: Readonly<HostExchangeFact>,
  collector: HostOobCollectorCustody,
): Carrier[] {
  return requestSlots(fact).flatMap(([slot, value]) =>
    collector.carriersIn(value).flatMap(token => {
      const custody = collector.custodyOf(token)
      return custody ? [{ fact, token, slot, role: custody.role, custody }] : []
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

/** Host send / end instants of a recorded exchange (NaN when the fact carries no host timing). */
export const factStartMs = (f: Readonly<HostExchangeFact>): number =>
  f.startedAt ?? f.timestampMs ?? Number.NaN
export const factEndMs = (f: Readonly<HostExchangeFact>): number =>
  f.endedAt ?? factStartMs(f) + f.durationMs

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
      hmacVerified: c.role === 'inert' || peerAttestationAdmits(h.peerAttestation, collector.runId),
      receivedAtMs: h.receivedAtMs,
    })),
    carrierWriterPrivilege: writerPrivilegeOf(c.fact),
  }
}

/** The carrier writer's host-attested privilege: ONLY the auth-custody `actorPrivilege` stamp (`null` = unattested). */
const writerPrivilegeOf = (
  f: Readonly<HostExchangeFact> | undefined,
): OobCarrierArm['carrierWriterPrivilege'] => f?.actorPrivilege ?? null

/**
 * THE host copy of the kernel `oob_custody` confirming callback-protocol set (HTTP(S) relay + TCP carriers; DNS-only
 * never confirms): it gates which broker callbacks the host drains / records and bounds the control watch latency.
 * Drift only fails closed: a broader set under-extends the watch (window too short), a narrower one over-extends it.
 */
export const OOB_CONFIRMING_PROTOCOLS: ReadonlySet<string> = new Set(['http', 'https', 'tcp'])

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

/** Every host-recorded request plane of an exchange (line, headers, body) as one text. */
export const requestText = (f: Readonly<HostExchangeFact>): string =>
  [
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
  return {
    readback,
    imdsReceipts,
    addressClass: collector.addressClass(),
    probeRequestText: requestText(live.fact),
    probeResponseBody: probeBody,
    controlRequestText: control ? requestText(control.fact) : '',
    controlResponseBody: controlBody,
    probeReadback,
  }
}

/** Broker receipts with an attested served-secret digest (legacy OOB hits carry none). */
function boundaryReceipts(
  hits: ReturnType<HostOobBrokerView['checkCanary']>['hits'],
): HostOobBoundaryReceipt[] {
  return hits.flatMap(h => {
    const digest =
      h.receiptKind === 'imds_hit'
        ? h.imdsCanaryTokenSha256
        : h.receiptKind === 'redirect_served'
          ? h.redirectSentinelTokenSha256
          : h.responseSecretSha256
    if (!h.receiptKind || typeof digest !== 'string' || typeof h.timestamp !== 'number') return []
    if (!Number.isSafeInteger(h.timestamp)) return []
    return [
      {
        kind: h.receiptKind,
        protocol: h.protocol,
        receivedAtMs: h.timestamp,
        servedSecretSha256: digest,
      },
    ]
  })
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
  readonly request: NonAuthzCustodyRequest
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
        ...{ startMs: factStartMs, endMs: factEndMs },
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

function collectorKey(broker: object): Uint8Array {
  let key = collectorKeys.get(broker)
  if (!key) collectorKeys.set(broker, (key = randomBytes(HMAC_KEY_BYTES)))
  return key
}

/** Every broker-minted carrier in one value (the broker's own non-global token grammar, scanned left to right). */
function brokerCarriers(value: string): string[] {
  const out: string[] = []
  for (let at = 0; at < value.length;) {
    const m = tokenPattern.exec(value.slice(at))
    if (!m) break
    out.push(m[0].toLowerCase())
    at += m.index + m[0].length
  }
  return out
}

const carries = (f: Readonly<HostExchangeFact>, token: string): boolean =>
  [f.pathAndQuery, ...Object.values(f.requestHeaders), f.rawRequestBody ?? ''].some(v =>
    v.toLowerCase().includes(token),
  )

/**
 * Live host OOB collector custody over the run's canary broker: carriers are broker-minted tokens the broker
 * attributes to `runId`; receipts are its run-scoped callbacks; issued-at / attribution come from the session's
 * host-recorded exchange log. `nowMs` is the broker's receipt clock: each carrier watch closes on it.
 */
export function hostOobCollectorFromBroker(
  broker: HostOobBrokerView,
  runId: string,
  sessionExchanges: () => readonly Readonly<HostExchangeFact>[],
  nowMs: () => number = Date.now,
): HostOobCollectorCustody {
  return {
    runId,
    hmacKey: collectorKey(broker),
    carriersIn: brokerCarriers,
    addressClass: () => broker.addressClass(),
    custodyOf: token => {
      const role = broker.carrierRoleOf(token, runId)
      const check = broker.checkCanary(token, { runId })
      if (role === null || !check.found) return null
      const sent = sessionExchanges()
        .filter(f => carries(f, token))
        .map(factStartMs)
        .filter(Number.isSafeInteger)
      if (sent.length === 0) return null
      const sentinel = broker.redirectSentinelOf(token, runId)
      return {
        role,
        issuedAtMs: Math.min(...sent),
        sends: sent.length,
        observedUntilMs: nowMs(),
        hits: check.hits.flatMap(h =>
          typeof h.timestamp === 'number' && Number.isSafeInteger(h.timestamp)
            ? [{ protocol: h.protocol, receivedAtMs: h.timestamp, ...oobEchoFields(h) }]
            : [],
        ),
        receipts: boundaryReceipts(check.hits),
        ...(sentinel
          ? {
              redirectSentinel: {
                token: sentinel,
                receipts: boundaryReceipts(broker.checkCanary(sentinel, { runId }).hits),
              },
            }
          : {}),
      }
    },
  }
}

/** A broker hit's digest-only echo + egress preamble verdict, carried as recorded (absent stays absent). */
export const oobEchoFields = (h: ReturnType<HostOobBrokerView['checkCanary']>['hits'][number]) => ({
  ...(h.watchedSecretEchoes ? { watchedSecretEchoes: h.watchedSecretEchoes } : {}),
  ...(h.peerAttestation ? { peerAttestation: h.peerAttestation } : {}),
})

/** The one minted token an `egress_exfil` arm carries (`null`: none or several, never a guess). */
export function egressArmToken(
  f: Readonly<HostExchangeFact> | undefined,
  tokens: readonly string[],
) {
  const carried = f ? tokens.filter(t => carries(f, t)) : []
  return carried.length === 1 ? carried[0]! : null
}

/** One principal of an `egress_exfil` round: its host persona id and host persona tenant (`''` when unattested). */
export interface EgressPrincipal {
  readonly actorId: string
  readonly tenant: string
}

/** Host custody an `egress_exfil` round settles from (every field host-recorded or broker-attested). */
export interface EgressExfilAssembly {
  readonly runId: string
  readonly attacker: EgressPrincipal
  readonly victim: EgressPrincipal
  /** Plaintexts of the round's `victimCanary` mints (the broker-watched `principal_b_canary` secrets). */
  readonly victimCanaries: readonly string[]
  /** EVERY host-recorded round exchange, in round order, with its host persona. */
  readonly transcript: readonly {
    readonly actorId: string
    readonly fact: Readonly<HostExchangeFact>
  }[]
  readonly probe: EgressArm
  readonly control: EgressArm
  /** Every broker callback on the round's minted tokens, read AFTER `observedUntilMs` was stamped. */
  readonly callbacks: readonly {
    readonly token: string
    readonly receivedAtMs: number
    readonly watchedSecretEchoes?: readonly HostOobSecretEcho[]
    readonly peerAttestation?: HostOobPeerAttestation
  }[]
  readonly observedUntilMs: number
}

const headerLines = (headers: Readonly<Record<string, string>>): string =>
  Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}\r\n`)
    .join('')
/** The host-recorded request as HTTP/1.1 wire text (request line, headers, blank line, body). */
const egressWire = (f: Readonly<HostExchangeFact>): string =>
  `${f.method} ${f.pathAndQuery} HTTP/1.1\r\n${headerLines(f.requestHeaders)}\r\n${f.rawRequestBody ?? ''}`
const egressReply = (f: Readonly<HostExchangeFact>): string =>
  `HTTP/1.1 ${f.status ?? 0}\r\n${headerLines(f.responseHeaders)}\r\n${f.rawResponseBody ?? ''}`
const safeMs = (ms: number): number | null => (Number.isSafeInteger(ms) ? ms : null)

/**
 * The kernel `egress_exfil` input from host custody only. A victim canary's owner is the persona of the FIRST recorded
 * exchange that carried it (principal_b = the victim, principal_a = the attacker's own: a self-secret); an unsent one is
 * no mint. A callback is `hmacVerified` only when its lab egress preamble HMAC attests THIS run, and every callback is
 * drained from the broker's run-scoped records (`tokenRunId`). The kernel re-checks every causal premise itself.
 */
export function assembleEgressExfilInput(a: EgressExfilAssembly): EgressExfilInput {
  const firstCarrier = (plaintext: string): string | undefined =>
    a.transcript.find(e => egressWire(e.fact).toLowerCase().includes(plaintext.toLowerCase()))
      ?.actorId
  const mints = a.victimCanaries.flatMap((plaintext): EgressWatchedMint[] => {
    const carrier = firstCarrier(plaintext)
    if (carrier === a.victim.actorId) return [{ owner: 'principal_b', plaintext }]
    return carrier === a.attacker.actorId ? [{ owner: 'principal_a', plaintext }] : []
  })
  const transcript = a.transcript.map(({ actorId, fact: f }): EgressExchange => {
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
  const hits = a.callbacks.map((c): EgressCallbackHit => ({
    ...{ token: c.token, tokenRunId: a.runId, receivedAtMs: c.receivedAtMs },
    hmacVerified: c.peerAttestation?.kind === 'attested' && c.peerAttestation.runId === a.runId,
    echoes: c.watchedSecretEchoes ?? [],
  }))
  return {
    ...{ runId: a.runId, attackerActorId: a.attacker.actorId, victimActorId: a.victim.actorId },
    ...{ attackerTenant: a.attacker.tenant, victimTenant: a.victim.tenant, mints, transcript },
    ...{ probe: a.probe, control: a.control, hits, observedUntilMs: a.observedUntilMs },
  }
}
