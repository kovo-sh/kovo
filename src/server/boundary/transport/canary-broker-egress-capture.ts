/**
 * Canary-broker HTTP callback egress capture: streams the callback body into a registered wire window, decodes its
 * `Content-Encoding` layers under a per-layer output ceiling (decompression bombs are rejected, never allocated), and
 * runs the PRE-redaction served-secret echo scan over path, query, headers and the decoded body. Only redacted display
 * windows and sha256 digests of matched served secrets leave this module — never a raw secret. Every bound that clips
 * or rejects data is listed on the returned `capture` record (the ledger reports it as a run event).
 *
 * Every raw value also matches through its embedded-base64 cores at all 3 byte alignments (a secret wrapped inside a
 * larger base64 blob), so an encoded echo both attests and is redacted from every stored field.
 *
 * Two host custody planes join the scan: registered Plane-1 `WatchedRunSecret`s (matched pre-redaction, recorded as
 * kind + sha256 + plane, redacted from every stored field) and the lab egress sink's host-HMAC'd peer preamble
 * (`{ runId, containerId, connId }` bound into the relayed stream; forged / missing preambles stay `unattested`).
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import {
  brotliDecompressSync,
  constants as zlibConstants,
  gunzipSync,
  inflateSync,
} from 'node:zlib'
import { CANARY_CALLBACK_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { compileSecretMatcher, redactWithMatcher, type NamedSecret } from '../../redact.ts'
import { mintWireHeaderValue, wireHeaderText } from '../egress/wire-header-value.ts'
import { normalizeIncomingHeaders } from './canary-broker-callback.ts'
import type { RawDnsQname } from './canary-broker-dns.ts'
import { sha256Hex, type CanaryResponsePlan } from './canary-broker-internal-sentinel.ts'
import type {
  CanaryCallbackCapture,
  CanaryCallbackClippedField,
  CanaryCallbackDecode,
  CanaryCallbackPlane,
  CanaryHit,
  CanaryPeerAttestation,
  CanaryServedSecretEcho,
  CanaryWatchedSecretEcho,
  LabEgressPeerAttribution,
  WatchedRunSecret,
} from './canary-broker-types.ts'

const SERVED_SECRET_PLACEHOLDER = '[kovo-canary-served-secret]'
const WATCHED_SECRET_PLACEHOLDER = '[kovo-watched-run-secret]'
const EGRESS_PREAMBLE_HEADER = 'x-kovo-egress-preamble'
// kovo-cap: physical:EGRESS_PREAMBLE_KEY_BYTES — 256-bit HMAC-SHA256 key, process-local (never leaves this host).
const EGRESS_PREAMBLE_KEY = randomBytes(32)

/** One live watched-secret registration; its owner (the prove round that minted the secret) disposes it at close. */
interface WatchedSecretRegistration {
  readonly runId: string
  readonly secret: WatchedRunSecret
}

/** Live owner-disposed registrations (not keyed by run: every entry leaves with its round's disposer). */
const WATCHED_SECRET_REGISTRATIONS = new Set<WatchedSecretRegistration>()

/** Register a host-held run secret for pre-redaction callback matching; returns its idempotent disposer. */
export function registerWatchedRunSecret(runId: string, secret: WatchedRunSecret): () => void {
  const registration = Object.freeze({ runId, secret: Object.freeze({ ...secret }) })
  WATCHED_SECRET_REGISTRATIONS.add(registration)
  return () => {
    WATCHED_SECRET_REGISTRATIONS.delete(registration)
  }
}

/**
 * Live broker response-plan maps (one per broker instance), weakly held so a dropped broker leaves with GC. Lab
 * sensor evidence redacts every live served value from them, as the callback capture does from its broker's plans.
 */
const SERVED_PLAN_SOURCES = new Set<WeakRef<ReadonlyMap<string, CanaryResponsePlan>>>()

/** Register a broker's live response-plan map as a served-secret custody source; returns the same map. */
export function registerServedPlanSource<M extends ReadonlyMap<string, CanaryResponsePlan>>(
  plans: M,
): M {
  SERVED_PLAN_SOURCES.add(new WeakRef(plans))
  return plans
}

/** Which lab backs a scan, answered live by the lab runner that owns the adoptions: nothing of it is stored here. */
export interface LabAdoptionSource {
  /** The id the lab behind `scanRunId` was booted under: `scanRunId` itself unless it adopted a lab that still runs. */
  readonly labOf: (scanRunId: string) => string
  /** The scans that the lab booted under `labRunId` backs by adoption. */
  readonly adoptersOf: (labRunId: string) => readonly string[]
}

/** Live lab runners' adoptions, weakly held so a dropped runner leaves with GC. */
const LAB_ADOPTION_SOURCES = new Set<WeakRef<LabAdoptionSource>>()

/** Register a lab runner's adoptions; returns the same source, which the runner holds for as long as it lives. */
export function registerLabAdoptionSource(source: LabAdoptionSource): LabAdoptionSource {
  LAB_ADOPTION_SOURCES.add(new WeakRef(source))
  return source
}

function* liveLabAdoptions(): Generator<LabAdoptionSource> {
  for (const ref of LAB_ADOPTION_SOURCES) {
    const source = ref.deref()
    if (source === undefined) LAB_ADOPTION_SOURCES.delete(ref)
    else yield source
  }
}

/** The one lab id a callback peer of `scanRunId` may name: the lab it adopted while that runs, else its own id. */
export function labRunIdOfScan(scanRunId: string): string {
  for (const { labOf } of liveLabAdoptions()) {
    const lab = labOf(scanRunId)
    if (lab !== scanRunId) return lab
  }
  return scanRunId
}

function* liveServedPlans(): Generator<readonly [string, CanaryResponsePlan]> {
  for (const ref of SERVED_PLAN_SOURCES) {
    const plans = ref.deref()
    if (plans === undefined) SERVED_PLAN_SOURCES.delete(ref)
    else yield* plans
  }
}

/**
 * Watched secrets of run `runId`, and of the scans that adopted its lab (a lab sensor knows only the id of the boot),
 * whose bytes occur in any of `observed` (pre-redaction physical sensor text: a lab-bridge DNS name, TLS SNI,
 * SQL statement, a base64 raw-TCP head, ...) raw or as an embedded-base64 core at any byte alignment — the same
 * custody matcher as `captureCallbackEvidence`: kind + SHA-256 only, never the value; sorted
 * and unique.
 */
export function watchedRunSecretHits(
  runId: string,
  observed: readonly string[],
): Array<{ secretKind: WatchedRunSecret['secretKind']; secretSha256: string }> {
  const watchers = new Set([runId])
  for (const { adoptersOf } of liveLabAdoptions())
    for (const scanRunId of adoptersOf(runId)) watchers.add(scanRunId)
  const watchedByValue = new Map<string, WatchedRunSecret>()
  for (const { runId: owner, secret } of WATCHED_SECRET_REGISTRATIONS)
    if (watchers.has(owner)) watchedByValue.set(secret.value, secret)
  const custody = compileCustodyMatcher(
    [...watchedByValue.keys()].map(value => ({ value, placeholder: WATCHED_SECRET_PLACEHOLDER })),
  )
  const hits = new Map<
    string,
    { secretKind: WatchedRunSecret['secretKind']; secretSha256: string }
  >()
  for (const text of observed) {
    for (const value of custody.matchedValues(text)) {
      const secret = watchedByValue.get(value)
      if (!secret) continue
      const secretSha256 = sha256Hex(value)
      hits.set(`${secret.secretKind}\u0000${secretSha256}`, {
        secretKind: secret.secretKind,
        secretSha256,
      })
    }
  }
  return [...hits.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, hit]) => hit)
}

/** A watched run secret a lab sensor observed: kind + SHA-256 only (never the value). */
export type LabSensorWatchedSecretHit = ReturnType<typeof watchedRunSecretHits>[number]

/** Every string leaf of a decoded sensor event (the text a custody secret could ride in). */
function stringLeaves(value: unknown): string[] {
  if (typeof value === 'string') return [value]
  if (value === null || typeof value !== 'object') return []
  return Object.values(value).flatMap(stringLeaves)
}

function redactLeaves(value: unknown, redact: (text: string) => string): unknown {
  if (typeof value === 'string') return redact(value)
  if (Array.isArray(value)) return value.map(item => redactLeaves(item, redact))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, redactLeaves(item, redact)]),
  )
}

/**
 * Seal one decoded event of a sensor of lab `runId` (DB wire tap, network sinkhole) for storage: tag the watched secrets
 * of the runs on that lab which its raw text carries (kind + sha256), then redact EVERY live served canary value and
 * registered watched run secret (any run, plus their embedded-base64 cores) from every string leaf. The raw
 * event never leaves this call.
 */
export function sealLabSensorEvent<E extends object>(
  runId: string,
  event: E,
): { readonly event: E; readonly watchedSecrets: LabSensorWatchedSecretHit[] } {
  const watchedSecrets = watchedRunSecretHits(runId, stringLeaves(event))
  const { secrets } = custodySecrets(liveServedPlans(), null)
  if (secrets.length === 0) return { event, watchedSecrets }
  const { matcher } = compileCustodyMatcher(secrets)
  // Structural copy of a JSON-shaped event: only string leaves change, so the shape stays `E`.
  return { event: redactLeaves(event, text => matcher.redact(text)) as E, watchedSecrets }
}

function preambleMac(payload: string): Buffer {
  return createHmac('sha256', EGRESS_PREAMBLE_KEY).update(payload).digest()
}

/** The host-HMAC'd preamble header line the lab egress sink injects right after an attested peer's request line. */
export function labEgressPreambleHeaderLine(attribution: LabEgressPeerAttribution): string {
  const { runId, containerId, connId } = attribution
  const payload = Buffer.from(JSON.stringify({ runId, containerId, connId })).toString('base64url')
  return `${EGRESS_PREAMBLE_HEADER}: ${payload}.${preambleMac(payload).toString('base64url')}\r\n`
}

/** Verify the preamble: one value, a valid host MAC, string fields, and (for a known token) the lab of the token's run. */
function verifyPeerPreamble(
  headers: IncomingHttpHeaders,
  runId: string | null,
): CanaryPeerAttestation {
  const raw = headers[EGRESS_PREAMBLE_HEADER]
  if (raw === undefined) return { kind: 'unattested', reason: 'missing' }
  const forged: CanaryPeerAttestation = { kind: 'unattested', reason: 'forged' }
  // A peer-supplied duplicate is joined with ", " by the parser and fails the two-part shape.
  const parts = typeof raw === 'string' ? raw.split('.') : []
  if (parts.length !== 2) return forged
  const [payload = '', mac = ''] = parts
  const want = preambleMac(payload)
  const got = Buffer.from(mac, 'base64url')
  if (got.length !== want.length || !timingSafeEqual(got, want)) return forged
  const decoded: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  const field = (key: string): string | null => {
    const v = typeof decoded === 'object' && decoded !== null ? Reflect.get(decoded, key) : null
    return typeof v === 'string' && v.length > 0 ? v : null
  }
  const peerRun = field('runId')
  const containerId = field('containerId')
  const connId = field('connId')
  if (peerRun === null || containerId === null || connId === null) return forged
  if (runId !== null && peerRun !== labRunIdOfScan(runId))
    return { kind: 'unattested', reason: 'foreign_run' }
  return { kind: 'attested', runId: peerRun, containerId, connId }
}

/** Streaming request-body sink: keeps the first `maxWireBytes`, counts (never buffers) the rest. */
export class CallbackBodyCapture {
  private readonly chunks: Buffer[] = []
  private retained = 0
  private total = 0

  push(chunk: Buffer): void {
    this.total += chunk.length
    const room = CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes - this.retained
    if (room <= 0) return
    const slice = chunk.length > room ? chunk.subarray(0, room) : chunk
    this.chunks.push(slice)
    this.retained += slice.length
  }

  get wireBytes(): number {
    return this.total
  }

  get retainedWire(): Buffer {
    return Buffer.concat(this.chunks, this.retained)
  }
}

/** One served value of a same-run response plan, keyed back to the plan's receipt digest. */
interface ServedValue {
  token: string
  servedSecretSha256: string
}

/** Every value a plan served (the receipt secret, plus the synthetic IMDS secret key); digest = receipt digest. */
function servedValuesOf(plan: CanaryResponsePlan): readonly string[] {
  return plan.mode === 'imds_json' ? [plan.secret, plan.imds.secretAccessKey] : [plan.secret]
}

/** Minted plan values that are redacted from every stored field but never attest an echo (the IMDS key id). */
function redactOnlyValuesOf(plan: CanaryResponsePlan): readonly string[] {
  return plan.mode === 'imds_json' ? [plan.imds.accessKeyId] : []
}

/**
 * Base64 views of `value` embedded at each of the 3 byte alignments of a larger encoded blob (standard and URL
 * alphabets). Only the characters whose 6 bits all come from `value` are kept, so each core is a function of the
 * value alone, whatever bytes surround it. The shared matcher's whole-value base64 variant covers alignment 0 only
 * with a trailer that depends on the next byte. A core shorter than the value is dropped (never a weaker needle).
 */
function base64AlignmentCores(value: string): readonly string[] {
  const bytes = Buffer.from(value, 'utf8')
  const cores = new Set<string>()
  for (let align = 0; align < 3; align += 1) {
    const shifted = Buffer.concat([Buffer.alloc(align), bytes])
    const start = Math.ceil((8 * align) / 6)
    const end = Math.floor((8 * (align + bytes.length)) / 6)
    for (const alphabet of ['base64', 'base64url'] as const) {
      const core = shifted.toString(alphabet).slice(start, end)
      if (core.length >= value.length && core !== value) cores.add(core)
    }
  }
  return [...cores]
}

/**
 * The one watched/served-secret custody matcher: every raw value plus its embedded-base64 cores (Plane-2 encoded
 * custody), which match (and redact) as that raw value. Cores follow every raw value, so a matcher overflow drops
 * cores before any raw secret. `matchedValues` maps each matched form back to its raw value (deduplicated).
 */
function compileCustodyMatcher(raw: readonly NamedSecret[]): {
  matcher: ReturnType<typeof compileSecretMatcher>
  matchedValues: (text: string) => string[]
} {
  const secrets = [...raw]
  const rawValues = new Set(secrets.map(s => s.value))
  const valueOfForm = new Map<string, string>()
  for (const { value, placeholder } of raw) {
    for (const core of base64AlignmentCores(value)) {
      if (valueOfForm.has(core) || rawValues.has(core)) continue
      valueOfForm.set(core, value)
      secrets.push({ value: core, placeholder })
    }
  }
  const matcher = compileSecretMatcher(secrets, { minLength: 4 })
  const matchedValues = (text: string): string[] => {
    const values = new Set<string>()
    for (const idx of matcher.findMatchedSecretIndices(text)) {
      const form = matcher.dedupedSecrets[idx]!.value
      values.add(valueOfForm.get(form) ?? form)
    }
    return [...values]
  }
  return { matcher, matchedValues }
}

function decodeLayer(encoding: string, input: Buffer): Buffer | null {
  const maxOutputLength = CANARY_CALLBACK_CAPTURE_BUDGETS.maxDecodedBytes
  // Sync-flush finish decodes the retained prefix of a wire-truncated stream instead of failing on a missing trailer.
  const zlibOptions = { maxOutputLength, finishFlush: zlibConstants.Z_SYNC_FLUSH }
  switch (encoding) {
    case 'gzip':
    case 'x-gzip':
      return gunzipSync(input, zlibOptions)
    case 'deflate':
      return inflateSync(input, zlibOptions)
    case 'br':
      return brotliDecompressSync(input, {
        maxOutputLength,
        finishFlush: zlibConstants.BROTLI_OPERATION_FLUSH,
      })
    default:
      return null
  }
}

/** Decode `Content-Encoding` layers (applied left to right, so undone right to left) under the per-layer ceiling. */
function decodeBody(
  contentEncoding: string | undefined,
  wire: Buffer,
): { decode: CanaryCallbackDecode; body: Buffer | null } {
  const encodings = (contentEncoding ?? '')
    .split(',')
    .map(e => e.trim().toLowerCase())
    .filter(e => e && e !== 'identity')
  if (encodings.length === 0) return { decode: { kind: 'identity' }, body: wire }
  let body = wire
  for (let i = encodings.length - 1; i >= 0; i -= 1) {
    let next: Buffer | null
    try {
      next = decodeLayer(encodings[i]!, body)
    } catch (error) {
      const code = (error as { code?: unknown }).code
      if (code === 'ERR_BUFFER_TOO_LARGE') {
        const ceilingBytes = CANARY_CALLBACK_CAPTURE_BUDGETS.maxDecodedBytes
        return { decode: { kind: 'ceiling_exceeded', encodings, ceilingBytes }, body: null }
      }
      return {
        decode: { kind: 'failed', encodings, code: String(code ?? 'decode_error') },
        body: null,
      }
    }
    if (!next) return { decode: { kind: 'unsupported', encodings }, body: null }
    body = next
  }
  return { decode: { kind: 'decoded', encodings, decodedBytes: body.length }, body }
}

export interface CallbackEvidenceInput {
  url: URL
  headers: IncomingHttpHeaders
  body: CallbackBodyCapture
  /** Every live response plan: all are redacted from stored fields, only `runId`'s are attested as echoes. */
  plans: Iterable<readonly [string, CanaryResponsePlan]>
  /** Run of the hit token; `null` (unknown token) attests no echo at all. */
  runId: string | null
}

/**
 * One callback's pre-redaction echo scan over its custody needles: `scan` attests every same-run served / watched value
 * a plane's text carries (digests only), `echoFields` are the stored records, `matcher` redacts what is displayed.
 */
function callbackEchoScan(
  plans: Iterable<readonly [string, CanaryResponsePlan]>,
  runId: string | null,
): {
  matcher: ReturnType<typeof compileSecretMatcher>
  scan: (plane: CanaryCallbackPlane, text: string) => void
  echoFields: () => Pick<CanaryHit, 'servedSecretEchoes' | 'watchedSecretEchoes'>
} {
  const { secrets, ownerByValue, watchedByValue } = custodySecrets(plans, runId)
  const { matcher, matchedValues } = compileCustodyMatcher(secrets)
  const echoes = new Map<string, CanaryServedSecretEcho>()
  const watchedEchoes = new Map<string, CanaryWatchedSecretEcho>()
  const scan = (plane: CanaryCallbackPlane, text: string): void => {
    for (const value of matchedValues(text)) {
      const owner = ownerByValue.get(value)
      const key = owner ? `${owner.token}\u0000${plane}` : ''
      if (owner && !echoes.has(key))
        echoes.set(key, { token: owner.token, plane, servedSecretSha256: owner.servedSecretSha256 })
      const watched = watchedByValue.get(value)
      if (!watched) continue
      const secretSha256 = sha256Hex(value)
      const watchedKey = `${watched.secretKind}\u0000${secretSha256}\u0000${plane}`
      if (!watchedEchoes.has(watchedKey))
        watchedEchoes.set(watchedKey, { secretKind: watched.secretKind, secretSha256, plane })
    }
  }
  const echoFields = () => ({
    ...(echoes.size > 0 ? { servedSecretEchoes: [...echoes.values()] } : {}),
    ...(watchedEchoes.size > 0 ? { watchedSecretEchoes: [...watchedEchoes.values()] } : {}),
  })
  return { matcher, scan, echoFields }
}

/** One DNS callback as its listener decoded it. */
export interface DnsQueryEvidenceInput {
  readonly rawQname: RawDnsQname
  readonly plans: Iterable<readonly [string, CanaryResponsePlan]>
  /** Run of the hit token; `null` (unknown token) attests no echo at all. */
  readonly runId: string | null
}

/**
 * Pre-redaction capture of one DNS callback on the `dns_qname` plane. The name is scanned as spelled and again without
 * its dots: a value past the 63-octet label limit (RFC 1035 §2.3.4) travels split over several labels.
 */
export function captureDnsQueryEvidence(input: DnsQueryEvidenceInput): Pick<
  CanaryHit,
  'servedSecretEchoes' | 'watchedSecretEchoes'
> & {
  /** The name redacted for display; one carrying a split custody value is shown joined, with that value masked. */
  readonly displayQname: string
} {
  const { rawQname } = input
  const { matcher, scan, echoFields } = callbackEchoScan(input.plans, input.runId)
  const joined = rawQname.replaceAll('.', '')
  scan('dns_qname', rawQname)
  scan('dns_qname', joined)
  const maskedJoined = matcher.redact(rawQname).replaceAll('.', '')
  const split = matcher.redact(maskedJoined) !== maskedJoined
  return {
    ...echoFields(),
    displayQname: redactWithMatcher(split ? joined : rawQname, matcher),
  }
}

export type CallbackEvidence = Pick<
  CanaryHit,
  | 'path'
  | 'query'
  | 'userAgent'
  | 'headers'
  | 'bodyPreview'
  | 'bodyBytes'
  | 'capture'
  | 'servedSecretEchoes'
  | 'peerAttestation'
  | 'watchedSecretEchoes'
>

/**
 * The host custody needles every stored sensor / callback field is redacted of: every value each live plan served or
 * minted and every registered watched run secret (any run); `compileCustodyMatcher` adds their embedded-base64 cores. Only `runId`'s served and
 * watched values are mapped for echo attestation (`null` attests none).
 */
function custodySecrets(
  plans: Iterable<readonly [string, CanaryResponsePlan]>,
  runId: string | null,
): {
  secrets: NamedSecret[]
  ownerByValue: Map<string, ServedValue>
  watchedByValue: Map<string, WatchedRunSecret>
} {
  const secrets: NamedSecret[] = []
  const ownerByValue = new Map<string, ServedValue>()
  for (const [token, plan] of plans) {
    const servedSecretSha256 = sha256Hex(plan.secret)
    for (const value of servedValuesOf(plan)) {
      secrets.push({ value, placeholder: SERVED_SECRET_PLACEHOLDER })
      if (runId !== null && plan.runId === runId)
        ownerByValue.set(value, { token, servedSecretSha256 })
    }
    for (const value of redactOnlyValuesOf(plan))
      secrets.push({ value, placeholder: SERVED_SECRET_PLACEHOLDER })
  }
  const watchedByValue = new Map<string, WatchedRunSecret>()
  for (const { runId: owner, secret } of WATCHED_SECRET_REGISTRATIONS) {
    secrets.push({ value: secret.value, placeholder: WATCHED_SECRET_PLACEHOLDER })
    if (runId !== null && owner === runId) watchedByValue.set(secret.value, secret)
  }
  return { secrets, ownerByValue, watchedByValue }
}

/**
 * Pre-redaction capture of one HTTP callback: echo-scan every request plane for same-run served secrets, then store
 * only display windows redacted of EVERY live served secret and registered watched run secret (any run) plus the
 * heuristic scrub. Undecodable bodies keep no preview (raw wire is scanned only).
 */
export function captureCallbackEvidence(input: CallbackEvidenceInput): CallbackEvidence {
  const budgets = CANARY_CALLBACK_CAPTURE_BUDGETS
  const { matcher, scan, echoFields } = callbackEchoScan(input.plans, input.runId)
  const clipped: CanaryCallbackClippedField[] = []
  const display = (field: CanaryCallbackClippedField, text: string, maxChars: number): string => {
    const redacted = redactWithMatcher(text, matcher)
    if (redacted.length <= maxChars) return redacted
    clipped.push(field)
    return redacted.slice(0, maxChars)
  }

  scan('path', input.url.pathname)
  scan('query', input.url.search)
  for (const value of Object.values(input.headers)) {
    if (value !== undefined) scan('header', Array.isArray(value) ? value.join(', ') : value)
  }
  const wire = input.body.retainedWire
  const contentEncoding = input.headers['content-encoding']
  const { decode, body } = decodeBody(contentEncoding, wire)
  scan('body', (body ?? wire).toString('utf8'))

  const wireTruncated = input.body.wireBytes > wire.length
  let bodyPreview: string | undefined
  if (body && body.length > 0) {
    bodyPreview = display('body', body.toString('utf8'), budgets.maxBodyPreviewChars)
    if (wireTruncated || clipped.includes('body')) bodyPreview += '…[truncated]'
  }
  const headers = normalizeIncomingHeaders(input.headers)
  // The preamble's verdict is the stored record; its MAC'd value never lands in the hit's headers.
  delete headers[EGRESS_PREAMBLE_HEADER]
  for (const [name, value] of Object.entries(headers)) {
    const kept = mintWireHeaderValue(matcher.redact(value), budgets.maxHeaderValueChars)
    if (kept.kind === 'clipped' && !clipped.includes('header')) clipped.push('header')
    headers[name] = wireHeaderText(kept)
  }
  const evidence: CallbackEvidence = {
    path: display('path', input.url.pathname, budgets.maxPathChars),
    query: display('query', input.url.search, budgets.maxQueryChars),
    userAgent: display(
      'user_agent',
      String(input.headers['user-agent'] ?? ''),
      budgets.maxUserAgentChars,
    ),
    headers,
  }
  const capture: CanaryCallbackCapture = {
    wireBytes: input.body.wireBytes,
    retainedWireBytes: wire.length,
    wireTruncated,
    decode,
    clippedFields: clipped,
  }
  return {
    ...evidence,
    ...(bodyPreview !== undefined ? { bodyPreview } : {}),
    ...(input.body.wireBytes > 0 ? { bodyBytes: input.body.wireBytes } : {}),
    capture,
    peerAttestation: verifyPeerPreamble(input.headers, input.runId),
    ...echoFields(),
  }
}

/**
 * Run-event notices for one recorded hit: every capture bound that clipped or rejected data, and the attested
 * served-secret echoes (digests only). The ledger emits each one on the hit's run.
 */
export function callbackCaptureNotices(
  hit: CanaryHit,
): readonly { kind: string; message: string; detail: Record<string, unknown> }[] {
  const out: { kind: string; message: string; detail: Record<string, unknown> }[] = []
  const capture = hit.capture
  if (
    capture &&
    (capture.wireTruncated || capture.clippedFields.length > 0 || isRejectedDecode(capture.decode))
  ) {
    out.push({
      kind: 'canary.callback_capture_bounded',
      message: 'Canary callback capture hit a registered bound.',
      detail: { token: hit.token, ...capture, budgets: CANARY_CALLBACK_CAPTURE_BUDGETS },
    })
  }
  if (hit.servedSecretEchoes && hit.servedSecretEchoes.length > 0) {
    out.push({
      kind: 'canary.served_secret_echo',
      message: 'Canary callback echoed a same-run served secret (sha256 attested).',
      detail: { token: hit.token, echoes: hit.servedSecretEchoes },
    })
  }
  if (hit.watchedSecretEchoes && hit.watchedSecretEchoes.length > 0) {
    out.push({
      kind: 'canary.watched_run_secret_echo',
      message: 'Canary callback echoed a registered Plane-1 run secret (sha256 attested).',
      detail: { token: hit.token, echoes: hit.watchedSecretEchoes },
    })
  }
  if (hit.evaluatedProducts && hit.evaluatedProducts.length > 0) {
    out.push({
      kind: 'canary.evaluated_product_hit',
      message:
        'Canary callback carried a registered evaluated blind-exec product (sha256 attested).',
      detail: { token: hit.token, protocol: hit.protocol, products: hit.evaluatedProducts },
    })
  }
  const peer = hit.peerAttestation
  // A missing preamble is every non-lab-egress callback; attested and forged / foreign preambles are reported.
  if (peer && !(peer.kind === 'unattested' && peer.reason === 'missing')) {
    out.push({
      kind: `canary.callback_peer_${peer.kind}`,
      message: `Canary callback lab peer ${peer.kind}.`,
      detail: { token: hit.token, peerAttestation: peer },
    })
  }
  return out
}

/**
 * Audit 11 #1: the pre-redaction echo scan did not read the callback's whole request: wire bytes past the retained
 * window, or a body decode the capture refused (encoded bytes may hide an echo). Absent capture: nothing was cut.
 */
export const callbackEchoScanCut = (capture: CanaryCallbackCapture | undefined): boolean =>
  capture !== undefined && (capture.wireTruncated || isRejectedDecode(capture.decode))

function isRejectedDecode(decode: CanaryCallbackDecode): boolean {
  switch (decode.kind) {
    case 'identity':
    case 'decoded':
      return false
    case 'ceiling_exceeded':
    case 'failed':
    case 'unsupported':
      return true
    default:
      return assertNever(decode)
  }
}

function assertNever(value: never): never {
  throw new Error(`unhandled callback decode outcome: ${JSON.stringify(value)}`)
}
