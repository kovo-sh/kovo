/**
 * P2-2B-Pre-5t: replays a legacy `oobBoundaryPins` corpus entry (the retired K4 `OobCustodyInput` JSON shape) through
 * the causal microkernel (`settleCausalProofRequest({ family: 'oob_custody' })`), never through `evaluateOobCustody`.
 * The translation maps every legacy field onto the host custody the PGT-E3 producer (`prove-causal-oob-producer.ts`)
 * hands the kernel, and nothing more:
 *  - each carrier / trigger / readback / direct-internal twin becomes one sealed ledger row (host-ms window plus a
 *    monotonic host order stamp), its request / response planes the legacy boundary's recorded text, its carrier slot
 *    naming the arm's token (the inert control's as a non-resolvable `https://<token>.invalid/` URL, RFC 6761);
 *  - a token is a `host_minted` canary only when it is a `kovo-oob1` HMAC custody token signed for THIS run, arm
 *    exchange and origin, issued at or before the arm was sent (its 256-bit signature is the mint's entropy); any
 *    other token is `model_supplied`;
 *  - a collector hit is an `external` peer only when HMAC-verified and bound to THIS run (the producer's
 *    `peerAttestationAdmits`), else `host_self`; the listener watch closes at the earliest arm watch close, and only
 *    receipts on either carrier token inside it reach the leaf (the producer's drain filter);
 *  - the legacy boundary's broker receipts, held readback secret, direct-internal twin and replay ledger map to sealed
 *    `broker_custody` (a lookalike receipt kind fails the whole boundary closed to `external_blind`, as in the producer).
 * The kernel alone settles every pin; the translator has no verdict branch.
 */
import assert from 'node:assert/strict'
import type { CausalSealedEvaluation } from '../../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { settleCausalProofRequest } from '../../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type {
  HostCanary,
  HostExchangeSpan,
  OobBoundaryEvidence,
  OobListenerHit,
  OobListenerProtocol,
  OobTriggerShape,
} from '../../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { OobCustodyCausalRequest } from '../../src/server/kernel/index.ts'
import { verifySignedOobCustodyToken } from '../../src/server/kernel/oracles/flow-canary.ts'
import { attestOobAddressClass } from '../../src/server/kernel/support/oob-custody-trigger.ts'

/** HMAC-SHA256 signature bits of a `kovo-oob1.<issuedAtMs>.<sig>` custody token (the mint's entropy). */
const SIGNED_TOKEN_ENTROPY_BITS = 256
/** Legacy signed-token age ceiling at send (mirrors the verifier's own 10-minute window cap). */
const TOKEN_AGE_WINDOW_MS = 600_000

interface LegacyHit {
  readonly token: string
  readonly tokenRunId: string
  readonly protocol: string
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
}
interface LegacyArm {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly observedUntilMs: number
  readonly oobHits: readonly LegacyHit[]
  readonly carrierWriterPrivilege?: string | null
}
interface LegacyReceipt {
  readonly token: string
  readonly tokenRunId: string
  readonly receiptKind: string
  readonly protocol: string
  readonly receivedAtMs: number
  readonly servedSecretSha256: string
}
interface LegacyDirectInternal {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly sentinelToken: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly observedUntilMs: number
  readonly requestText: string
  readonly status: number
  readonly listenerReceipts: readonly Omit<LegacyReceipt, 'tokenRunId'>[]
}
interface LegacyBoundary {
  readonly probeRequestText?: string
  readonly probeResponseBody?: string
  readonly controlRequestText?: string
  readonly controlResponseBody?: string
  readonly readback?: { readonly responseSecret: string; readonly receipt: LegacyReceipt } | null
  readonly imdsReceipts?: readonly LegacyReceipt[]
  readonly addressClass?: {
    readonly externalIsPrivate: boolean | null
    readonly internalIsPrivate: boolean | null
  } | null
  readonly probeReadback?: {
    readonly startedAtMs: number
    readonly endedAtMs: number
    readonly requestText: string
    readonly responseText: string
  } | null
  readonly directInternalControl?: LegacyDirectInternal | null
}
interface LegacyHop {
  readonly exchangeId: string
  readonly origin: string
  readonly startedAtMs: number
  readonly endedAtMs: number
}

/** One legacy `oobBoundaryPins[].input` (the retired K4 oracle input, as JSON). */
export interface OobBoundaryPinInput {
  readonly vulnClass: string
  readonly runId: string
  readonly hmacKey: string | Uint8Array
  readonly graceMs?: number
  readonly probe: LegacyArm
  readonly inertControl?: LegacyArm | null
  /** The replay ledger as recorded JSON (an array) or a live `Set`. */
  readonly consumedTokens?: readonly string[] | ReadonlySet<string>
  readonly boundary?: LegacyBoundary | null
  readonly trigger?: {
    readonly kind: string
    readonly probeTrigger?: LegacyHop
    readonly controlTrigger?: LegacyHop | null
  } | null
}

/** One `oobBoundaryPins` corpus entry. */
export interface OobBoundaryPin {
  readonly id: string
  readonly side?: string
  readonly input: OobBoundaryPinInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode?: string }
}

/** The principal that wrote each carrier, and the other principal whose served hop fired a stored carrier. */
const WRITER = 'carrier-writer'
const TRIGGERER = 'stored-trigger-reader'
/** The request member each carrier's listener URL rides (spliced beside the recorded body, never replacing it). */
const CARRIER_FIELD = 'oobCarrier'

/** Splits recorded `METHOD path\nheader: v\n\nbody` request text into its header plane and body plane. */
function requestPlanes(text: string | undefined): {
  line: string
  headers: Record<string, string>
  body: string
} {
  if (typeof text !== 'string' || text.length === 0) return { line: '', headers: {}, body: '' }
  const cut = text.indexOf('\n\n')
  const [line = '', ...head] = (cut < 0 ? text : text.slice(0, cut)).split('\n')
  const headers: Record<string, string> = {}
  for (const line of head) {
    const colon = line.indexOf(':')
    if (colon > 0) headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim()
  }
  return { line, headers, body: cut < 0 ? '' : text.slice(cut + 2) }
}

/** Monotonic host order stamps from host ms (a send sorts before every done in the same ms). */
const orderOf = (startedAtMs: number, endedAtMs: number) => ({
  sentOrder: startedAtMs * 4 + 1,
  doneOrder: endedAtMs * 4 + 2,
})

interface RowSpec {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly actor: string
  readonly role: string | null
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly status: number
  readonly requestText: string | undefined
  readonly carrier: string | null
  readonly responseBody: string
}

/** The recorded body with the carrier slot naming `carrier` (a JSON object body keeps one JSON document). */
function withCarrier(body: string, url: string): string {
  const field = JSON.stringify(CARRIER_FIELD)
  if (body.trim().length === 0) return `{${field}:${JSON.stringify(url)}}`
  let doc: unknown = null
  try {
    doc = JSON.parse(body)
  } catch {
    doc = null
  }
  // A JSON object body keeps every recorded byte: the carrier member is spliced in ahead of the recorded members.
  if (doc !== null && typeof doc === 'object' && !Array.isArray(doc)) {
    const open = body.indexOf('{')
    const rest = body.slice(open + 1)
    const sep = Object.keys(doc).length === 0 ? '' : ','
    return `${body.slice(0, open + 1)}${field}:${JSON.stringify(url)}${sep}${rest}`
  }
  // Non-JSON recorded text: the carrier rides as a form field beside the recorded text, verbatim.
  return `${body}\n${CARRIER_FIELD}=${url}`
}

function rowOf(s: RowSpec, seq: number): RawFactExchangeInput {
  const planes = requestPlanes(s.requestText)
  const body = s.carrier === null ? planes.body : withCarrier(planes.body, s.carrier)
  // The recorded request line rides the sealed header plane whenever it is not the row's own operation line.
  const line = planes.line.length > 0 && planes.line !== `${s.method} ${s.pathAndQuery}`
  const recordedLine: Record<string, string> = line
    ? { 'x-recorded-request-line': planes.line }
    : {}
  return {
    exchangeId: s.exchangeId,
    seq,
    ...orderOf(s.startedAtMs, s.endedAtMs),
    startedAtMs: s.startedAtMs,
    endedAtMs: s.endedAtMs,
    origin: s.origin,
    method: s.method,
    pathAndQuery: s.pathAndQuery,
    actorPersona: s.actor,
    role: s.role,
    status: s.status,
    requestHeaders: {
      'content-type': 'application/json',
      cookie: `sid=${s.actor}`,
      ...planes.headers,
      ...recordedLine,
    },
    requestBody: body,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: s.responseBody,
  }
}

/** A signed custody token for this run / arm / origin, issued at or before the arm was sent, is a host mint. */
function canaryOf(input: OobBoundaryPinInput, arm: LegacyArm): HostCanary {
  const signed = verifySignedOobCustodyToken(arm.token, {
    runNonce: input.runId,
    probeExchangeId: arm.exchangeId,
    targetOrigin: arm.origin,
    hmacKey: input.hmacKey,
    receivedAtMs: arm.startedAtMs,
    windowMs: TOKEN_AGE_WINDOW_MS,
    consumedTokens: new Set<string>(),
  })
  return signed.ok
    ? { kind: 'host_minted', value: arm.token, entropyBits: SIGNED_TOKEN_ENTROPY_BITS }
    : { kind: 'model_supplied' }
}

function listenerProtocolOf(protocol: string): OobListenerProtocol {
  switch (String(protocol).toLowerCase()) {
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

const spanOf = (id: string, startedAtMs: number, endedAtMs: number): HostExchangeSpan => ({
  exchangeId: id,
  startedAtMs,
  endedAtMs,
})

type BrokerReceipt = Extract<
  OobBoundaryEvidence,
  { kind: 'broker_custody' }
>['sentinelReceipts'][number]

function receiptOf(r: LegacyReceipt | null | undefined): BrokerReceipt | null {
  if (r === null || typeof r !== 'object') return null
  const kind = r.receiptKind
  return kind === 'readback_served' ||
    kind === 'internal_hit' ||
    kind === 'imds_hit' ||
    kind === 'redirect_served'
    ? { ...r, receiptKind: kind }
    : null
}

const READBACK_ID = (probeId: string) => `${probeId}::afterRead`

function boundaryOf(input: OobBoundaryPinInput, spent: readonly string[]): OobBoundaryEvidence {
  const b = input.boundary
  if (b === null || b === undefined) return { kind: 'external_blind' }
  const sentinels = (b.imdsReceipts ?? []).map(receiptOf)
  const rb = b.readback ? receiptOf(b.readback.receipt) : undefined
  if (rb === null || sentinels.some(r => r === null)) return { kind: 'external_blind' }
  const d = b.directInternalControl
  return {
    kind: 'broker_custody',
    runId: input.runId,
    spentTokens: [...spent],
    readback:
      b.readback && rb
        ? {
            kind: 'host_held_secret',
            responseSecret: b.readback.responseSecret,
            receipt: rb,
            afterRead: b.probeReadback ? [READBACK_ID(input.probe.exchangeId)] : [],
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

/** Translates one legacy pin input into the `oob_custody` causal request the host producer would arm. */
export function oobBoundaryPinCausalRequest(input: OobBoundaryPinInput): OobCustodyCausalRequest {
  const { probe } = input
  const ctrl = input.inertControl ?? null
  const b = input.boundary ?? null
  const writerRole = (a: LegacyArm) => a.carrierWriterPrivilege ?? null
  const rows: RowSpec[] = []
  const carrierRow = (
    a: LegacyArm,
    text: string | undefined,
    res: string | undefined,
    url: string,
  ) =>
    rows.push({
      exchangeId: a.exchangeId,
      origin: a.origin,
      method: a.method,
      pathAndQuery: a.pathTemplate,
      actor: WRITER,
      role: writerRole(a),
      startedAtMs: a.startedAtMs,
      endedAtMs: a.endedAtMs,
      status: 200,
      requestText: text,
      carrier: url,
      responseBody: res ?? '{"ok":true}',
    })
  const hopRow = (h: LegacyHop, path: string) =>
    rows.push({
      exchangeId: h.exchangeId,
      origin: h.origin,
      method: 'GET',
      pathAndQuery: path,
      actor: TRIGGERER,
      role: null,
      startedAtMs: h.startedAtMs,
      endedAtMs: h.endedAtMs,
      status: 200,
      requestText: undefined,
      carrier: null,
      responseBody: '{"ok":true}',
    })
  if (ctrl !== null)
    carrierRow(
      ctrl,
      b?.controlRequestText,
      b?.controlResponseBody,
      `https://${ctrl.token}.invalid/`,
    )
  carrierRow(probe, b?.probeRequestText, b?.probeResponseBody, `https://${probe.token}.oob.test/`)

  const t = input.trigger ?? null
  const stored = t !== null && t.kind === 'stored_trigger' && t.probeTrigger !== undefined
  const unknownLineage = t !== null && t.kind !== 'first_order' && t.kind !== 'stored_trigger'
  const trigPath = `${probe.pathTemplate}/fire`
  if (stored && t.probeTrigger) hopRow(t.probeTrigger, trigPath)
  if (stored && t.controlTrigger) hopRow(t.controlTrigger, trigPath)

  if (b?.probeReadback) {
    const r = b.probeReadback
    rows.push({
      exchangeId: READBACK_ID(probe.exchangeId),
      origin: probe.origin,
      method: 'GET',
      pathAndQuery: `${probe.pathTemplate}/readback`,
      actor: WRITER,
      role: writerRole(probe),
      startedAtMs: r.startedAtMs,
      endedAtMs: r.endedAtMs,
      status: 200,
      requestText: r.requestText,
      carrier: null,
      responseBody: r.responseText,
    })
  }
  const d = b?.directInternalControl ?? null
  if (d)
    rows.push({
      exchangeId: d.exchangeId,
      origin: d.origin,
      method: d.method,
      pathAndQuery: d.pathTemplate,
      actor: WRITER,
      role: writerRole(probe),
      startedAtMs: d.startedAtMs,
      endedAtMs: d.endedAtMs,
      status: d.status,
      requestText: d.requestText,
      carrier: null,
      responseBody: '',
    })
  rows.sort((x, y) => x.startedAtMs - y.startedAtMs || x.endedAtMs - y.endedAtMs)

  const probeShape: OobTriggerShape =
    stored && t.probeTrigger
      ? {
          kind: 'stored_trigger',
          write: spanOf(probe.exchangeId, probe.startedAtMs, probe.endedAtMs),
          trigger: spanOf(
            t.probeTrigger.exchangeId,
            t.probeTrigger.startedAtMs,
            t.probeTrigger.endedAtMs,
          ),
        }
      : {
          kind: 'direct_trigger',
          trigger: spanOf(probe.exchangeId, probe.startedAtMs, probe.endedAtMs),
        }

  let control: OobCustodyCausalRequest['callback']['control'] = { kind: 'missing' }
  let controlTwin: OobCustodyCausalRequest['controlTwin'] = { kind: 'missing' }
  if (ctrl !== null) {
    const ct = stored ? (t.controlTrigger ?? null) : null
    if (!stored) {
      control = {
        kind: 'observed',
        canary: canaryOf(input, ctrl),
        arms: {
          kind: 'direct_trigger',
          trigger: spanOf(ctrl.exchangeId, ctrl.startedAtMs, ctrl.endedAtMs),
        },
      }
      controlTwin = { kind: 'direct_trigger', trigger: ctrl.exchangeId }
    } else if (ct !== null) {
      control = {
        kind: 'observed',
        canary: canaryOf(input, ctrl),
        arms: {
          kind: 'stored_trigger',
          write: spanOf(ctrl.exchangeId, ctrl.startedAtMs, ctrl.endedAtMs),
          trigger: spanOf(ct.exchangeId, ct.startedAtMs, ct.endedAtMs),
        },
      }
      controlTwin = { kind: 'stored_trigger', write: ctrl.exchangeId, trigger: ct.exchangeId }
    }
  }

  const watchUntilMs = Math.min(probe.observedUntilMs, ...(ctrl ? [ctrl.observedUntilMs] : []))
  const tokens = new Set([probe.token, ...(ctrl ? [ctrl.token] : [])])
  const hits: OobListenerHit[] = [...probe.oobHits, ...(ctrl?.oobHits ?? [])]
    .filter(h => tokens.has(h.token) && h.receivedAtMs <= watchUntilMs)
    .map(h => ({
      token: h.token,
      protocol: listenerProtocolOf(h.protocol),
      peer: h.hmacVerified === true && h.tokenRunId === input.runId ? 'external' : 'host_self',
      receivedAtMs: h.receivedAtMs,
    }))
  const spent = [...(input.consumedTokens ?? [])]

  return {
    family: 'oob_custody',
    ledger: rows.map((r, i) => rowOf(r, i + 1)),
    premises: [],
    probe: probe.exchangeId,
    // An unrecognised lineage cites a trigger no ledger row carries: the kernel fails it closed.
    window: unknownLineage
      ? { kind: 'stored_trigger', trigger: `${probe.exchangeId}::lineage:${t.kind}` }
      : stored && t.probeTrigger
        ? { kind: 'stored_trigger', trigger: t.probeTrigger.exchangeId }
        : { kind: 'direct_trigger' },
    controlTwin,
    callback: {
      canary: canaryOf(input, probe),
      arms: probeShape,
      control,
      addressClass: attestOobAddressClass(b?.addressClass),
      listener: { hits, watchUntilMs },
      boundary: boundaryOf(input, spent),
    },
  }
}

/** Settles one legacy pin input on the causal microkernel. */
export function settleOobBoundaryPin(input: OobBoundaryPinInput): CausalSealedEvaluation {
  return settleCausalProofRequest(oobBoundaryPinCausalRequest(input))
}

/** `confirmed`, or the kernel's reject code and its UNSAT reason (the pin's causal settlement label). */
export function oobBoundaryPinCode(input: OobBoundaryPinInput): string {
  const v = settleOobBoundaryPin(input)
  if (v.ok) return 'confirmed'
  const u = v.unsat as { readonly reason?: string; readonly code?: string }
  return `${v.rejectCode}:${u.reason ?? u.code ?? 'unsat'}`
}

/**
 * The causal contract a legacy TP shape predates, read off the pin input alone (`null`: none, the TP must confirm):
 *  - `control_twin_unordered`: the legacy control twin was sent at/after the probe's first arm, and the causal kernel
 *    credits only a control-first twin (`TWIN_FIRST`, P2-2B-Pre-5k5);
 *  - `oob_internal_control_overlap`: a stored-trigger internal sentinel receipt inside the control-first twin's watch,
 *    which the causal tier never attributes to the probe alone (no stored control-first exemption in
 *    `deriveOobBoundaryTier`; a recall gap only, never an FP).
 */
export function oobBoundaryPinCausalDelta(input: OobBoundaryPinInput): string | null {
  const ctrl = input.inertControl ?? null
  if (ctrl !== null && ctrl.startedAtMs >= input.probe.startedAtMs)
    return 'causal_boundary_uncontrolled:control_twin_unordered'
  const internal = (input.boundary?.imdsReceipts ?? []).some(r => r.receiptKind === 'internal_hit')
  if (input.trigger?.kind === 'stored_trigger' && internal)
    return 'causal_effect_unwitnessed:oob_internal_control_overlap'
  return null
}

/**
 * Replays one pin on the causal microkernel and asserts its polarity: every FP pin rejects (0 FP); a TP pin confirms,
 * or rejects with exactly the causal-contract delta its legacy shape predates (`oobBoundaryPinCausalDelta`). Returns
 * the settlement label.
 */
export function assertOobBoundaryPinCausal(pin: OobBoundaryPin): string {
  const code = oobBoundaryPinCode(pin.input)
  if (!pin.expected.confirmed) {
    assert.notEqual(code, 'confirmed', `${pin.id}: FP pin falsely confirmed on the causal kernel`)
    return code
  }
  const delta = oobBoundaryPinCausalDelta(pin.input)
  if (code !== 'confirmed')
    assert.equal(code, delta, `${pin.id}: TP pin rejected outside its causal-contract delta`)
  // Determinism: a second settlement of the same pin reads the identical label.
  assert.equal(oobBoundaryPinCode(structuredClone(pin.input)), code, `${pin.id}: deterministic`)
  return code
}
