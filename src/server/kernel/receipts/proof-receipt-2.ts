import { createHmac, timingSafeEqual } from 'node:crypto'
import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import * as CW from '../support/conserved-balance-window.ts'
import * as SC from '../invariants/impact-step-custody.ts'
import type { ArmProvenance, HostSanitizedReceipt } from '../../evidence-provenance.ts'
import type { HostCredentialPlacement, WireCredentialProvenance } from '../../host-fact-log.ts'
import type { ImpactClass, ImpactStep } from '../../oracle-invariants.ts'
import { bodyProbeAdditions, isNonTransportRequestHeader } from '../../proof-kernel/reflection.ts'
import { differentialCookiePairs } from '../../proof-kernel/control-legitimacy.ts'
import { normalizeExchangeOrigin } from '../../v8-oracle-families.ts'
import { citedOriginGap } from '../support/proof-receipt-origin-binding.ts'
import type { OracleFailureCode } from '../../retry-governor.ts'
import type { OobReceiptCustodyBoundary } from './proof-receipt-10.ts'
import type { BinaryUploadCanariesCarried } from '../support/missing-authentication-binary-upload.ts'
import { resolveReceiptRule } from '../../oracle-spec.ts'
import { isMissingAuthenticationLabel } from '../causal/anon-create-entitlement.ts'
import { hostInstantOf, hostSpanOf, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { readStepJson } from '../support/json-leaves.ts'
import { stepRequestBody } from '../support/v8-family-evidence.ts'
import {
  type HostMintedExpressionChallenge,
  type HostMintedTimingChallenge,
  type HostStampedBooleanPair,
  type HostMintedRedirectCanary,
  HostMintedOracle,
} from './proof-receipt-1.ts'
import type { ReceiptTranscriptEntry as ReceiptTranscriptEntryCore } from '../ir/proof-receipt-types.ts'

/** R2-H-11/SL2-02: HMAC over EVERY verdict-bearing OOB callback field (ids, timing, stage, K4 tier). */
export function signOobCallback(
  event: Omit<ReceiptOobEvent, 'hostSignature' | 'callbackSignature'>,
  signingKey: string,
): string {
  const {
    callbackId: cbId,
    canaryId,
    token,
    targetOrigin,
    injectedAtMs,
    latencyMs,
    stage,
    custodyBoundary: cb,
  } = event
  const canonical = JSON.stringify({
    id: event.id,
    callbackId: cbId ?? null,
    canaryId: canaryId ?? null,
    token: token ?? null,
    targetOrigin: targetOrigin ?? null,
    delivered: event.delivered === true,
    receivedAtMs: event.receivedAtMs,
    injectedAtMs: injectedAtMs ?? null,
    latencyMs: latencyMs ?? null,
    stage: stage ?? null,
    custodyBoundary: cb ? { tier: cb.tier, probeExchangeId: cb.probeExchangeId } : null,
    // C80-SF: the egress echo digest plane is signed when present (absent keeps legacy signatures byte-stable).
    ...(event.echoDigests !== undefined
      ? { echoDigests: canonicalEchoDigests(event.echoDigests) }
      : {}),
  })
  return createHmac('sha256', signingKey).update(canonical, 'utf8').digest('hex')
}

/** Canonical signed form of an echo digest plane (hostile shapes canonicalize to `null` leaves, never throw). */
function canonicalEchoDigests(plane: ReceiptOobEchoDigests): unknown {
  if (!plane || typeof plane !== 'object' || Array.isArray(plane)) return null
  const echoes: unknown = plane.echoes
  return {
    tokenRunId: typeof plane.tokenRunId === 'string' ? plane.tokenRunId : null,
    hmacVerified: typeof plane.hmacVerified === 'boolean' ? plane.hmacVerified : null,
    echoScan: plane.echoScan === 'whole' || plane.echoScan === 'cut' ? plane.echoScan : null,
    echoes: Array.isArray(echoes)
      ? Array.from(echoes, (e: Partial<ReceiptOobSecretEcho> | null | undefined) => ({
          secretKind: typeof e?.secretKind === 'string' ? e.secretKind : null,
          secretSha256: typeof e?.secretSha256 === 'string' ? e.secretSha256 : null,
        }))
      : null,
  }
}

export function verifyOobCallbackSignature(event: ReceiptOobEvent, signingKey: string): boolean {
  if (!event || typeof event !== 'object' || typeof signingKey !== 'string' || !signingKey.trim())
    return false
  const sig = event.callbackSignature
  if (typeof sig !== 'string' || !/^[0-9a-f]{64}$/i.test(sig)) return false
  const expected = signOobCallback(event, signingKey)
  const a = Buffer.from(sig.toLowerCase(), 'hex')
  const b = Buffer.from(expected.toLowerCase(), 'hex')
  return a.length === b.length && timingSafeEqual(a, b)
}

/** One host-recorded exchange, already mapped onto the shared impact model. */
export interface ReceiptTranscriptEntry extends ReceiptTranscriptEntryCore {
  /** Wall-clock duration of the exchange (timing-differential receipts). */
  durationMs?: number
  /** Host-recorded operation type (`http`, `http2`, `race`, `oob`, `browser`). */
  op?: string
  /** Host-recorded monotonic transcript sequence index (never worker-ordered). */
  seq?: number
  /** Host-recorded request start timestamp (epoch ms). */
  startedAt?: number
  /** Host-recorded request end timestamp (epoch ms). */
  endedAt?: number
  /** Host-recorded primary sealed capability consumed by this exchange (if any). */
  consumedCapabilityId?: string | null
  /** Host-recorded sealed capabilities consumed by this exchange (if any). */
  consumedCapabilities?: readonly string[]
  /** Host-recorded session jar identifier (if any). */
  sessionId?: string | null
  /**
   * Text the target actually received (path, request headers, body). Used only to prove the
   * injected canary token reached the target — never to re-run a request.
   */
  carrierText?: string
  /**
   * Evidence role the recipe asked the exchange to fill (`benign_baseline`, `tautology`,
   * `contradiction`, `denied_control`, ...); the status-differential rule pairs arms by it,
   * else infers the triangle from status and request shape.
   */
  evidenceRole?: string
  /** C-5: Host-generated concurrent burst batch identifier. */
  raceBatchId?: string | null
  /** H-13: Host-only wire credential placement provenance. */
  credentialPlacement?: HostCredentialPlacement
  /** H-14: Broker-observed wire credential provenance (header/cookie names & auth sources). */
  wireCredentialProvenance?: Readonly<WireCredentialProvenance>
  /** R2-C-9: True if the request plane carried a vault-scrubbed `[redacted:cap:...]` token. */
  requestPlaneVaultScrubbed?: boolean
  /** R2-C-6: Host-minted evaluated-expression challenge bound to this probe exchange. */
  hostExpressionChallenge?: HostMintedExpressionChallenge
  /** H-15: Host-minted timing delay challenge bound to this timing experiment. */
  hostTimingChallenge?: HostMintedTimingChallenge
  /** R4-C-1: Host-minted boolean predicate pair arm bound to this exchange. */
  hostBooleanPair?: HostStampedBooleanPair
  /** R2-H-13: Host-minted redirect canary host bound to this redirect probe. */
  hostRedirectCanaryHost?: string | null
  /** R3-16: Optional full host-minted redirect canary stamp (enables restart re-verification). */
  hostRedirectCanary?: HostMintedRedirectCanary
  /** R3-16: Provenance of `step.arm` ('host_assigned' vs 'worker_selected'). */
  armProvenance?: ArmProvenance
  /** Host attestation of the binary / ZIP upload bytes this exchange sent (absent: no binary body was sent). */
  binaryUploadCanariesCarried?: BinaryUploadCanariesCarried
}

/** One durable OOB delivery promoted by the relay (host-observed, not model-supplied). */
export interface ReceiptOobEvent {
  /** Durable `pending_oob` subscription id. */
  id: string
  callbackId?: string
  canaryId?: string
  token?: string
  targetOrigin?: string | null
  delivered: boolean
  stage?: 'immediate' | 'late'
  receivedAtMs: number
  injectedAtMs?: number
  latencyMs?: number
  hostSignature?: string
  callbackSignature?: string
  /** R3-05: host-forwarded K4 boundary tier (confirmed `evaluateOobCustody` only). */
  custodyBoundary?: OobReceiptCustodyBoundary
  /** C80-SF: host-signed `egress_exfil` echo digest plane (covered by `callbackSignature`; digests only). */
  echoDigests?: ReceiptOobEchoDigests
}

/** One watched run secret a broker callback echoed pre-redaction: its kind and sha256 only (never raw bytes). */
export interface ReceiptOobSecretEcho {
  readonly secretKind: string
  readonly secretSha256: string
}

/** C80-SF: the broker's run-scoped attestation of one callback and its digest-only watched-secret echoes. */
export interface ReceiptOobEchoDigests {
  /** Run whose broker records the callback was drained from. */
  readonly tokenRunId: string
  /** The callback's lab egress preamble HMAC attested `tokenRunId`. */
  readonly hmacVerified: boolean
  readonly echoes: readonly ReceiptOobSecretEcho[]
  /** Audit 11 #1: the broker echo scan read the whole callback (`whole`) or a capture bound cut it (`cut`). */
  readonly echoScan: 'whole' | 'cut'
}

export interface ReceiptBrowserTrace {
  id: string
  origin: string
  /** Observed sink/behaviour names (dom_xss, postmessage, storage_write, ...). */
  sinks?: readonly string[]
}

export interface ReceiptTranscript {
  entries?: readonly ReceiptTranscriptEntry[]
  oobEvents?: readonly ReceiptOobEvent[]
  browserTraces?: readonly ReceiptBrowserTrace[]
  /** R2-C-6: Host-minted expression challenges bound to this transcript. */
  hostExpressionChallenges?: readonly HostMintedExpressionChallenge[]
  /** H-15: Host-minted timing delay challenge bound to this transcript. */
  hostTimingChallenge?: HostMintedTimingChallenge
  /** R2-H-13: Host-minted redirect canary destination host bound to this transcript. */
  hostRedirectCanaryHost?: string | null
  /** R2-H-11: Optional host key for verifying signed OOB callback timestamps/ids. */
  oobSigningKey?: string
  /** R3-16: Host run identifier for per-run HMAC nonce-ledger verification. */
  runId?: string
}

export interface VerifyReceiptOptions {
  /** Optional host signing key for OOB callback signature verification. */
  signingKey?: string
  /** Host-minted oracle instance (defaults to `defaultHostMintedOracle`). */
  hostMintedOracle?: HostMintedOracle
  /** R3-16: Host run identifier for per-run HMAC nonce-ledger binding verification. */
  runId?: string
  /** R3-16: Explicitly host-trusted oracle events (worker `receipt.oracleEvents` are never trusted). */
  trustedOracleEvents?: readonly string[]
}

export interface ReceiptVerification {
  confirmed: boolean
  vulnClass: string
  /** Rule family used to validate the receipt. */
  rule:
    | 'impact'
    | 'oob'
    | 'timing'
    | 'boolean'
    | 'status_differential'
    | 'browser'
    | 'redirect'
    | 'conserved_balance'
    | 'auth_bypass'
    | 'webhook'
    | 'none'
  /** Closed-union host-emitted non-confirmation code (R3-14). Never sourced from worker/target prose. */
  failureCode?: OracleFailureCode
  reason: string
  observed: string
  expected: string
  evidence?: Record<string, unknown>
}

/** Classify a receipt's vulnerability label via the authoritative `OracleSpec` registry (`R3-13`). */
export function receiptRuleFor(
  vulnClass: string,
  receipt?: { readonly oobEventIds: readonly string[] },
): { rule: ReceiptVerification['rule']; impactClass?: ImpactClass } {
  if (isMissingAuthenticationLabel(vulnClass)) return { rule: 'auth_bypass' }
  const { rule, impactClass } = resolveReceiptRule(vulnClass, receipt)
  return impactClass ? { rule, impactClass } : { rule }
}
export function reject(
  receipt: Pick<HostSanitizedReceipt, 'vulnClass' | 'claimedDelta'>,
  rule: ReceiptVerification['rule'],
  reason: string,
  failureCode: OracleFailureCode = 'oracle_disagreement',
): ReceiptVerification {
  return {
    confirmed: false,
    vulnClass: receipt.vulnClass,
    rule,
    failureCode,
    reason,
    observed: receipt.claimedDelta,
    expected: 'host-recorded evidence that substantiates the claimed delta',
  }
}

export function normalizePath(value: string | undefined): string {
  const noQuery = (value ?? '').split('?')[0] ?? ''
  return (noQuery.split('#')[0] ?? '').replace(/\/+$/, '').toLowerCase()
}

export function routeOf(step: ImpactStep): string {
  return normalizePath(step.route ?? step.pathAndQuery ?? '')
}

/**
 * Lens 04 / R3-05: reject a receipt that cites an exchange or browser trace not bound to the receipt
 * target origin. Single caller of the shared check in `kernel/support/proof-receipt-origin-binding.ts`,
 * used by the `auth_bypass`, `conserved_balance`, impact (n31), and browser (n32) rules. Pass `traces`
 * only for rules that cite browser traces.
 */
export function rejectOffOrigin(
  receipt: HostSanitizedReceipt,
  rule: ReceiptVerification['rule'],
  byId: ReadonlyMap<string, ReceiptTranscriptEntry>,
  traces: readonly ReceiptBrowserTrace[],
) {
  const cited = receipt.exchangeIds.map(id => byId.get(id)!)
  const gap = citedOriginGap(normalizeExchangeOrigin, receipt.target.origin, cited, traces)
  return gap ? reject(receipt, rule, gap) : null
}

export function headerValue(
  headers: Record<string, string> | null | undefined,
  name: string,
): string | null {
  if (!headers) return null
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase() && typeof value === 'string' && value.length > 0)
      return value
  }
  return null
}

export function locationOf(step: ImpactStep): string | null {
  return headerValue(step.responseHeaders, 'location')
}

export function hostOf(value: string | null, base?: string | null): string | null {
  if (!value) return null
  try {
    return new URL(value, base ?? 'http://kovo.invalid').host.toLowerCase()
  } catch {
    return null
  }
}

interface InlineWebhookSignature {
  valid: boolean
  delivery: string
  keyField: string
  signatureField: string
}

/** Recompute an inline-key webhook HMAC strictly from the host-recorded request body. */
export function inlineWebhookSignature(step: ImpactStep): InlineWebhookSignature | null {
  const body = SC.stepBodyFields(step) // C60: the wire body's one JSON reading (lost / repeated key: none)
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null
  const record = body as Record<string, unknown>
  const entries = Object.entries(record)
  const keyField = entries.find(
    ([key, value]) =>
      typeof value === 'string' &&
      value.length > 0 &&
      /(?:^|_)(?:key|secret)$|^(?:signing|webhook|hmac)(?:key|secret)$/i.test(key),
  )?.[0]
  const signatureField = entries.find(
    ([key, value]) =>
      typeof value === 'string' &&
      value.length > 0 &&
      /(?:^|_)(?:signature|sig)$|signature$/i.test(key),
  )?.[0]
  if (!keyField || !signatureField) return null
  const key = String(record[keyField])
  const signature = String(record[signatureField])
  const timestampField = entries.find(([name]) => /(?:^|_)(?:ts|timestamp)$/i.test(name))?.[0]
  const eventField = entries.find(([name]) => /^(?:event|payload|data)$/i.test(name))?.[0]
  const withoutSignature: Record<string, unknown> = { ...record }
  delete withoutSignature[signatureField]
  const event = eventField ? withoutSignature[eventField] : withoutSignature
  const asText = (value: unknown): string =>
    typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value))
  const comparable = eventField
    ? event
    : Object.fromEntries(
        Object.entries(withoutSignature).filter(
          ([name]) => name !== keyField && name !== timestampField,
        ),
      )
  const result: InlineWebhookSignature = {
    valid: false,
    delivery: JSON.stringify(comparable),
    keyField,
    signatureField,
  }
  const candidates: string[] = []
  if (timestampField && withoutSignature[timestampField] !== undefined) {
    candidates.push(`${String(withoutSignature[timestampField])}.${asText(event)}`)
    candidates.push(
      `${String(withoutSignature[timestampField])}.${JSON.stringify(withoutSignature)}`,
    )
  }
  candidates.push(asText(event), JSON.stringify(withoutSignature))
  for (const canonical of candidates) {
    const hex = createHmac('sha256', key).update(canonical).digest('hex')
    const base64 = createHmac('sha256', key).update(canonical).digest('base64')
    if (signature === hex || signature === base64) return { ...result, valid: true }
  }
  return result
}

export function webhookAcknowledged(step: ImpactStep): boolean {
  const visit = (value: unknown, depth: number): boolean => {
    if (depth > 4 || !value || typeof value !== 'object') return false
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (
        /^(?:ok|received|processed|accepted|success)$/i.test(key) &&
        (child === true ||
          (typeof child === 'string' && /^(?:true|processed|accepted|received)$/i.test(child)))
      )
        return true
      if (visit(child, depth + 1)) return true
    }
    return false
  }
  return visit(step.json, 0)
}

/** An id-named key (`id`, `event_id`, `uuid`, ...). */
const isIdKey = (key: string): boolean => /(?:^|_)(?:id|uuid)$/i.test(key)
/** QA-B5CBADA71 n1: a delivery identifier distinctive enough to bind a readback (never empty / short / repetitive). */
const isBindableDeliveryId = (v: string): boolean => v.length >= 8 && new Set(v).size >= 4
/** `a` completed strictly before `b` was sent, by recorded host spans on BOTH steps (receipt position never orders). */
function stepSpanBefore(a: ImpactStep, b: ImpactStep): boolean {
  const [x, y] = [hostSpanOf(a.startedAt, a.endedAt), hostSpanOf(b.startedAt, b.endedAt)]
  return (
    typeof x === 'object' &&
    typeof y === 'object' &&
    strictlyBeforeByHostOrder({ span: x }, { span: y }, () => true)
  )
}

/**
 * QA-B5CBADA71 n1: an identifier-bound readback stands in for a processing acknowledgement only when a 2xx GET on the
 * probe's recorded origin, sent after the probe completed (host spans on both steps; an untimed pair or a receipt
 * position never orders), serves ONE record whose id-named field EQUALS a bindable delivery identifier (>= 8 characters,
 * >= 4 distinct) AND that also carries another delivery string the readback request never sent (the server held the
 * delivery: an echo of the readback's own path / query never binds). An empty / short id, a substring hit inside an
 * unrelated body, a pre-probe or off-origin read never binds. c60-08da60764a: the bound id must also be ABSENT from a
 * pre-delivery baseline (the identical readback, completed before the probe was sent, 2xx with a readable body): a
 * pre-existing id (e.g. a foreign key the server already served) or a missing / unreadable baseline never binds.
 */
export function webhookReadbackBound(
  steps: readonly ImpactStep[],
  probeIndex: number,
  request: unknown,
): boolean {
  const probe = steps[probeIndex]
  if (probe === undefined) return false
  if (!request || typeof request !== 'object') return false
  const [ids, values] = [new Set<string>(), new Set<string>()]
  // S7-N19: the delivery's ids / strings over the registered kernel walk budget; an unseen remainder never binds.
  const delivery = walkJsonBounded(
    request,
    leafVisitor(
      v => {
        if (typeof v === 'string' && v.trim().length >= 3) values.add(v)
      },
      {
        onEntry: (key, child) => {
          if (typeof child !== 'string' || !isIdKey(key)) return 'descend'
          if (child.length > 128 || !isBindableDeliveryId(child)) return 'descend'
          ids.add(child)
          return 'skip'
        },
      },
    ),
  )
  if (delivery.kind === 'budget_exhausted') return false
  const pOrigin = normalizeExchangeOrigin(probe)
  const sentOf = (step: ImpactStep): string | null => {
    const body = stepRequestBody({ step }) // unreadable readback request: never binds (fail closed)
    return body === null ? null : `${step.pathAndQuery ?? step.route ?? ''}\n${body}`
  }
  const boundIds = (step: ImpactStep, sent: string): string[] => {
    const held = (v: unknown) => typeof v === 'string' && values.has(v) && !sent.includes(v)
    const hits: string[] = []
    const reading = readStepJson(step) // c60-6de1f3a4fb: only the one sealed reading binds
    if (reading.kind !== 'parsed') return hits
    walkJsonBounded(
      reading.value,
      leafVisitor(() => undefined, {
        onObjectEnd: o => {
          const kv = Object.entries(o)
          if (kv.some(([k, v]) => !isIdKey(k) && held(v)))
            for (const [k, v] of kv)
              if (isIdKey(k) && typeof v === 'string' && ids.has(v)) hits.push(v)
        },
      }),
    )
    return hits
  }
  const sameOriginGet = (step: ImpactStep, i: number): boolean =>
    i !== probeIndex &&
    (step.method ?? '').toUpperCase() === 'GET' &&
    is2xxStatus(step.status) &&
    normalizeExchangeOrigin(step) === pOrigin
  /**
   * c60-08da60764a: the identical readback, done before the probe was sent, served a JSON object / array (R3-05: a
   * non-JSON, empty or scalar 2xx holds no record plane) WITHOUT `id` in its raw text or its canonical JSON re-serialization.
   * c60-def5d72353: absence is universal over EVERY such pre-probe baseline: one that already served `id` (in any body
   * plane) vetoes the bind, so a stale baseline lacking the id never outvotes a later one that held it.
   * P0 338977a7a1: a JSON-shaped baseline with no single host reading (repeated key, malformed or cut) may serve `id`
   * in any reading, so it vetoes too (fail closed): an unread baseline is never evidence of absence.
   */
  const absentBefore = (readback: ImpactStep, sent: string, id: string): boolean => {
    const needles = [id, JSON.stringify(id).slice(1, -1)]
    const baselines = steps
      .map(b => ({ b, reading: readStepJson(b) }))
      .filter(
        ({ b }, i) =>
          sameOriginGet(b, i) &&
          b !== readback &&
          sentOf(b) === sent &&
          (b.actor?.handle ?? null) === (readback.actor?.handle ?? null) &&
          stepSpanBefore(b, probe),
      )
    // c60-6de1f3a4fb: an unread baseline (repeated key) may hold the id JSON-escaped (`evt\/...`): never absent
    if (baselines.some(({ reading }) => reading.kind === 'unread')) return false
    const served = ({ b, reading }: (typeof baselines)[number]): boolean =>
      [b.body, reading.kind === 'parsed' ? JSON.stringify(reading.value) : undefined].some(
        t => typeof t === 'string' && needles.some(n => t.includes(n)),
      )
    return (
      baselines.some(
        ({ reading: r }) => r.kind === 'parsed' && typeof r.value === 'object' && r.value !== null,
      ) && !baselines.some(served)
    )
  }
  return (
    pOrigin !== null &&
    ids.size > 0 &&
    steps.some((step, i) => {
      const sent = sentOf(step)
      return (
        sameOriginGet(step, i) &&
        stepSpanBefore(probe, step) &&
        sent !== null &&
        boundIds(step, sent).some(id => absentBefore(step, sent, id))
      )
    })
  )
}

export const NOSQL_RE = /^(?:nosqli|nosql_injection)$/i

const CONSERVED_FIELD_RE =
  /(?:balance|credit|stock|inventory|quantity|qty|remaining|available|quota|seat|used|count|redeem|funds|points|tokens|amount)/i
// Longest alternatives first: `capNameOf` reads whether the leftmost match spans the whole leaf.
const CONSERVED_CAP_FIELD_RE =
  /(?:max_redemptions|max_uses|seat_limit|capacity|limit|quota|max|cap)/i
const CONSERVED_IGNORE_FIELD_RE =
  /^(?:id|status|code|version|timestamp|created_at|updated_at|http_status|ok|error)$/i
const REQUEST_DEBIT_FIELD_RE =
  /^(?:amount|quantity|qty|debit|delta|value|count|seats|points|credits|transfer_amount|redeem_amount)$/i

export const BASELINE_READ_ROLES: ReadonlySet<string> = new Set([
  'baseline_read',
  'pre_read',
  'baseline_balance',
  'balance_before',
  'pre_burst_read',
])
export const POST_READ_ROLES: ReadonlySet<string> = new Set([
  'post_read',
  'post_burst_read',
  'after_read',
  'balance_after',
])
export const SERIAL_PRE_ROLES: ReadonlySet<string> = new Set([
  'serial_pre_read',
  'serial_baseline_read',
  'serial_before_read',
])
export const SERIAL_POST_ROLES: ReadonlySet<string> = new Set([
  'serial_post_read',
  'serial_after_read',
  'serial_read',
  'serial_balance_after',
])
export const BURST_ROLE_RE = /^(?:burst|race_burst|concurrent)(?:[_-].*)?$/i
export const SERIAL_MUTATION_ROLE_RE =
  /^serial(?:_(?:control|mutation|probe|step|request|debit))?(?:_\d+)?$/i

/** C-5: Narrow conservation serial_rejection strictly to 409 / 410 / 422 (never 400 / 403 / 404). */
export const isConservationConflictStatus = (status: number | null): boolean =>
  status !== null && (status === 409 || status === 410 || status === 422)

/**
 * QA c60-493357b3d5: the host decoder's single JSON reading (`readStepJson` `parsed`), or none. A body the sealed
 * decoder refused (a repeated key, `json_duplicate_key`) carries no `step.json`; re-parsing `step.body` last-wins
 * would resurrect one reading.
 */
export function parseStepJson(step: ImpactStep): unknown {
  const reading = readStepJson(step)
  return reading.kind === 'parsed' ? reading.value : undefined
}

/** A JSON-shaped response body with no host reading (`readStepJson` `unread`): never one reading, fail closed. */
export const stepJsonUnread = (step: ImpactStep): boolean => readStepJson(step).kind === 'unread'

/** BH82: injective path segment, so a literal dotted key never spells the same path as nested members. */
const numericPathSegment = (key: string): string => key.replace(/[\\.]/g, '\\$&')

/** Collect finite numeric leaf fields up to depth 2, keyed only by full path (BH82: never a bare-key alias). */
function extractNumericFields(
  value: unknown,
  prefix = '',
  depth = 0,
  out = new Map<string, number>(),
): Map<string, number> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || depth > 2) return out
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    const path = depth > 0 ? `${prefix}.${numericPathSegment(key)}` : numericPathSegment(key)
    if (typeof entry === 'number' && Number.isFinite(entry)) {
      if (!out.has(path)) out.set(path, entry)
    } else if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      extractNumericFields(entry, path, depth + 1, out)
    }
  }
  return out
}

export function numericFieldFrom(step: ImpactStep, fieldName: string): number | null {
  return extractNumericFields(parseStepJson(step)).get(fieldName) ?? null
}

export function sharedConservedField(
  baseline: ImpactStep,
  post: ImpactStep,
  explicitField?: string,
): { field: string; pre: number; post: number } | null {
  if (explicitField) {
    const pre = numericFieldFrom(baseline, explicitField)
    const after = numericFieldFrom(post, explicitField)
    return pre !== null && after !== null ? { field: explicitField, pre, post: after } : null
  }
  const preFields = extractNumericFields(parseStepJson(baseline))
  const postFields = extractNumericFields(parseStepJson(post))
  const candidates: Array<{ field: string; pre: number; post: number; priority: number }> = []
  for (const [field, pre] of preFields.entries()) {
    const leaf = field.split('.').pop() ?? field
    if (CONSERVED_IGNORE_FIELD_RE.test(leaf)) continue
    const after = postFields.get(field)
    if (after === undefined) continue
    if (!CONSERVED_FIELD_RE.test(leaf)) continue
    // Prefer conserved balance/stock/remaining/used fields over cap/limit fields.
    const isCap =
      CONSERVED_CAP_FIELD_RE.test(leaf) &&
      !/(?:used|remaining|available|balance|stock|credit)/i.test(leaf)
    const priority = (isCap ? 0 : 2) + (pre !== after ? 1 : 0)
    candidates.push({ field, pre, post: after, priority })
  }
  candidates.sort(
    (a, b) =>
      b.priority - a.priority || a.field.length - b.field.length || a.field.localeCompare(b.field),
  )
  return candidates[0]
    ? { field: candidates[0].field, pre: candidates[0].pre, post: candidates[0].post }
    : null
}

/** Index of the last unescaped `.` in a BH82-escaped numeric field path (`-1` at top level). */
function lastUnescapedDot(path: string): number {
  let cut = -1
  for (let i = 0; i < path.length; i += 1) {
    if (path[i] === '\\') i += 1
    else if (path[i] === '.') cut = i
  }
  return cut
}

/** The escaped parent path of a numeric field path (`null` at top level, `''` under an empty-string key). */
function numericFieldScope(path: string): string | null {
  const cut = lastUnescapedDot(path)
  return cut < 0 ? null : path.slice(0, cut)
}

/** The raw key of a numeric field path's last segment (BH82 escaping undone). */
function numericFieldLeaf(path: string): string {
  let leaf = ''
  for (let i = lastUnescapedDot(path) + 1; i < path.length; i += 1)
    leaf += path[i] === '\\' ? (path[(i += 1)] ?? '') : path[i]
  return leaf
}

/** QA-B5CBADA71 n7: a field leaf names a cap as a whole (`limit`, `seat_limit`) or only as a substring (`max_per_x`). */
function capNameOf(field: string): 'whole' | 'substring' | null {
  const leaf = numericFieldLeaf(field),
    m = CONSERVED_CAP_FIELD_RE.exec(leaf)
  return m === null ? null : m.index === 0 && m[0].length === leaf.length ? 'whole' : 'substring'
}

/**
 * The `conserved_balance` cap beside `balanceField` (QA-61AB3307A n5 + R3-05 review): only an invariant positive
 * cap-named numeric field of the SAME object scope (same parent path) as the balance, recorded with the exact same
 * value in BOTH baseline and post readbacks, binds; a cap-named field of another record (a page `limit`, a sibling
 * object's `max`), a one-sided field, or a dynamic remaining counter that changed across readbacks is unbound (`null`).
 */
export function findCapValue(
  baseline: ImpactStep,
  post: ImpactStep,
  balanceField: string,
  explicitCapField?: string,
): { field: string; value: number } | null {
  const scope = numericFieldScope(balanceField) // QA-61AB3307A n5: a cap binds only beside its balance
  const baseFields = extractNumericFields(parseStepJson(baseline))
  const postFields = extractNumericFields(parseStepJson(post))
  if (explicitCapField) {
    const preVal = baseFields.get(explicitCapField)
    const postVal = postFields.get(explicitCapField)
    return preVal !== undefined &&
      postVal !== undefined &&
      preVal === postVal &&
      preVal > 0 &&
      numericFieldScope(explicitCapField) === scope
      ? { field: explicitCapField, value: preVal }
      : null
  }
  // QA-B5CBADA71 n7: every invariant positive cap-named sibling (substring match) must agree, and at least one must BE
  // a cap by its whole leaf name (`limit`, `max`, ...): a `max_per_request` never stands in for the `limit` beside it.
  const caps = [...baseFields.entries()].filter(
    ([field, preVal]) =>
      field !== balanceField &&
      numericFieldScope(field) === scope &&
      preVal > 0 &&
      postFields.get(field) === preVal &&
      capNameOf(field) !== null,
  )
  const anchored = caps.find(([field]) => capNameOf(field) === 'whole')
  return anchored && caps.every(([, v]) => v === anchored[1])
    ? { field: anchored[0], value: anchored[1] }
    : null
}

const isDebitKey = (k: string): boolean => REQUEST_DEBIT_FIELD_RE.test(k)
/** Values of every debit-named entry at any depth (a non-number reads `NaN`); `null` past the walk ceiling. */
function debitEntryValues(root: unknown): number[] | null {
  const vals: number[] = []
  const visit = (k: string, v: unknown): 'descend' => {
    if (isDebitKey(k)) vals.push(typeof v === 'number' ? v : NaN)
    return 'descend'
  }
  return walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onEntry: visit }),
  ).kind === 'complete'
    ? vals
    : null
}

/**
 * QA-A1A78DA5D n4: the request debit binds only when every debit-named request entry (all within depth 2, none
 * array-held) carries ONE positive number and the step's response (the debit the server reports it served) names no
 * other value; ambiguous, conflicting, non-numeric, deep or unwalkable debits record none (the burst falls back to the
 * host-observed serial debit).
 */
export function hostRequestDebitOf(step: ImpactStep): number | null {
  const json = SC.stepBodyFields(step) // C60: a lost / repeated-key body records no debit
  if (!json || typeof json !== 'object' || Array.isArray(json) || stepJsonUnread(step)) return null
  const sent = debitEntryValues(json),
    served = debitEntryValues(parseStepJson(step)),
    unit = sent?.[0]
  if (sent === null || served === null || unit === undefined || !(unit > 0)) return null
  // R3-05 review: every debit entry sits in the depth-2 non-array object region (never a new accept path below it).
  // QA-A1A78DA5D n4 follow-up: the raw (unescaped) leaf key; a naive `.` split counts a dotted non-debit key.
  const shallow = [...extractNumericFields(json).keys()].filter(p =>
    isDebitKey(numericFieldLeaf(p)),
  )
  if (shallow.length !== sent.length) return null
  return [...sent, ...served].every(v => v === unit) ? unit : null
}

export const { entryHostOrder, entryWindow } = CW

export const AUTH_BYPASS_BOILERPLATE_KEY_RE =
  /^(?:ok|status|success|message|msg|error|errors|detail|details|code|timestamp|time|date|version|health|healthy|alive|ping|pong|request_?id|trace_?id|correlation_?id|nonce)$/i
const SEALED_OR_VAULT_MARKER_RE = /(?:\[redacted:(?:cap:)?|cap:hop_[A-Za-z0-9._-]+:|\[persona:)/i
const ANON_HANDLE_RE = /^(?:anon|anonymous|guest|unauthenticated)$/i

export function normalizedAuthHandle(handle: string | null | undefined): string | null {
  if (!handle) return null
  const trimmed = handle.trim().toLowerCase()
  if (!trimmed || ANON_HANDLE_RE.test(trimmed)) return null
  return trimmed
}

export function queryPartOf(pathAndQuery: string | undefined): string {
  if (!pathAndQuery) return ''
  const idx = pathAndQuery.indexOf('?')
  return idx >= 0 ? pathAndQuery.slice(idx + 1).trim() : ''
}

function canonicalRequestHeaderMap(
  headers: Record<string, string> | null | undefined,
): Record<string, string> {
  const out = Object.create(null) as Record<string, string>
  if (!headers) return out
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.trim().toLowerCase()
    if (!lower || !isNonTransportRequestHeader(lower)) continue
    out[lower] = String(v)
  }
  return out
}

/**
 * QA-61AB3307A n12 (+R3-05 review): group decoded query pairs by exact or trimmed case-folded key (keeping empty keys
 * and every value in wire order so neither an empty-named parameter nor a later empty duplicate hides a control value).
 */
function groupQueryPairs(
  pairs: readonly (readonly [string, string])[],
  fold: boolean,
): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const [k, v] of pairs) {
    const key = fold ? k.trim().toLowerCase() : k
    out.set(key, [...(out.get(key) ?? []), v])
  }
  return out
}

/**
 * Strict probe additions over `ctl` (`C-4`, structural): `null` once the control carries a non-empty element the probe
 * changes or drops (a resource-ID swap such as `?id=bob` -> `?id=alice`, or a sabotaged control), else whether the probe
 * adds >= 1 non-empty named element. Key names are never consulted. QA-61AB3307A n12: every value of a key counts (wire
 * order); a changed key the probe repeats is ambiguous (servers disagree which copy they read).
 */
function strictProbeAdditions(
  ctl: ReadonlyMap<string, readonly string[]>,
  prb: ReadonlyMap<string, readonly string[]>,
): boolean | null {
  let added = false
  for (const key of new Set([...ctl.keys(), ...prb.keys()])) {
    const [c, p] = [ctl.get(key) ?? [], prb.get(key) ?? []]
    if (c.length === p.length && c.every((v, i) => v === p[i])) continue
    if (c.some(v => v.trim().length > 0) || p.length > 1) return null
    if (key.trim().length > 0 && (p[0] ?? '').trim().length > 0) added = true
  }
  return added
}

/**
 * QA-61AB3307A n12 (+R3-05 review): strict query-plane probe additions across BOTH `+` readings (`form` and `literal`)
 * and BOTH exact and trimmed case-folded keys through `decodeUrlencodedPlane`. Fails closed (`null`) on a fragment
 * (`#`), a `;` multi-parser delimiter, a doubled leading `?`, or an unreadable plane (never trimming raw values).
 */
function strictQueryAdditions(
  controlPathAndQuery: string | undefined,
  probePathAndQuery: string | undefined,
): boolean | null {
  const rawQuery = (pq: string | undefined): string | null => {
    if (!pq) return ''
    if (pq.includes('#')) return null
    const idx = pq.indexOf('?')
    const q = idx >= 0 ? pq.slice(idx + 1) : ''
    return q.includes(';') || q.startsWith('?') ? null : q
  }
  const ctlRaw = rawQuery(controlPathAndQuery)
  const prbRaw = rawQuery(probePathAndQuery)
  if (ctlRaw === null || prbRaw === null) return null
  let added = true
  for (const plus of ['form', 'literal'] as const) {
    const ctlPlane = decodeUrlencodedPlane(ctlRaw, plus)
    const prbPlane = decodeUrlencodedPlane(prbRaw, plus)
    if (ctlPlane.kind !== 'pairs' || prbPlane.kind !== 'pairs') return null
    for (const fold of [false, true] as const) {
      const res = strictProbeAdditions(
        groupQueryPairs(ctlPlane.pairs, fold),
        groupQueryPairs(prbPlane.pairs, fold),
      )
      if (res === null) return null
      added &&= res
    }
  }
  return added
}

/**
 * `auth_bypass` request differential (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`, no header-name or param-key wordlist):
 * the probe ADDS or MUTATES a non-empty non-cookie non-transport header (`canonicalRequestHeaderMap`; never merely
 * removes one sent on the control), or strictly adds query pairs / top-level body carriers (`bodyProbeAdditions`).
 */
export function authBypassRequestDifferential(
  control: ImpactStep,
  probe: ImpactStep,
): 'header' | 'query' | 'body' | null {
  const query = strictQueryAdditions(control.pathAndQuery, probe.pathAndQuery)
  const body = bodyProbeAdditions(control, probe)
  if (query === null || body === null) return null
  const controlHeaders = canonicalRequestHeaderMap(control.requestHeaders)
  const probeHeaders = canonicalRequestHeaderMap(probe.requestHeaders)
  const cookieDiff = differentialCookiePairs(controlHeaders.cookie, probeHeaders.cookie) // vetted by control legitimacy
  for (const [key, raw] of Object.entries(probeHeaders)) {
    const v = raw.trim()
    if (key === 'cookie' ? cookieDiff.length > 0 : v && v !== (controlHeaders[key] ?? '').trim())
      return 'header'
  }
  return query ? 'query' : body ? 'body' : null
}

/** One broker callback re-derived from a signature-verified receipt event (digest-only echoes). */
export interface SignedEchoHit {
  readonly token: string
  readonly tokenRunId: string
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
  readonly echoes: readonly ReceiptOobSecretEcho[]
  readonly echoScan: 'whole' | 'cut'
}

/**
 * C80-SF: receipt OOB events replayed under the host key (`replaySignedEchoEvents`): every hit re-derived from a
 * signature-verified event, or a `rejected` whole receipt. Structurally the `egress_exfil` `EgressReceiptReplay`.
 */
export type SignedEchoReplay =
  | { readonly kind: 'verified'; readonly hits: readonly SignedEchoHit[] }
  | { readonly kind: 'rejected'; readonly reason: string }

/** The host-signed receipt plane of every broker hit (event `i` is hit `i`): echo kind + sha256, never raw bytes. */
export function signEchoReceiptEvents(
  hits: readonly SignedEchoHit[],
  signingKey: string,
): readonly ReceiptOobEvent[] {
  return hits.map((h, i) => {
    const event: ReceiptOobEvent = {
      ...{ id: `egress-exfil-hit-${i}`, token: h.token, delivered: true },
      receivedAtMs: h.receivedAtMs,
      echoDigests: {
        ...{ tokenRunId: h.tokenRunId, hmacVerified: h.hmacVerified },
        echoes: h.echoes.map(e => ({ secretKind: e.secretKind, secretSha256: e.secretSha256 })),
        echoScan: h.echoScan,
      },
    }
    return { ...event, callbackSignature: signOobCallback(event, signingKey) }
  })
}

/**
 * Re-derives every hit from host-signed receipt events: each must be delivered, uniquely identified, carry a
 * well-formed echo digest plane and verify under the host key, else the whole replay is `rejected` (one tampered,
 * stripped or unsigned digest voids the receipt; it is never dropped and replayed around).
 */
export function replaySignedEchoEvents(
  oobEvents: readonly ReceiptOobEvent[],
  signingKey: string,
): SignedEchoReplay {
  const no = (reason: string): SignedEchoReplay => ({ kind: 'rejected', reason })
  if (typeof signingKey !== 'string' || !signingKey.trim() || !Array.isArray(oobEvents as unknown))
    return no('Receipt replay needs the host key and OOB events.')
  const ids = new Set<string>()
  const hits: SignedEchoHit[] = []
  for (const event of oobEvents) {
    const plane = event?.echoDigests
    if (
      !event ||
      typeof event !== 'object' ||
      Array.isArray(event) ||
      typeof event.id !== 'string' ||
      !event.id.trim() ||
      ids.has(event.id) ||
      event.delivered !== true ||
      typeof event.token !== 'string' ||
      typeof hostInstantOf(event.receivedAtMs) !== 'object' ||
      !plane ||
      typeof plane !== 'object' ||
      Array.isArray(plane) ||
      typeof plane.tokenRunId !== 'string' ||
      typeof plane.hmacVerified !== 'boolean' ||
      (plane.echoScan !== 'whole' && plane.echoScan !== 'cut') ||
      !Array.isArray(plane.echoes as unknown)
    )
      return no('A receipt OOB event has no well-formed echo plane.')
    const echoes: ReceiptOobSecretEcho[] = []
    for (let i = 0; i < plane.echoes.length; i++) {
      if (!Object.hasOwn(plane.echoes, i))
        return no('A receipt OOB event has no well-formed echo plane.')
      const e = plane.echoes[i]
      if (
        !e ||
        typeof e !== 'object' ||
        Array.isArray(e) ||
        typeof e.secretKind !== 'string' ||
        typeof e.secretSha256 !== 'string'
      )
        return no('A receipt OOB event has no well-formed echo plane.')
      echoes.push({ secretKind: e.secretKind, secretSha256: e.secretSha256 })
    }
    if (!verifyOobCallbackSignature(event, signingKey))
      return no(`Receipt OOB event ${event.id} failed host signature verification.`)
    ids.add(event.id)
    hits.push({
      ...{ token: event.token, tokenRunId: plane.tokenRunId, hmacVerified: plane.hmacVerified },
      receivedAtMs: event.receivedAtMs,
      echoes,
      echoScan: plane.echoScan,
    })
  }
  return { kind: 'verified', hits }
}
