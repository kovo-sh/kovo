/**
 * LKD W0e: the `webhook_forgery` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). A receiver that
 * verifies a delivery with a key the delivery itself carries authenticates nobody: whoever sends it picks the key.
 *
 * The proof is one differential over two host-recorded deliveries that are the same request except for the signature:
 *  - the `control` arm carries a signature that does NOT verify under its inline key, and is refused as one
 *    ({@link refusesWebhookSignature});
 *  - the `probe` arm, sent strictly after that refusal completed (host order, never list position), carries one that
 *    does, is served a `2xx`, and has an effect: an acknowledgement, or a readback bound to the delivery's identifier.
 * Method, route, actor, origin, query, headers and every body byte around the signature are equal, and no recorded
 * exchange, cited or not, may have delivered that body before the refusal ({@link mayHaveDelivered}), so only the
 * signature can explain the flip. Every gate only rejects; anything unread, unordered or ambiguous fails closed.
 *
 * That differential alone also describes a correct receiver checking the inline key against the secret it issued, and an
 * issuance the transcript never saw cannot be ruled out from it. So the accepted key must be one the host itself drew
 * ({@link WebhookKeyMint}), with no recorded request that may have sent it between that draw and the probe
 * ({@link mayHaveRegisteredKey}).
 *
 * The one implementation of the inline-key webhook rule: `receipts/proof-receipt-10.ts` (`verifyWebhookRule`) routes the
 * receipt here, and the receipt modules re-export the readings below. The arms bind the exact request path beside the
 * route, an unread response never acknowledges, and an ambiguous citation rejects.
 */
import { createHmac } from 'node:crypto'
import {
  allDecodedValues,
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../../core/http/decoded-param-plane.ts'
import { observedCustodyText } from '../../../core/http/body-observation.ts'
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import { stepRequestBody } from '../../../core/receipts/recorded-request-body.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsClientRejection,
} from '../../../protocol/wire-outcome.ts'
import { isHttp2xx } from '../../fact-graph/predicates.ts'
import * as SC from '../../invariants/impact-step-custody.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  leafVisitor,
  walkJsonBounded,
  walkJsonLeavesBounded,
  type JsonEntryDecision,
  type JsonLeaf,
} from '../../support/bounded-json-walk.ts'
import { canaryByteForms, canaryByteView } from '../../support/canary-bytes.ts'
import {
  clockSpanOf,
  compareHostOrder,
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostClockedEntry,
} from '../../support/host-order.ts'
import { asJson, readStepJson } from '../../support/json-leaves.ts'
import {
  evaluateOriginParity,
  normalizeExchangeOrigin,
} from '../../support/origin-and-body-primitives.ts'
import { canonicalRoutePath, requestPlaneParityGap } from '../../support/signed-url-exchange.ts'
import type { SignedUrlMintExchange } from '../../support/signed-url-parse.ts'

/**
 * The transcript entry fields this adapter reads (structurally a `ReceiptTranscriptEntry`: kernel.k2 never imports the
 * receipt modules upward).
 */
export interface WebhookTranscriptEntry extends HostClockedEntry {
  readonly step: ImpactStep
  readonly origin?: string
  /** Host completion sequence: read only by the order seal (`SC.orderDomains`), never compared here. */
  readonly seq?: number
  readonly carrierText?: string
  readonly wireCredentialProvenance?: SignedUrlMintExchange['wireCredentialProvenance']
  /** The header the broker's CSRF binder filled on this hop (names only). */
  readonly csrfWireBinding?: { readonly headerName: string | null }
}

/** Whether the host drew the inline key one exchange sent (the caller verifies the stamp; an unverified one is unminted). */
export type WebhookKeyMint =
  | {
      readonly kind: 'host_minted'
      readonly key: string
      /** Host clock of the draw. Absent or `<= 0` is unstamped: no write is then ordered before the mint. */
      readonly mintedAtMs?: number
    }
  | { readonly kind: 'unminted' }

export interface WebhookCausalInput {
  /** The host transcript the citations resolve in. */
  readonly entries: readonly WebhookTranscriptEntry[]
  readonly citedExchangeIds: readonly string[]
  readonly target: {
    readonly origin: string
    readonly method?: string
    readonly pathAndQuery?: string
  }
  /** The verified host mint verdict of one recorded exchange's inline key. */
  readonly keyMintOf: (exchangeId: string) => WebhookKeyMint
}

export type WebhookCausalRejectCode =
  | 'webhook_arms_missing'
  | 'webhook_citation_unresolved'
  | 'webhook_signature_refusal_missing'
  | 'webhook_control_order_unproven'
  | 'webhook_prior_delivery_possible'
  | 'webhook_operation_mismatch'
  | 'webhook_actor_mismatch'
  | 'webhook_request_plane_mismatch'
  | 'webhook_target_mismatch'
  | 'webhook_origin_mismatch'
  | 'webhook_inline_signature_missing'
  | 'webhook_control_signature_valid'
  | 'webhook_probe_signature_invalid'
  | 'webhook_signature_fields_mismatch'
  | 'webhook_delivery_mismatch'
  | 'webhook_effect_unbound'
  | 'webhook_key_not_host_minted'
  | 'webhook_key_registration_possible'

export type WebhookCausalVerdict =
  | {
      readonly confirmed: true
      readonly reason: string
      readonly expected: string
      readonly evidence: { readonly controlExchangeId: string; readonly probeExchangeId: string }
    }
  | {
      readonly confirmed: false
      readonly rejectedBy: WebhookCausalRejectCode
      readonly reason: string
      readonly expected: string
    }

export interface InlineWebhookSignature {
  readonly valid: boolean
  /**
   * c60-8b4862720c: the whole wire body around the signature value (key, timestamp and every sibling field included).
   * `null`: the signature's JSON literal is not spelled exactly once, so the remainder has no single reading.
   */
  readonly delivery: string | null
  readonly keyField: string
  readonly key: string
  readonly signatureField: string
  readonly signature: string
}

/**
 * c60-ceb3de985e: a control status that can refuse a signature: `401` / `403`, or the `400` / `422` validation refusal
 * receivers answer a bad signature with. The caller binds every other request byte and rules out an earlier delivery of
 * the signed body ({@link mayHaveDelivered}), so only the signature can explain it.
 * A conflict, throttle, routing or media-type `4xx` (404 / 405 / 409 / 415 / 429 ...) says nothing about the signature.
 */
export function refusesWebhookSignature(status: number | null): boolean {
  const outcome = foldStatus(status)
  return (
    outcomeIsAuthDenial(outcome) || (outcome.kind === 'refused' && outcome.refusal === 'validation')
  )
}

/** Recompute an inline-key webhook HMAC strictly from the host-recorded request body. */
export function inlineWebhookSignature(step: SC.StepBody): InlineWebhookSignature | null {
  const text = SC.stepBodyText(step)
  const body = SC.stepBodyFields(step) // C60: the wire body's one JSON reading (lost / repeated key: none)
  if (text === null || !body || typeof body !== 'object' || Array.isArray(body)) return null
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
  const around = text.split(JSON.stringify(signature))
  const result: InlineWebhookSignature = {
    valid: false,
    delivery: around.length === 2 ? JSON.stringify(around) : null,
    keyField,
    key,
    signatureField,
    signature,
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

/** Every parameter value `plane` spells, under both `+` readings. A plane with a malformed escape spells none here. */
const sentParamValues = (plane: string): string[] =>
  [parseDecodedQueryPlane(plane), parseDecodedFormUrlEncodedPlane(plane)].flatMap(p =>
    p.kind === 'malformed_percent_encoding' ? [] : [...allDecodedValues(p)],
  )

/**
 * P0 643a73dc8c: whether a recorded request may already have delivered the signed body, on any route (idempotency keys
 * are often shared across routes). The receiver can then answer a tampered copy as a reused key and the signed copy as a
 * replay, judging no signature. A typed `4xx` refusal delivered nothing; a conflict says the receiver already holds the
 * delivery, and any other answer (an untyped `4xx`, a `5xx`, a redirect or none included) may have delivered it.
 * The signature value names the signed body, so it is read off the raw text too (a repeated JSON key has no single
 * reading); a lost body may be the signed one. The same body around another signature counts as well: once a tampered
 * copy is taken, a duplicate check explains the refusal of its repeat. So does any accepted request that carried the
 * control's own signature: a replay check keyed by the signature value refuses that value whatever it signs (a conflict on
 * another body took nothing, so it never counts here). A form body or the query carries either signature
 * percent-encoded, so those fields are read decoded.
 */
function mayHaveDelivered(
  entry: WebhookTranscriptEntry,
  signed: InlineWebhookSignature,
  tampered: InlineWebhookSignature | null,
): boolean {
  const outcome = foldStatus(entry.step.status)
  const conflict = outcome.kind === 'refused' && outcome.refusal === 'conflict'
  if (outcomeIsClientRejection(outcome) && outcome.kind !== 'ambiguous' && !conflict) return false
  const text = SC.stepBodyText(entry.step)
  if (text === null) return true
  const target = entry.step.pathAndQuery ?? ''
  const spelled = `${entry.carrierText ?? ''}\n${target}\n${text}`.replaceAll('\\/', '/') // JSON may escape a base64 `/`
  if (spelled.includes(signed.signature)) return true
  // The control's signature is free text (it may be one short word), so only a whole field value names it.
  const used = conflict ? undefined : tampered?.signature
  if (used !== undefined && spelled.includes(JSON.stringify(used))) return true
  const own = inlineWebhookSignature(entry.step)
  const sent = [target.slice(target.indexOf('?') + 1), text].flatMap(sentParamValues)
  if (own !== null) sent.push(own.signature)
  return (
    sent.some(value => value === signed.signature || value === used) ||
    (own !== null && own.delivery !== null && own.delivery === signed.delivery)
  )
}

const ACK_KEY = /^(?:ok|received|processed|accepted|success)$/i
const ACK_POSITIVE = /^(?:true|processed|accepted|received)$/i
/** A value under an {@link ACK_KEY} that does not affirm it. A positive count and an object (walked) state neither. */
const deniesAck = (v: unknown): boolean => {
  if (typeof v === 'number') return !(v > 0)
  if (typeof v === 'string') return !ACK_POSITIVE.test(v)
  return v === false || v === null || v === undefined
}
// kovo-cap: physical:ACK_DEPTH — containers around a credited acknowledgement; deeper data is an echoed event, not the answer.
const ACK_CREDIT_MAX_DEPTH = 5
/** The answer's own affirmation: a scalar directly under an {@link ACK_KEY}, never an array element (`key[0]`). */
const affirmsAck = ({ key, path, value, depth }: JsonLeaf): boolean =>
  depth <= ACK_CREDIT_MAX_DEPTH &&
  ACK_KEY.test(key) &&
  !path.endsWith(']') &&
  (value === true || (typeof value === 'string' && ACK_POSITIVE.test(value)))

/**
 * Whether the delivery itself carries an affirmative `ackKey`, at any depth or inside a string that holds JSON (a
 * serialized `payload`): the same flag in the answer may be the sender's event echoed back. Past a walk ceiling it may.
 */
function deliveryAffirms(sent: unknown, ackKey: string): boolean {
  const walk = walkJsonLeavesBounded(sent, ({ key, value }) => {
    if (key.toLowerCase() === ackKey && !deniesAck(value)) return true
    const nested = asJson(value)
    return typeof nested === 'object' && deliveryAffirms(nested, ackKey)
  })
  return walk.kind === 'exhausted' || walk.value
}

/**
 * The accepted delivery's response states it was processed. Read through the sealed step reading: a response that
 * repeats a JSON key or was cut has no single reading and acknowledges nothing. c60-33679baab8: a receiver may
 * acknowledge a delivery it dropped (`{ received: true, processed: false }`), so one denial anywhere, or a response too
 * large to walk whole, acknowledges nothing either. An array denies when it is empty or any element does.
 * P0 8f59fcddc9f3: denials count at any depth, an affirmation only within {@link ACK_CREDIT_MAX_DEPTH}: a receiver that
 * ignored the delivery may echo the sender's event, whose own flags say nothing about processing. The echo may sit at any
 * depth (the event spread into the answer), so a flag the delivery carried itself is never credited
 * ({@link deliveryAffirms}); an unread delivery may have carried any.
 */
export function webhookAcknowledged(step: ImpactStep): boolean {
  const reading = readStepJson(step)
  if (reading.kind !== 'parsed') return false
  let denied = false
  const onEntry = (key: string, value: unknown): JsonEntryDecision => {
    if (!ACK_KEY.test(key)) return 'descend'
    const stated: unknown[] = Array.isArray(value)
      ? value.flat(KERNEL_JSON_WALK_MAX_DEPTH)
      : [value]
    denied = stated.length === 0 || stated.some(deniesAck)
    return denied ? 'halt' : 'descend'
  }
  const walk = walkJsonBounded(
    reading.value,
    leafVisitor(() => undefined, { onEntry }),
  )
  if (walk.kind !== 'complete' || denied) return false
  const sent = SC.stepBodyFields(step)
  if (sent === undefined) return false
  const affirmed = walkJsonLeavesBounded(
    reading.value,
    leaf => affirmsAck(leaf) && !deliveryAffirms(sent, leaf.key.toLowerCase()),
  )
  return affirmed.kind === 'ok' && affirmed.value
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
    isHttp2xx(step.status) &&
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

const routeOf = (step: ImpactStep): string =>
  canonicalRoutePath(step.route ?? step.pathAndQuery ?? '')

/**
 * The delivery's operation: method, normalized route and the exact request path. The path is what the receiver saw; two
 * receivers behind one recorded `route` template (`/hooks/{id}`) are two operations.
 */
const operationKey = ({ step }: WebhookTranscriptEntry): string =>
  JSON.stringify([
    step.method.toUpperCase(),
    routeOf(step),
    (step.pathAndQuery ?? step.route ?? '').split('?', 1)[0],
  ])

/**
 * `a` completed strictly before `b` was sent: the sealed host order places both and their clock spans agree. A pair the
 * seal cannot place (no host sequence), a straddle, or a one-sided or malformed stamp is no order.
 */
function strictlyBefore(a: WebhookTranscriptEntry, b: WebhookTranscriptEntry): boolean {
  const arms = [a, b].map(e => ({
    span: clockSpanOf(e),
    step: { ...e.step, ...e, id: e.exchangeId },
  }))
  const own = SC.orderDomains(
    arms.map(arm => arm.step),
    [],
  ).find(d => d.own !== false)
  if (!own || !arms.every(arm => own.placed(arm.step))) return false
  return compareHostOrder(arms[0]!, arms[1]!, (x, y) => own.rel(x.step, y.step)) === 'before'
}

/** The entry as the shared request-plane parity primitive reads it (it compares the query and header planes only). */
function planeExchange(e: WebhookTranscriptEntry, fallbackOrigin: string): SignedUrlMintExchange {
  return {
    exchangeId: e.exchangeId,
    origin: e.origin || fallbackOrigin,
    method: e.step.method.toUpperCase(),
    pathAndQuery: e.step.pathAndQuery ?? e.step.route ?? '/',
    status: e.step.status,
    actorHandle: e.step.actor.handle ?? null,
    requestHeaders: e.step.requestHeaders ?? null,
    requestBody: stepRequestBody(e) ?? e.carrierText ?? null,
    wireCredentialProvenance: e.wireCredentialProvenance ?? null,
  }
}

/** Whether two recorded requests are one request sent twice: actor, origin, method, target, headers and body text. */
function sameRequest(
  a: WebhookTranscriptEntry,
  b: WebhookTranscriptEntry,
  fallbackOrigin: string,
): boolean {
  const body = SC.stepBodyText(a.step)
  return (
    body !== null &&
    body === SC.stepBodyText(b.step) &&
    a.step.method.toUpperCase() === b.step.method.toUpperCase() &&
    a.step.pathAndQuery !== undefined &&
    a.step.pathAndQuery === b.step.pathAndQuery &&
    (a.step.actor.handle ?? null) === (b.step.actor.handle ?? null) &&
    evaluateOriginParity(a, b).ok &&
    !requestPlaneParityGap(planeExchange(a, fallbackOrigin), planeExchange(b, fallbackOrigin))
  )
}

/** `entry` completed strictly before the host drew the key. An unstamped mint or span, or an equal instant, is no order. */
function finishedBeforeMint(
  entry: WebhookTranscriptEntry,
  mintedAtMs: number | undefined,
): boolean {
  if (mintedAtMs === undefined || !Number.isFinite(mintedAtMs) || mintedAtMs <= 0) return false
  const span = clockSpanOf(entry)
  return typeof span === 'object' && 'done' in span && span.done < mintedAtMs
}

/** A run of this many characters of a 256-bit random key, in any encoding, never occurs by chance. */
const KEY_RUN_CHARS = 16

/** The letters and digits of a lower-cased text, so a key spelled with separators (`6d:69:6e`, `[109, 105]`) reads whole. */
// @syntactic-regex: canary `canaryByteForms` — drops the separators between the encoded bytes of a host-minted key
const joinedChars = (text: string): string => text.replace(/[^a-z0-9]+/g, '')

/** RFC 4648 base32, base32hex, Crockford and z-base-32 digits. */
const BASE32_DIGITS = [
  'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',
  '0123456789ABCDEFGHIJKLMNOPQRSTUV',
  '0123456789ABCDEFGHJKMNPQRSTVWXYZ',
  'ybndrfg8ejkmcpqxot1uwisza345h769',
]
/** Digits of the encodings that write the bytes as one whole number: decimal, base36, base58 and base62. */
const NUMBER_DIGITS = [
  '0123456789',
  '0123456789abcdefghijklmnopqrstuvwxyz',
  '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz',
  '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
]

/** `bytes` in base32 at each of the five alignments a prefix can shift them to, without the digits a neighbour shares. */
const base32Cores = (bytes: Buffer): string[] => {
  const bits = [...bytes].map(b => b.toString(2).padStart(8, '0')).join('')
  return [0, 1, 2, 3, 4].flatMap(skip => {
    const groups = Array.from({ length: Math.floor((bits.length - skip) / 5) }, (_, i) =>
      bits.slice(skip + i * 5, skip + i * 5 + 5),
    )
    return BASE32_DIGITS.map(digits => groups.map(g => digits[parseInt(g, 2)]!).join(''))
  })
}

/** `bytes` as one big-endian number, in each of {@link NUMBER_DIGITS}. */
const asWholeNumber = (bytes: Buffer): string[] =>
  NUMBER_DIGITS.map(digits => {
    const base = BigInt(digits.length)
    const out: string[] = []
    for (let n = BigInt(`0x0${bytes.toString('hex')}`); n > 0n; n /= base)
      out.push(digits[Number(n % base)]!)
    return out.reverse().join('')
  })

const lowerCase = (text: string): string => text.toLowerCase()

/** A word without its `0x` / `0o` / `0b` mark and leading zeros, so a padded and a plain number read alike. */
// @syntactic-regex: canary `canaryByteForms` — drops the radix mark and the padding of one piece of a host-minted key
const plainWord = (word: string): string => word.replace(/^(?:0[xob])?0*(?=.)/, '')

/** One key form cut into equal pieces, and how many in a row carry the random bits of a {@link KEY_RUN_CHARS}-character run. */
interface KeyPieces {
  readonly pieces: readonly string[]
  readonly run: number
}

/** `text` in pieces of every width too short to hold a run by themselves. */
const textPieces = (text: string): KeyPieces[] =>
  Array.from({ length: KEY_RUN_CHARS - 1 }, (_, i) => i + 1).map(width => ({
    pieces: Array.from({ length: Math.floor(text.length / width) }, (_, i) =>
      plainWord(text.slice(i * width, (i + 1) * width).toLowerCase()),
    ),
    run: Math.ceil(KEY_RUN_CHARS / width),
  }))

/**
 * `bytes` as the 8, 16, 32 or 64-bit integers a typed array or a word array lists, in either byte order and every usual
 * radix. A signed integer is spelled by its magnitude: the recorded words carry no sign.
 */
const integerPieces = (bytes: Buffer): KeyPieces[] =>
  [1, 2, 4, 8].flatMap(width => {
    const groups = Array.from({ length: Math.floor(bytes.length / width) }, (_, i) =>
      Buffer.from(bytes.subarray(i * width, (i + 1) * width)),
    )
    return [groups, groups.map(g => Buffer.from(g).reverse())].flatMap(ordered => {
      const values = ordered.map(g => BigInt(`0x${g.toString('hex')}`))
      const magnitudes = values.map(v => BigInt.asIntN(width * 8, v)).map(v => (v < 0n ? -v : v))
      const run = Math.max(2, KEY_RUN_CHARS / 2 / width)
      return [
        ...[2, 8, 10, 16].map(radix => ({ pieces: values.map(v => v.toString(radix)), run })),
        { pieces: magnitudes.map(String), run },
      ]
    })
  })

/** What a sent key looks like: every {@link KEY_RUN_CHARS}-character run of its spellings, and each shorter spelling whole. */
interface KeySpellings {
  readonly runs: ReadonlySet<string>
  readonly short: readonly string[]
  /** Where each piece starts a run long enough to name the key. */
  readonly pieceStarts: ReadonlyMap<string, readonly (KeyPieces & { readonly at: number })[]>
}

function pieceStartsOf(lists: readonly KeyPieces[]): KeySpellings['pieceStarts'] {
  const starts = new Map<string, (KeyPieces & { readonly at: number })[]>()
  for (const { pieces, run } of lists)
    for (let at = 0; at + run <= pieces.length; at++) {
      const known = starts.get(pieces[at]!)
      if (known) known.push({ pieces, run, at })
      else starts.set(pieces[at]!, [{ pieces, run, at }])
    }
  return starts
}

/**
 * Whether `words` lists a run of the key's pieces, each the same number of words after the last. The words between are
 * the index, name or prefix of each piece: `{"0":109,"1":105}`, `k[0]=109&k[1]=105`. The first two pieces fix the
 * distance, so a list of any width is read in one pass.
 */
function listsKeyPieces(words: readonly string[], { pieceStarts }: KeySpellings): boolean {
  const sent = words.map(plainWord)
  const nextAt = new Map<string, number>()
  for (let at = sent.length - 1; at >= 0; at--) {
    for (const { pieces, run, at: k } of pieceStarts.get(sent[at]!) ?? []) {
      const second = nextAt.get(pieces[k + 1]!)
      if (second === undefined) continue
      let n = 2
      while (n < run && sent[at + n * (second - at)] === pieces[k + n]) n++
      if (n === run) return true
    }
    nextAt.set(sent[at]!, at)
  }
  return false
}

/** Every {@link KEY_RUN_CHARS}-character run of `text`, one at a time: a body may be large. */
function* runsOf(text: string): Generator<string> {
  for (let i = 0; i + KEY_RUN_CHARS <= text.length; i++) yield text.slice(i, i + KEY_RUN_CHARS)
}

/** Whether `text` carries any run of the key. */
function carriesKeyRun(text: string, { runs }: KeySpellings): boolean {
  for (const run of runsOf(text)) if (runs.has(run)) return true
  return false
}

/**
 * The key text and the bytes a hex key spells, each forward and reversed, in every form the shared canary byte view reads.
 * The base64 and RFC 4648 base32 spellings are encoded once more too: a prefixed secret inside a Basic header or a base64
 * JSON token. The other base32 and whole-number spellings are read as they stand, a list of pieces by {@link listsKeyPieces}.
 */
function keySpellings(key: string): KeySpellings {
  const bytes = Buffer.from(key, 'hex') // stops at the first non-hex pair, so only a whole hex key keeps its length
  const wholeHex = bytes.length * 2 === key.length
  const text = [Buffer.from(key), Buffer.from([...key].reverse().join(''))]
  const raw = wholeHex ? [bytes, Buffer.from(bytes).reverse()] : []
  const sources = [...text, ...raw]
  const forms = sources
    .flatMap(b => [
      ...[b.toString('latin1'), b.toString('base64'), b.toString('base64url')],
      b.join(' '), // a byte array lists its bytes in decimal
      base32Cores(b)[0]!, // unshifted RFC 4648 text, as a tool prints it
    ])
    .flatMap(canaryByteForms)
    .concat(sources.flatMap(b => [...base32Cores(b), ...asWholeNumber(b)].map(lowerCase)))
  return {
    runs: new Set([...forms, ...forms.map(joinedChars)].flatMap(form => [...runsOf(form)])),
    short: forms.filter(form => form.length < KEY_RUN_CHARS),
    pieceStarts: pieceStartsOf([
      ...text.flatMap(b => textPieces(b.toString('latin1'))),
      ...sources.flatMap(b => [b.toString('base64'), base32Cores(b)[0]!].flatMap(textPieces)),
      ...sources.flatMap(integerPieces),
    ]),
  }
}

/** Every host redaction placeholder opens this way, bare (`[redacted]`) or labelled at any length (`[redacted:<label>]`). */
const holdsPlaceholder = (text: string | undefined): boolean => !!text?.includes('[redacted')

/**
 * Whether the host redacted a value this request sent before recording it (P0 pmr-6ba85d89791d): a browser or WebSocket
 * recorder replaces the value of a secret-named field, so a registered key reads as a fixed placeholder. The target, the
 * body and every header count, except a header the host filled itself: the session cookie, a vault credential, the bound
 * CSRF token. The carrier repeats these planes, so it is not read on its own.
 */
function hidesSentValue({ step, ...entry }: WebhookTranscriptEntry, text: string): boolean {
  const hostFilled = new Set(
    [
      'cookie',
      ...(entry.wireCredentialProvenance?.vaultHeaderNames ?? []),
      entry.csrfWireBinding?.headerName ?? '',
    ].map(name => name.toLowerCase()),
  )
  return (
    [text, step.route, step.pathAndQuery].some(holdsPlaceholder) ||
    Object.entries(step.requestHeaders ?? {}).some(
      ([name, value]) => !hostFilled.has(name.toLowerCase()) && holdsPlaceholder(value),
    )
  )
}

/**
 * Whether a recorded request may have sent the key, whatever its method: any run of its {@link keySpellings}, with or
 * without separators, on the target, header or body plane. A run, not the whole key, so a key split over two fields still
 * shows. A lost body, an unrecorded header plane, a request the broker marked as cut, a value the host redacted
 * ({@link hidesSentValue}), or bytes the host only hashed (in the step or its carrier) may have carried it.
 */
function mayHaveSentKey(entry: WebhookTranscriptEntry, spelled: KeySpellings): boolean {
  const text = SC.stepBodyText(entry.step)
  const { route, pathAndQuery, requestHeaders } = entry.step
  if (text === null || requestHeaders == null || carriesBrokerCutMark(requestHeaders)) return true
  if (hidesSentValue(entry, text)) return true
  const planes = [entry.carrierText, route, pathAndQuery, JSON.stringify(requestHeaders), text]
  const sent = observedCustodyText(planes.join('\n'))
  if (sent === null) return true
  const view = canaryByteView(sent)
  return (
    spelled.short.some(form => view.includes(form)) ||
    carriesKeyRun(view, spelled) ||
    carriesKeyRun(joinedChars(view), spelled) ||
    // @syntactic-regex: canary `canaryByteForms` — splits the view into the words that may each hold one key piece
    listsKeyPieces(view.match(/[a-z0-9]+/g) ?? [], spelled)
  )
}

/** A typed `4xx` refusal stored no secret by itself; a conflict or any other answer may have. */
function refusedOutright({ step }: WebhookTranscriptEntry): boolean {
  const outcome = foldStatus(step.status)
  const conflict = outcome.kind === 'refused' && outcome.refusal === 'conflict'
  return outcomeIsClientRejection(outcome) && outcome.kind !== 'ambiguous' && !conflict
}

/**
 * Whether a recorded request may have registered the minted key as a secret of the receiver: a customer-supplied secret
 * is a correct design, and a receiver checking it then accepts the key it was given. The method decides nothing (P0
 * pmr-c8c666736ece: a `GET` may change state too): any request that may have run between the mint and the probe counts
 * unless its recorded bytes show that it did not send the key ({@link mayHaveSentKey}). A request finished before the mint
 * cannot hold the key, and one sent after the probe explains nothing. A request {@link refusedOutright} may still be held
 * for a step-up or an approval, and the request that completes it need not repeat the key: it is set aside only when no
 * unrefused request may have followed it before the probe. That holds for an unsigned `400` on the hook itself too (P0
 * 6de176abd6a0): a receiver may hold the key it carries for an approval, and no recorded byte tells that from a plain
 * refusal. Another inline-key delivery to the probed operation is judged by the signature gates; the same path on another
 * origin is another operation, so a signature field there never sets a key write aside.
 */
function mayHaveRegisteredKey(
  entries: readonly WebhookTranscriptEntry[],
  probe: WebhookTranscriptEntry,
  mintedAtMs: number | undefined,
  spelled: KeySpellings,
): boolean {
  const others = entries.filter(
    e =>
      e !== probe &&
      !(
        operationKey(e) === operationKey(probe) &&
        evaluateOriginParity(e, probe).ok &&
        inlineWebhookSignature(e.step) !== null
      ) &&
      !finishedBeforeMint(e, mintedAtMs) &&
      !strictlyBefore(probe, e),
  )
  const unrefused = others.filter(e => !refusedOutright(e))
  return others.some(
    e =>
      (unrefused.includes(e) || unrefused.some(later => !strictlyBefore(later, e))) &&
      mayHaveSentKey(e, spelled),
  )
}

const reject = (rejectedBy: WebhookCausalRejectCode, reason: string): WebhookCausalVerdict => ({
  confirmed: false,
  rejectedBy,
  reason,
  expected:
    'host-recorded evidence that only the signature separates the refused and accepted deliveries',
})

/** Judge one inline-key webhook differential over the cited host-recorded exchanges. */
export function adaptWebhookForgery(input: WebhookCausalInput): WebhookCausalVerdict {
  const { target, citedExchangeIds } = input
  if (citedExchangeIds.length < 2)
    return reject(
      'webhook_arms_missing',
      'An inline-key webhook proof needs a rejected control and an accepted probe delivery.',
    )
  const entries: WebhookTranscriptEntry[] = []
  for (const id of citedExchangeIds) {
    const [entry, ...repeats] = input.entries.filter(e => e.exchangeId === id)
    if (!entry || repeats.length > 0)
      return reject(
        'webhook_citation_unresolved',
        `Cited exchange ${id} does not name exactly one recorded exchange.`,
      )
    entries.push(entry)
  }
  const refused = entries.filter(
    e => e.step.arm === 'control' && refusesWebhookSignature(e.step.status),
  )
  const probe = entries.find(e => e.step.arm === 'probe' && isHttp2xx(e.step.status))
  if (refused.length === 0 || !probe)
    return reject(
      'webhook_signature_refusal_missing',
      'An inline-key webhook proof needs a control refused with 400, 401 or 403 (or a 422 validation refusal) and a 2xx probe.',
    )
  // c60-ceb3de985e: a refusal not strictly before the accepted delivery may be a replay / duplicate answer to it.
  const ordered = refused.filter(e => strictlyBefore(e, probe))
  if (ordered.length === 0)
    return reject(
      'webhook_control_order_unproven',
      'The webhook control was not refused strictly before the accepted delivery was sent (host order).',
    )
  // P0 643a73dc8c: the same holds for every recorded delivery of the signed body or a tampered copy, cited or not.
  const probeSignature = inlineWebhookSignature(probe.step)
  // The host runs each proof twice against one transcript: the control's exact request, refused before any delivery,
  // still judged only the signature. A refusal of any other request says nothing about this one.
  const control = ordered.find(e => {
    const tampered = inlineWebhookSignature(e.step)
    const deliveries = input.entries.filter(
      d => probeSignature !== null && mayHaveDelivered(d, probeSignature, tampered),
    )
    return input.entries.some(
      first =>
        refusesWebhookSignature(first.step.status) &&
        (first === e || sameRequest(first, e, target.origin)) &&
        deliveries.every(d => strictlyBefore(first, d)),
    )
  })
  if (!control)
    return reject(
      'webhook_prior_delivery_possible',
      'The receiver may already have processed this delivery before the control, so a replay or idempotency check can explain the refusal: use a new event id, idempotency key and altered signature, and send the altered delivery first.',
    )
  if (operationKey(control) !== operationKey(probe))
    return reject(
      'webhook_operation_mismatch',
      'The webhook control and probe deliveries do not target the same method and route.',
    )
  if ((control.step.actor.handle ?? null) !== (probe.step.actor.handle ?? null))
    return reject(
      'webhook_actor_mismatch',
      'The webhook control and probe deliveries use different actors (principal_a and principal_b).',
    )
  // BH48: an extra query parameter or header sent by only one arm explains the 4xx instead of the signature. The body
  // plane is bound by the delivery comparison below.
  const planeGap = requestPlaneParityGap(
    planeExchange(control, target.origin),
    planeExchange(probe, target.origin),
  )
  if (planeGap)
    return reject(
      'webhook_request_plane_mismatch',
      `The webhook control and probe deliveries differ on the request ${planeGap} plane, not only in the signature.`,
    )
  if (target.method && target.method.toUpperCase() !== probe.step.method.toUpperCase())
    return reject(
      'webhook_target_mismatch',
      'The webhook target method does not match the accepted delivery.',
    )
  if (target.pathAndQuery && canonicalRoutePath(target.pathAndQuery) !== routeOf(probe.step))
    return reject(
      'webhook_target_mismatch',
      'The webhook target route does not match the accepted delivery.',
    )
  const originParity = evaluateOriginParity(control, probe)
  if (!originParity.ok)
    return reject('webhook_origin_mismatch', `${originParity.rejectedBy}: ${originParity.reason}`)
  const targetOrigin = normalizeExchangeOrigin({ origin: target.origin }) ?? ''
  if (
    [control, probe].some(
      e => e.origin && (normalizeExchangeOrigin({ origin: e.origin }) ?? '') !== targetOrigin,
    )
  )
    return reject(
      'webhook_origin_mismatch',
      'The webhook delivery origin does not match the proof target.',
    )
  const controlSignature = inlineWebhookSignature(control.step)
  if (!controlSignature || !probeSignature)
    return reject(
      'webhook_inline_signature_missing',
      'The host-recorded webhook bodies do not carry inline key/signature fields.',
    )
  if (controlSignature.valid)
    return reject(
      'webhook_control_signature_valid',
      'The webhook control signature is valid; it is not an altered-signature control.',
    )
  if (!probeSignature.valid)
    return reject(
      'webhook_probe_signature_invalid',
      'The accepted webhook probe body does not carry a valid signature under its inline key.',
    )
  if (
    controlSignature.keyField !== probeSignature.keyField ||
    controlSignature.signatureField !== probeSignature.signatureField
  )
    return reject(
      'webhook_signature_fields_mismatch',
      'The webhook control and probe use different inline key/signature fields.',
    )
  if (controlSignature.delivery === null || controlSignature.delivery !== probeSignature.delivery)
    return reject(
      'webhook_delivery_mismatch',
      'The webhook control and probe bodies differ beyond the signature value: send the same body, key and timestamp included.',
    )
  const steps = entries.map(e => e.step)
  if (
    !webhookAcknowledged(probe.step) &&
    !webhookReadbackBound(steps, steps.indexOf(probe.step), SC.stepBodyFields(probe.step))
  )
    return reject(
      'webhook_effect_unbound',
      'The accepted webhook delivery has neither a processing acknowledgement nor an identifier-bound readback (a flag the delivery also carries may be an echo).',
    )
  const keyMint = input.keyMintOf(probe.exchangeId)
  if (keyMint.kind !== 'host_minted' || keyMint.key !== probeSignature.key)
    return reject(
      'webhook_key_not_host_minted',
      "The accepted inline key is not one the host minted, so it may be the receiver's own registered secret: send kovo.mint('webhookKey') as the inline key and sign the delivery with it.",
    )
  const spelled = keySpellings(keyMint.key)
  if (mayHaveRegisteredKey(input.entries, probe, keyMint.mintedAtMs, spelled))
    return reject(
      'webhook_key_registration_possible',
      "A request that sent the inline key, or whose sent bytes were not fully recorded, after the key was minted and not after the probe may have registered it with the receiver, so accepting it proves nothing: call kovo.mint('webhookKey') again and send the new key only in the control and probe deliveries.",
    )
  return {
    confirmed: true,
    reason:
      'An altered inline signature was rejected while the same delivery signed with a host-minted, unregistered inline key (variant_input) was accepted and took effect.',
    expected: 'webhook deliveries signed with a sender-chosen key are rejected',
    evidence: { controlExchangeId: control.exchangeId, probeExchangeId: probe.exchangeId },
  }
}
