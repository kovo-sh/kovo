/**
 * R3-05 assessment of mitigation observed within a host-recorded invalid-attempt burst.
 *
 * C60: every arm is read through one sealed `EvidenceView` (`outcome_oracle_exchanges`, `legacy_host_window`) beside a
 * host-ledger origin arm (completion seq `0`): host order comes only from `view.order` and bodies only from the seal
 * (a cut, lossy or repeated-key body is unseen and fails closed). A second seal (`protocol_state_arms`, no origin arm)
 * reads the prove host's `sentOrder` / `doneOrder` stamps: every guess must have landed before the control was handed
 * off (one-sided stamps fail closed; wholly unstamped arms keep completion order), and the control must also be sent at
 * or after every burst response landed in the host timing window (`timestampMs + latencyMs`): a control straddling an
 * in-flight burst request never confirms.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import {
  attestPrincipalValue,
  type AuthCustodyRoute,
  type ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import type {
  EvidenceView,
  OutcomeOracleSealExchange,
  ProtocolStateSealExchange,
} from '../evidence-view/types.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import {
  bodyTokenLive,
  controlFlipsToOk,
  maskSelfChurn,
  typedEnvelopeDenial,
} from '../support/anti-abuse-envelope.ts'
import {
  controlRedirectAdmitted,
  redirectLocation,
  type ControlLivenessProof,
} from '../support/anti-abuse-readback-control.ts'
import {
  evaluateWireParityGate,
  isAuthFailureClass,
  isGraphqlFailure,
  type AntiAbuseWireParityFacts,
} from '../support/anti-abuse-wire-parity.ts'
import { legacyClockBefore, type ClockArm } from '../support/host-order.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeIsOk,
  type SealedOutcome,
} from '../support/typed-outcome.ts'
import {
  CONTROL_OR_SPACE_RE,
  isHostVerifiedExchangeWitness,
  normalizeHttpOrigin,
  type HostVerifiedExchangeWitness,
} from '../support/host-exchange-witness.ts'
import { HTTP_METHOD_RE, normalizeCleanPath } from '../support/modern-saas-custody-bind.ts'

/** Type-only: the reject codes `leads/reject-codes/anti-abuse.ts` must classify (it fails `tsc` on a gap). */
export type AntiAbuseRejectCode =
  | 'anti_abuse_ambient_carrier_on_burst'
  | 'anti_abuse_carrier_not_session'
  | 'anti_abuse_control_twin_mismatch'
  | 'anti_abuse_custody_tenant_unbound'
  | 'anti_abuse_custody_unbound'
  | 'anti_abuse_interval_not_exclusive'
  | 'anti_abuse_operation_unbound'
  | 'anti_abuse_operation_unobserved'
  | 'anti_abuse_preauth_stage_unproven'
  | 'anti_abuse_set_cookie_truncated'
  | 'anti_abuse_wire_parity_unbound'
  | 'control_cadence_mismatch'
  | 'control_fixed_field_mismatch'
  | 'control_matches_invalid_guess'
  | 'control_not_after_burst'
  | 'control_shape_mismatch'
  | 'custody_unbound'
  | 'duplicate_guess_payload'
  | 'guess_not_varied'
  | 'inconsistent_burst_error_code'
  | 'inconsistent_burst_status'
  | 'insufficient_invalid_burst'
  | 'invalid_sequence'
  | 'invalid_target'
  | 'lockout_detected'
  | 'missing_valid_control'
  | 'non_auth_failure_in_burst'
  | 'principal_not_fixed'
  | 'ratelimit_remaining_decay'
  | 'retry_after_present'
  | 'server_error_in_burst'
  | 'tarpit_backoff_detected'
export type RateLimitHeadersLike = Readonly<Record<string, string>> | null | undefined
export interface AntiAbuseExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly timestampMs?: number | null
  readonly requestHeaders?: RateLimitHeadersLike
  readonly requestBody?: unknown
  readonly responseHeaders?: RateLimitHeadersLike
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly hostWitness?: HostVerifiedExchangeWitness | null
  /** Host-measured ms (<= 1 day), on all burst exchanges or none. */
  readonly latencyMs?: number | null
  /** BH83 prove-host event-order stamps (transport hand-off / response landed); `null` = unstamped. */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
/** A readback + its host liveness bracket: the negative control (only the credential slot swapped), then the replay. */
export interface AntiAbuseTokenReadback {
  readonly readback: AntiAbuseExchange
  readonly negativeControl: AntiAbuseExchange | null
  readonly livenessReplay: AntiAbuseExchange | null
}
export interface AntiAbuseParityInput {
  readonly invalidBurst: readonly AntiAbuseExchange[]
  readonly validControl: AntiAbuseExchange | null | undefined
  readonly authCustody: ObservedAuthCustodyFacts | null
  /**
   * C107: a read carrying a control-minted JSON-body token + its bracket; `null`: unsent, never credits. DJ-AFL: on a
   * wire-proven `2xx` / redirect burst, the post-control's session readback + its cookie-ablation bracket (required).
   */
  readonly tokenReadback?: AntiAbuseTokenReadback | null
  /** DJ-AFL: the valid credential sent before the burst (twin of `validControl`) and its session-cookie readback. */
  readonly preControl?: AntiAbuseExchange | null
  readonly preControlReadback?: AntiAbuseTokenReadback | null
  /** DJ-AFL: broker wire custody proving a `2xx` / redirect burst arm a failed guess (`anti-abuse-wire-parity.ts`). */
  readonly wireParity?: AntiAbuseWireParityFacts | null
  /** Host-recorded `GET`s that may render the login form (the drive's priming reads): the hidden fields it declares. */
  readonly loginPageReads?: readonly AntiAbuseExchange[]
}
export interface AntiAbuseParityVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'anti_abuse_parity'
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
  /** C85-W1-K3B: present only on a host-order reject whose gate is one sealed `BEFORE` obligation (its UNSAT diff). */
  readonly unsat?: ObligationUnsat<CodesOf<typeof BEFORE>, CausesOf<typeof BEFORE>>
}
type Obj = Record<string, unknown>
const MIN_DISTINCT_GUESSES = 15,
  MAX_FIELD_DEPTH = 8,
  NON_NEG_INT_RE = /^\d+$/
const STRUCTURED_RL_REM_RE = /(?:^|[;,]\s*)(?:remaining|r)\s*=\s*(\d+)(?=\s*(?:[;,]|\s*$))/gi
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]),
  FORM_BODY_RE = /^[^=&\s]+=[^&\s]*(?:&[^=&\s]+=[^&\s]*)*$/
const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const rej = (suffix: string, need: string, reason: string, ev: Obj = {}): AntiAbuseParityVerdict =>
  Object.freeze({
    confirmed: false,
    oracleId: 'anti_abuse_parity',
    reason,
    rejectedBy: `anti_abuse_${suffix}`,
    missingEvidence: Object.freeze([need]),
    evidence: Object.freeze({ ...ev }),
  })
const guessRej = (role: string, reason: string): AntiAbuseParityVerdict =>
  rej(
    reason === 'empty_guess_payload' ? 'empty_guess_payload' : 'ambiguous_guess_payload',
    'non_empty_distinct_guess_payload',
    `${role}: ${reason}.`,
    { role },
  )
const mit = (suffix: string, need: string, reason: string) => ({ suffix, need, reason })
const med = (xs: number[]): number => xs.sort((a, b) => a - b)[(xs.length - 1) >> 1] ?? NaN
/** Tarpit: last-third median >= 3x first-third and >= 400ms, positive LSQ slope. */
function tarpit(lat: readonly number[]): Obj | null {
  const n = lat.length,
    k = Math.floor(n / 3),
    mx = (n - 1) / 2,
    my = lat.reduce((s, x) => s + x, 0) / n
  const head = med(lat.slice(0, k)),
    tail = med(lat.slice(n - k)),
    slope = lat.reduce((s, y, i) => s + (i - mx) * (y - my), 0)
  return k > 1 && tail >= 3 * head && tail >= 400 && slope > 0
    ? { headMedianMs: head, tailMedianMs: tail }
    : null
}
const isHeaderBag = (h: unknown): boolean =>
  h === null ||
  h === undefined ||
  (typeof h === 'object' &&
    [Object.prototype, null].includes(Object.getPrototypeOf(h) as object | null))
export function getUniqueHeaderCI(
  headers: RateLimitHeadersLike,
  targetLower: string,
): { ok: boolean; value: string | null } {
  let found: string | null = null
  for (const [k, v] of headers && typeof headers === 'object' ? Object.entries(headers) : []) {
    if (k.trim().toLowerCase() === targetLower) {
      if (typeof v !== 'string' || found !== null) return { ok: false, value: null }
      found = v
    }
  }
  return { ok: true, value: found }
}
export function parseNonNegInt(raw: string | null): number | null {
  const t = raw === null ? '' : raw.trim(),
    n = NON_NEG_INT_RE.test(t) ? Number(t) : -1
  return Number.isSafeInteger(n) && n >= 0 ? n : null
}
export function readUniqueIntHeaders(
  headers: RateLimitHeadersLike,
  names: readonly string[],
): { ok: true; values: number[] } | { ok: false; reason: string } {
  const values: number[] = []
  for (const name of names) {
    const hdr = getUniqueHeaderCI(headers, name),
      n = parseNonNegInt(hdr.value)
    if (!hdr.ok || (hdr.value !== null && n === null))
      return { ok: false, reason: `${hdr.ok ? 'invalid' : 'duplicate'}_${name}` }
    if (n !== null) values.push(n)
  }
  return { ok: true, values }
}
function parseTarget(
  ex: AntiAbuseExchange,
): { origin: string; method: string; path: string; query: string } | null {
  const origin = normalizeHttpOrigin(ex.origin),
    method = cleanStr(ex.method).toUpperCase()
  const rawPq = typeof ex.pathAndQuery === 'string' ? ex.pathAndQuery.trim() : ''
  if (
    !origin ||
    !method ||
    !HTTP_METHOD_RE.test(method) ||
    !rawPq.startsWith('/') ||
    rawPq.includes('#') ||
    CONTROL_OR_SPACE_RE.test(rawPq)
  )
    return null
  const qIdx = rawPq.indexOf('?'),
    path = normalizeCleanPath(qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq, false)
  return path ? { origin, method, path, query: qIdx >= 0 ? rawPq.slice(qIdx + 1) : '' } : null
}
/** Decoded guess fields; a repeated name fails closed. */
type Fields = Map<string, string>
const putField = (
  out: Fields,
  name: string,
  value: unknown,
  k = name.normalize('NFC').trim(),
): boolean =>
  Boolean(k) &&
  !out.has(k) &&
  Boolean(out.set(k, value === null || value === undefined ? '' : String(value)))
const putJson = (out: Fields, prefix: string, v: unknown, d: number): boolean =>
  v === null || typeof v !== 'object'
    ? putField(out, prefix || 'body', v)
    : d <= MAX_FIELD_DEPTH &&
      Object.entries(v as Obj).every(([k, x]) =>
        putJson(out, prefix ? `${prefix}.${k}` : k, x, d + 1),
      )
const urlDecode = (s: string): string | null => {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '))
  } catch {
    return null
  }
}
function putPairs(out: Fields, raw: string): boolean {
  for (const part of raw.split('&')) {
    if (!part) continue
    const i = part.indexOf('='),
      k = urlDecode(i >= 0 ? part.slice(0, i) : part),
      v = urlDecode(i >= 0 ? part.slice(i + 1) : '')
    if (k === null || v === null || !putField(out, k, v)) return false
  }
  return true
}
/** `body`: the sealed request text (`null` = none sent; a pre-parsed record was re-encoded by the seal). */
function putBody(out: Fields, body: string | null): boolean {
  if (body === null) return true
  const t = body.trim()
  if (t.startsWith('{') || t.startsWith('[')) {
    try {
      return putJson(out, '', JSON.parse(t), 0)
    } catch {
      return putField(out, 'body', t)
    }
  }
  return FORM_BODY_RE.test(t) ? putPairs(out, t) : !t || putField(out, 'body', t)
}
function putAuthorization(out: Fields, raw: string): boolean {
  const a = raw.trim(),
    sp = a.search(/\s/),
    scheme = a.slice(0, Math.max(sp, 0)).toLowerCase(),
    cred = a.slice(sp + 1).trim()
  if (!a || sp <= 0) return !a || putField(out, 'authorization', a)
  let dec = ''
  if (scheme === 'basic') {
    try {
      dec = atob(cred)
    } catch {
      dec = ''
    }
  }
  const c = dec.indexOf(':')
  return c >= 0
    ? putField(out, 'authorization.user', dec.slice(0, c)) &&
        putField(out, 'authorization.pass', dec.slice(c + 1))
    : putField(out, `authorization.${scheme}`, cred)
}
function extractGuess(
  ex: AntiAbuseExchange,
  query: string,
  body: string | null | undefined,
): { ok: true; fields: Fields; key: string } | { ok: false; reason: string } {
  const fields: Fields = new Map(),
    auth = getUniqueHeaderCI(ex.requestHeaders, 'authorization')
  if (!auth.ok) return { ok: false, reason: 'duplicate_authorization_header' }
  if (
    !putPairs(fields, query) ||
    !putBody(fields, body ?? null) ||
    !putAuthorization(fields, auth.value ?? '')
  )
    return { ok: false, reason: 'ambiguous_guess_fields' }
  // An unseen body (`undefined`) is rejected by the caller once the operation bind has run.
  if (fields.size === 0 && body !== undefined) return { ok: false, reason: 'empty_guess_payload' }
  const key = [...fields]
    .sort((a, b) => (a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => [k, v.normalize('NFC').trim()])
  return { ok: true, fields, key: JSON.stringify(key) }
}
/** Fixed fields reach the control unchanged; varying fields are fresh per guess. */
function checkFields(
  burst: readonly Fields[],
  ctrl: Fields,
  custody: ObservedAuthCustodyFacts,
): { varying: string[] } | ReturnType<typeof mit> {
  const names = [...new Set(burst.flatMap(f => [...f.keys()]))].sort(),
    varying: string[] = []
  if (ctrl.size !== names.length || names.some(n => !ctrl.has(n)))
    return mit(
      'control_shape_mismatch',
      'valid_control_same_guess_fields',
      'Control fields differ.',
    )
  const digests = new Set(custody.attestedPrincipalValues)
  let principalFixed = false
  for (const n of names) {
    const vals = burst.map(f => f.get(n)),
      controlValue = ctrl.get(n)!
    const distinct = new Set(vals)
    const attested = (value: string) => digests.has(attestPrincipalValue(value))
    if (distinct.size === 1 && vals[0] !== undefined) {
      if (controlValue !== vals[0])
        return mit(
          'control_fixed_field_mismatch',
          'valid_control_same_fixed_fields',
          `validControl changed ${n}.`,
        )
      principalFixed ||= attested(controlValue)
    } else if (attested(controlValue) || vals.some(v => v !== undefined && attested(v))) {
      return mit('principal_not_fixed', 'single_fixed_principal_across_burst', `Rotates ${n}.`)
    } else {
      const canonical = (value: string) => value.normalize('NFC').trim()
      const unique = new Set(vals.filter((v): v is string => v !== undefined).map(canonical))
      if (unique.size !== vals.length)
        return mit('guess_not_varied', 'every_varying_guess_field_distinct', `${n} repeats.`)
      if (unique.has(canonical(controlValue)))
        return mit(
          'control_matches_invalid_guess',
          'distinct_valid_control_credential',
          `validControl reuses ${n}.`,
        )
      varying.push(n)
    }
  }
  if (!principalFixed)
    return mit(
      'principal_not_fixed',
      'single_fixed_principal_across_burst',
      'No fixed host-attested principal leaf.',
    )
  return { varying }
}
const SEAL_EPOCH = Object.freeze({ id: 'c60-anti-abuse-parity' })
/** Host-ledger origin arm (a NUL never survives `CONTROL_OR_SPACE_RE`): every arm must follow it (seq `> 0`). */
const ORIGIN_ARM: OutcomeOracleSealExchange = Object.freeze({
  exchangeId: '\0anti-abuse:origin',
  seq: 0,
  method: '',
  pathAndQuery: '',
  status: 0,
})
/** `view`: arms behind the origin arm; `stamps`: the same arms on the host event-order (`sentOrder`/`doneOrder`) axis. */
type SealedArms = { readonly view: EvidenceView; readonly stamps: EvidenceView }
/** C78-W3A `Before`: sealed host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'anti_abuse_arm_not_before')
/** `Before(a, b)` over one sealed view, the whole result (`ok` or its frozen UNSAT diff). */
const hostOrder = (v: EvidenceView, a: string, b: string) =>
  evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} })
const hostBefore = (v: EvidenceView, a: string, b: string): boolean => hostOrder(v, a, b).ok
/** The first burst arm `Before(arm, ctrl)` fails for on `v`, with that obligation's UNSAT diff (`null`: all hold). */
function firstUnordered(
  v: EvidenceView,
  burst: readonly { ex: AntiAbuseExchange }[],
  ctrl: string,
) {
  for (const { ex } of burst) {
    const order = hostOrder(v, ex.exchangeId, ctrl)
    if (!order.ok) return { exchangeId: ex.exchangeId, unsat: order }
  }
  return null
}
/** Seals every well-formed arm whole (first copy of an id; only the seal reads `seq`, stamps or bodies); `null` = refused. */
function armViews(arms: readonly AntiAbuseExchange[]): SealedArms | null {
  const seen = new Set([ORIGIN_ARM.exchangeId]),
    exchanges: ProtocolStateSealExchange[] = [ORIGIN_ARM]
  for (const ex of arms) {
    if (!ex || typeof ex !== 'object' || typeof ex.exchangeId !== 'string') continue
    if (!ex.exchangeId || seen.has(ex.exchangeId)) continue
    if (!isHeaderBag(ex.requestHeaders) || !isHeaderBag(ex.responseHeaders)) continue
    seen.add(ex.exchangeId)
    exchanges.push({ ...ex, status: ex.status ?? 0 })
  }
  try {
    const view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: SEAL_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
    // The unstamped origin arm stays out: a mixed stamped/unstamped pair is `unordered` under legacy custody.
    const stamps = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: SEAL_EPOCH,
      custody: 'legacy_host_window',
      exchanges: exchanges.slice(1),
    })
    return { view, stamps }
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/** Sealed request text: `null` = none sent, `undefined` = unseen (lossy, unsealed or a repeated JSON key). */
function sealedRequestText(
  view: EvidenceView,
  ref: AttestedExchangeRef,
): string | null | undefined {
  const att = view.rawBodyText(ref, 'request')
  if ('kind' in att) return att.suffix === 'envelope_absent' ? null : undefined
  const text = view.read(att)
  return repeatsJsonKey(text) ? undefined : text
}
/** A complete sealed response: raw `text` (`null` = no body) and its JSON document, else the raw text. */
type SealedResponse = { readonly text: string | null; readonly doc: unknown }
const NO_RESPONSE: SealedResponse = Object.freeze({ text: null, doc: null })
/** `null` = unseen: a cut or lossy envelope, or JSON repeating a key (a last-wins fold hides a reading). */
function sealedResponse(view: EvidenceView, ref: AttestedExchangeRef): SealedResponse | null {
  const att = view.rawBodyText(ref, 'response')
  if ('kind' in att) return att.suffix === 'envelope_absent' ? NO_RESPONSE : null
  const text = view.read(att),
    json = view.responseJson(ref)
  if ('kind' in json) return json.suffix === 'json_malformed' ? { text, doc: text } : null
  return repeatsJsonKey(text) ? null : { text, doc: view.read(json) }
}
function detectMitigation(ex: AntiAbuseExchange) {
  const id = ex.exchangeId
  if (foldStatus(ex.status).kind === 'throttled')
    return mit('throttled_429', 'zero_429_throttle_responses', `${id} returned 429.`)
  if (ex.status === 503)
    return mit('throttled_503', 'zero_503_throttle_responses', `${id} returned 503.`)
  if (ex.status === 423)
    return mit('lockout_detected', 'zero_lockout_responses', `${id} returned 423.`)
  const retry = getUniqueHeaderCI(ex.responseHeaders, 'retry-after')
  if (!retry.ok || retry.value !== null)
    return mit('retry_after_present', 'zero_retry_after_headers', `${id} emitted Retry-After.`)
  return null
}
/**
 * One guess's answer: an auth-denial status, a `2xx` page (the form re-rendered) or a same-origin redirect. Only the first
 * is a failed guess on its own; the others need the wire-parity gate. The host drive shares this one reading.
 */
export type BurstAnswer =
  | { readonly kind: 'auth_denied' }
  | { readonly kind: 'page_2xx' }
  /** `location`: the resolved `origin + pathname + search`. */
  | { readonly kind: 'login_redirect'; readonly location: string }

/** The answer class of one guess (`null`: none of them, never a failed guess). */
export function burstAnswerOf(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): BurstAnswer | null {
  const wire = foldStatus(status)
  if (isAuthFailureClass(wire)) return { kind: 'auth_denied' }
  if (outcomeIsOk(wire)) return { kind: 'page_2xx' }
  const target = redirectLocation(status, location, request)
  return target === null ? null : { kind: 'login_redirect', location: target }
}
const locationOf = (ex: AntiAbuseExchange): string | null =>
  getUniqueHeaderCI(ex.responseHeaders, 'location').value
/** Counters from the RateLimit field and its deployed dedicated header forms. */
function remSignature(
  headers: RateLimitHeadersLike,
): { ok: true; sig: string; zero: boolean } | { ok: false; reason: string } {
  const parts: string[] = [],
    seen = new Set<string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const name = k.trim().toLowerCase()
    if (name !== 'ratelimit' && name !== 'ratelimit-remaining' && name !== 'x-ratelimit-remaining')
      continue
    if (seen.has(name) || typeof v !== 'string')
      return { ok: false, reason: `${seen.has(name) ? 'duplicate' : 'invalid'}_${name}` }
    seen.add(name)
    for (const raw of name === 'ratelimit'
      ? [...v.matchAll(STRUCTURED_RL_REM_RE)].map(m => m[1] ?? '')
      : [v]) {
      const n = parseNonNegInt(raw)
      if (n === null) return { ok: false, reason: `invalid_${name}` }
      parts.push(`${name}=${n}`)
    }
  }
  return { ok: true, sig: parts.sort().join(','), zero: parts.some(p => p.endsWith('=0')) }
}
const contentType = (ex: AntiAbuseExchange) =>
  getUniqueHeaderCI(ex.responseHeaders, 'content-type').value
/** Canonical HTTP clock representations linked to the recorded exchange window. */
function clockLocked(value: unknown, ex: AntiAbuseExchange): boolean {
  const stamp = ex.timestampMs
  if (stamp == null) return false
  if (value === stamp) return true
  const instant = new Date(stamp)
  if (!Number.isFinite(instant.getTime())) return false
  if (value === instant.toISOString() || value === String(stamp)) return true
  if (typeof value !== 'string') return false
  const parsed = Date.parse(value)
  return (
    new Date(parsed).toUTCString() === value &&
    parsed >= Math.floor(stamp / 1000) * 1000 &&
    parsed <= stamp + (ex.latencyMs ?? 0)
  )
}
type BurstRow = {
  ex: AntiAbuseExchange
  ref: AttestedExchangeRef
  guessKey: string
  fields: Fields
  /** Every request-plane string the arm sent: target, header values, sealed body text. */
  planes: string[]
}
const headerValues = (ex: AntiAbuseExchange): string[] =>
  Object.values(ex.requestHeaders ?? {}).filter(v => typeof v === 'string')
const requestPlanes = (ex: AntiAbuseExchange, body: string | null | undefined): string[] => [
  ex.pathAndQuery,
  ...headerValues(ex),
  ...(body ? [body] : []),
]
type ResponseRow = Pick<BurstRow, 'ex' | 'fields'> & {
  headers: Map<string, string>
  nonce: string | undefined
  /** Sealed raw response text (`null` = no body). */
  text: string | null
}
const CSP_NONCE = /'nonce-([A-Za-z0-9+/_-]+={0,2})'/g
/** A CSP nonce declaration supplies an independent wire role for an otherwise opaque changing string. */
function responseRow(
  { ex, fields }: Pick<BurstRow, 'ex' | 'fields'>,
  text: string | null,
): ResponseRow | null {
  const headers = new Map<string, string>()
  for (const [key, value] of Object.entries(ex.responseHeaders ?? {})) {
    const name = key.toLowerCase()
    if (name !== key.trim().toLowerCase() || typeof value !== 'string' || headers.has(name))
      return null
    headers.set(name, value)
  }
  const directives = (headers.get('content-security-policy') ?? '').split(';').map(s => s.trim())
  const nonces = new Set(
    directives.flatMap(d =>
      /^(?:default-src|(?:script|style)-src(?:-elem)?)\s/.test(d)
        ? [...d.matchAll(CSP_NONCE)].map(m => m[1]!)
        : [],
    ),
  )
  const nonce = nonces.size === 1 ? nonces.values().next().value : undefined
  return { ex, fields, headers, nonce, text }
}
/** Unicode order and multiplicity are preserved. Exact framing also preserves punctuation and symbols. */
function sameFraming(values: readonly string[], substitutions: readonly string[]): boolean {
  if (new Set(substitutions).size !== values.length) return false
  const framed = values.map((value, i) => {
    const substitution = substitutions[i]!
    return substitution && value.includes(substitution) ? value.split(substitution) : null
  })
  const first = framed[0]
  if (!first) return false
  const signature = (parts: readonly string[]) => JSON.stringify([parts.map(unicodeTokens), parts])
  const reference = signature(first)
  return framed.every(parts => parts !== null && signature(parts) === reference)
}
function homogeneousLeaf(
  values: readonly unknown[],
  rows: readonly ResponseRow[],
  reflect = true,
): boolean {
  if (values.every(value => Object.is(value, values[0]))) return true
  if (
    values.every((value, i) => typeof value === typeof values[0] && clockLocked(value, rows[i]!.ex))
  )
    return true
  if (!values.every((value): value is string => typeof value === 'string')) return false
  const nonces = rows.map(row => row.nonce)
  if (nonces.every((nonce): nonce is string => nonce !== undefined) && sameFraming(values, nonces))
    return true
  // Reflection: same request leaf, fresh per exchange; never headers or integer counters (guess-coincident decay).
  if (!reflect || values.some(v => NON_NEG_INT_RE.test(v))) return false
  return [...rows[0]!.fields].some(
    ([key, value]) =>
      values[0] === value &&
      rows.every((row, i) => row.fields.get(key) === values[i]) &&
      new Set(values).size === values.length,
  )
}
function homogeneousDocument(
  values: readonly unknown[],
  rows: readonly ResponseRow[],
  depth = 0,
): boolean {
  if (depth > MAX_FIELD_DEPTH) return false
  const first = values[0]
  if (first === null || typeof first !== 'object') return homogeneousLeaf(values, rows)
  const keys = Object.keys(first)
  return (
    values.every(
      (value): value is Obj =>
        value !== null &&
        typeof value === 'object' &&
        (Array.isArray(value) || isHeaderBag(value)) &&
        Array.isArray(value) === Array.isArray(first) &&
        Object.keys(value).length === keys.length &&
        keys.every(key => Object.hasOwn(value, key)),
    ) &&
    keys.every(key =>
      homogeneousDocument(
        values.map(value => value[key]),
        rows,
        depth + 1,
      ),
    )
  )
}
function homogeneousHeaders(rows: readonly ResponseRow[]): boolean {
  const first = rows[0]!.headers
  return (
    rows.every(row => row.headers.size === first.size) &&
    [...first.keys()].every(name => {
      const values = rows.map(row => row.headers.get(name))
      if (!values.every((value): value is string => value !== undefined)) return false
      if (
        name === 'content-length' &&
        rows.every(
          (row, i) => row.text !== null && values[i] === String(Buffer.byteLength(row.text)),
        )
      )
        return true
      return homogeneousLeaf(values, rows, false)
    })
  )
}
function hasLiveCookie(raw: string, name: string, ctrl: AntiAbuseExchange): boolean {
  const cookies = raw
    .split(/,(?=\s*[^;,=\s]+=)/)
    .map(cookie => cookie.split(';').map(part => part.trim()))
    .filter(([pair]) => pair?.slice(0, pair.indexOf('=')) === name)
  if (cookies.length !== 1) return false
  const [pair, ...attributes] = cookies[0]!
  if (!/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+$/.test(pair!.slice(name.length + 1)))
    return false
  const attrs = new Map<string, string>()
  for (const attribute of attributes) {
    const [key, ...parts] = attribute.split('=')
    const attr = key!.trim().toLowerCase()
    if (attrs.has(attr)) return false
    attrs.set(attr, parts.join('=').trim())
  }
  const url = new URL(ctrl.origin)
  const domain = attrs.get('domain')?.replace(/^\./, '').toLowerCase()
  if (domain !== undefined && domain !== url.hostname) return false
  if (attrs.has('secure') && url.protocol !== 'https:') return false
  const age = attrs.get('max-age')
  if (age !== undefined) return (parseNonNegInt(age) ?? 0) > 0
  const expires = attrs.get('expires')
  return expires === undefined || Date.parse(expires) > (ctrl.timestampMs ?? Infinity)
}
/** C51-W1-R5: flattened JSON leaf paths. A control carrying every burst path is the burst envelope, new values. */
const leafPaths = (v: unknown, out: Fields = new Map()): string[] =>
  v !== null && typeof v === 'object' && putJson(out, '', v, 0) ? [...out.keys()] : []
/** The control repeats a burst-constant leaf (same path and value): a denial variant of the burst envelope. */
function sharesBurstLeaf(vals: readonly unknown[], c: unknown, d = 0): boolean {
  if (c === null || typeof c !== 'object' || d > MAX_FIELD_DEPTH) return false
  return Object.entries(c).some(([k, x]) => {
    const vs = vals.map(v => (v !== null && typeof v === 'object' ? (v as Obj)[k] : undefined))
    return x === null || typeof x !== 'object'
      ? vs.every(v => Object.is(v, x))
      : sharesBurstLeaf(vs, x, d + 1)
  })
}
function controlLiveness(
  control: ResponseRow,
  target: { origin: string; method: string; path: string },
  rows: readonly ResponseRow[],
  documents: readonly unknown[],
  custody: ObservedAuthCustodyFacts,
  document: unknown,
  outcome: SealedOutcome,
  proof: ControlLivenessProof,
): boolean {
  const ctrl = control.ex
  const routeKey = (route: typeof target) =>
    JSON.stringify([route.origin, route.method, route.path])
  if (!custody.verifiedLoginTargets.some(route => routeKey(route) === routeKey(target)))
    return false
  const envelope = leafPaths(documents[0])
  if (
    isGraphqlFailure(contentType(ctrl), document) ||
    sharesBurstLeaf(documents, document) ||
    (envelope.length > 0 && envelope.every(path => leafPaths(document).includes(path))) ||
    (document != null &&
      document !== '' &&
      homogeneousDocument([...documents, document], [...rows, control]))
  )
    return false
  // C84-W2 (veto): a control the sealed fold reads as a denial (a login-sink redirect, or a `2xx` / REST `400` / `422`
  // envelope naming an auth denial) or as a partial `ok` (errors beside data) is not a live login, whatever its wire
  // class. Credit stays on the wire: a `2xx`, or a followable redirect off the login and public routes.
  if (outcome.kind === 'denied' || (outcome.kind === 'ok' && outcome.payload === 'partial'))
    return false
  if (!outcomeIsOk(foldStatus(ctrl.status))) {
    if (ctrl.status === null || !REDIRECT_STATUSES.has(ctrl.status)) return false
    if (!controlRedirectAdmitted(ctrl.status, locationOf(ctrl), target, custody, proof))
      return false
  }
  let live = false // C51-W1-R4: every custody carrier keeps one request state; minted => unsent.
  const uniform = custody.authLifecycleNamespaces.every(namespace => {
    const name = namespace.slice(namespace.indexOf(':') + 1)
    const cookie = namespace.startsWith('cookie:')
    const owned = (raw: string | null | undefined, separator = /;/) =>
      (raw ?? '').split(separator).filter(pair => pair.trimStart().startsWith(`${name}=`))
    const states = [ctrl, ...rows.map(r => r.ex)].map(ex => {
      const sent = getUniqueHeaderCI(ex.requestHeaders, cookie ? 'cookie' : name)
      return !sent.ok ? undefined : cookie ? owned(sent.value).join(';').trim() || null : sent.value
    })
    const received = getUniqueHeaderCI(ctrl.responseHeaders, cookie ? 'set-cookie' : name).value
    live ||=
      states[0] === null &&
      Boolean(received?.trim()) &&
      (cookie
        ? rows.every(row => !owned(row.headers.get('set-cookie'), /,(?=\s*[^;,=\s]+=)/).length) &&
          hasLiveCookie(received!, name, ctrl)
        : rows.every(row => !row.headers.has(name)))
    return states.every(state => state !== undefined && state === states[0])
  })
  return uniform && (live || (proof.kind === 'redirect_without_ablation' && proof.bodyTokenLive))
}
export function evaluateAntiAbuseParity(input: AntiAbuseParityInput): AntiAbuseParityVerdict {
  if (!input || typeof input !== 'object' || !Array.isArray(input.invalidBurst))
    return rej('malformed_input', 'valid_anti_abuse_input', 'Invalid input.')
  if (!input.validControl || typeof input.validControl !== 'object')
    return rej('missing_valid_control', 'mandatory_post_burst_valid_control', 'No control.')
  if (input.invalidBurst.length < MIN_DISTINCT_GUESSES) {
    return rej(
      'insufficient_invalid_burst',
      'at_least_15_distinct_invalid_guesses',
      `Burst ${input.invalidBurst.length} < ${MIN_DISTINCT_GUESSES}.`,
    )
  }
  const seenIds = new Set<string>(),
    placed: string[] = []
  const burstRows: BurstRow[] = []
  let target: { origin: string; method: string; path: string } | null = null,
    ctrlFields: Fields = new Map(),
    ctrlPlanes: string[] = [],
    ctrlRef: AttestedExchangeRef | null = null,
    unseenBodyRole: string | null = null
  const all = input.invalidBurst.map((ex, i) => ({ role: `invalidBurst[${i}]`, ex, isCtrl: false }))
  all.push({ role: 'validControl', ex: input.validControl, isCtrl: true })
  const readback = input.tokenReadback?.readback ?? null
  const negative = (readback && input.tokenReadback?.negativeControl) || null
  const liveness = (negative && input.tokenReadback?.livenessReplay) || null
  const pre = input.preControl ?? null,
    preRb = input.preControlReadback ?? null
  const bracketArms = [readback, negative, liveness, pre, preRb?.readback, preRb?.negativeControl]
  bracketArms.push(preRb?.livenessReplay)
  const pageReads = input.loginPageReads ?? []
  const sealed = armViews([
    ...all.map(a => a.ex),
    ...bracketArms.filter(x => x != null),
    ...pageReads,
  ])
  if (!sealed)
    return rej('malformed_exchange', 'valid_exchange_record', 'Host custody refused the seal.')
  const { view, stamps } = sealed
  if ('kind' in view.ref(ORIGIN_ARM.exchangeId))
    return rej('malformed_exchange', 'valid_exchange_record', 'Host custody refused the seal.')
  const strictlyOrdered = (a: string, b: string) => hostBefore(view, a, b) || hostBefore(view, b, a)
  for (const { role, ex, isCtrl } of all) {
    if (!ex || typeof ex !== 'object')
      return rej('malformed_exchange', 'valid_exchange_record', `${role} is malformed.`)
    const id = cleanStr(ex.exchangeId)
    if (!id || CONTROL_OR_SPACE_RE.test(id))
      return rej('malformed_exchange', 'valid_exchange_id', `${role} invalid exchangeId.`)
    if (!isHeaderBag(ex.requestHeaders) || !isHeaderBag(ex.responseHeaders))
      return rej('malformed_exchange', 'plain_header_records', `${role} headers.`)
    if (seenIds.has(id))
      return rej(
        'duplicate_exchange_id',
        'distinct_exchange_ids',
        `Duplicate "${id}" in ${role}.`,
        { role },
      )
    seenIds.add(id)
    if (
      ex.hostWitness != null &&
      (!isHostVerifiedExchangeWitness(ex.hostWitness) || ex.hostWitness.signedExchangeId !== id)
    )
      return rej(
        'unverified_exchange',
        'branded_host_verified_witness',
        `${role} invalid hostWitness.`,
        { role },
      )
    // C60: sealed, host-ordered after the ledger origin (seq > 0) and strictly against every earlier arm (distinct).
    const ref = view.ref(ex.exchangeId)
    if (
      'kind' in ref ||
      !hostBefore(view, ORIGIN_ARM.exchangeId, ex.exchangeId) ||
      !placed.every(p => strictlyOrdered(p, ex.exchangeId))
    )
      return rej(
        'invalid_sequence',
        'distinct_positive_host_seq',
        `${role} invalid or duplicate seq.`,
        { role },
      )
    placed.push(ex.exchangeId)
    const parsed = parseTarget(ex)
    if (!parsed)
      return rej('invalid_target', 'valid_http_target_operation', `${role} invalid target.`, {
        role,
      })
    if (!target) target = { origin: parsed.origin, method: parsed.method, path: parsed.path }
    else if (
      parsed.origin !== target.origin ||
      parsed.method !== target.method ||
      parsed.path !== target.path
    )
      return rej(
        'target_mismatch',
        'identical_canonical_target_operation',
        `${role} mismatches target.`,
        { role },
      )
    const body = sealedRequestText(view, ref)
    unseenBodyRole ??= body === undefined ? role : null // judged after the C-BIND-1 operation bind
    const guess = extractGuess(ex, parsed.query, body)
    if (!guess.ok) return guessRej(role, guess.reason)
    const planes = requestPlanes(ex, body)
    if (isCtrl) [ctrlFields, ctrlRef, ctrlPlanes] = [guess.fields, ref, planes]
    else burstRows.push({ ex, ref, guessKey: guess.key, fields: guess.fields, planes })
  }
  const orderedBurst = [...burstRows].sort((a, b) =>
      hostBefore(view, a.ex.exchangeId, b.ex.exchangeId) ? -1 : 1,
    ),
    ctrl = input.validControl
  const opBinding = bindEvidence(orderedBurst.map(b => operationRequirement(ctrl, b.ex))) // C-BIND-1
  // operation_unbound (decoded contradiction, refuted) vs operation_unobserved (opaque decode, missing evidence).
  if (!opBinding.bound)
    return rej(
      evidenceBindingRejectSuffix(opBinding),
      opBinding.missingEvidence,
      `Op ${opBinding.reason}.`,
      opBinding,
    )
  if (unseenBodyRole !== null) return guessRej(unseenBodyRole, 'unseen_request_body')
  const unplaced = firstUnordered(view, orderedBurst, ctrl.exchangeId)
  if (unplaced)
    return Object.freeze({
      ...rej(
        'control_not_after_burst',
        'post_burst_valid_control_higher_seq',
        'validControl is not host-ordered after every burst arm.',
      ),
      unsat: unplaced.unsat,
    })
  // Completion seq never proves the control was sent after a guess landed: a straddled guess may not have reached the
  // limiter yet. Host order must place every guess's response before the control's hand-off (a one-sided stamp fails).
  const straddled = firstUnordered(stamps, orderedBurst, ctrl.exchangeId)
  if (straddled)
    return Object.freeze({
      ...rej(
        'control_not_after_burst',
        'post_burst_valid_control_host_order',
        `validControl not sent after ${straddled.exchangeId} completed.`,
      ),
      unsat: straddled.unsat,
    })
  // Host ms-clock stamps, never completion seq: a slow (bcrypt / PBKDF2) guess may land after a later-sent one, so send
  // stamps need not rise in completion order. Cadence reads send stamps in send order; the control is sent at or after
  // every guess was sent, and (timed arms) at or after every guess landed (straddle check below).
  const sends: number[] = []
  for (const { ex } of orderedBurst) {
    const time = ex.timestampMs
    if (time == null || !Number.isFinite(time))
      return rej('control_not_after_burst', 'ordered_burst_timestamps', 'Missing burst timestamp.')
    sends.push(time)
  }
  /** One host ms-clock stamp (no span): `legacyClockBefore` orders it inclusively, never by completion seq. */
  const clockAt = (timestampMs: number): ClockArm => ({ span: 'unstamped', timestampMs })
  // Untimed arms carry no landing evidence: only a FIFO burst (sends rise in completion order) may confirm there.
  const fifoSends = sends.every(
    (t, i) => i === 0 || legacyClockBefore(clockAt(sends[i - 1]!), clockAt(t)),
  )
  sends.sort((a, b) => a - b)
  const lastSent = sends[sends.length - 1]!
  const maxBurstGap = Math.max(0, ...sends.slice(1).map((time, i) => time - sends[i]!))
  const ctrlTs = ctrl.timestampMs
  if (ctrlTs == null || !Number.isFinite(ctrlTs))
    return rej('control_not_after_burst', 'post_burst_valid_control_timestamp', 'Control time.')
  const ctrlArm = clockAt(ctrlTs)
  if (!orderedBurst.every(({ ex }) => legacyClockBefore(clockAt(ex.timestampMs!), ctrlArm)))
    return rej('control_not_after_burst', 'post_burst_valid_control_timestamp', 'Control time.')
  const ctrlGap = ctrlTs - lastSent
  if (ctrlGap > maxBurstGap)
    return rej('control_cadence_mismatch', 'control_within_observed_burst_cadence', 'Late control.')
  const seenGuesses = new Set<string>()
  const distinctXff = new Set<string>()
  const responses: ResponseRow[] = []
  const documents: unknown[] = []
  const unseen = (id: string) =>
    rej('inconsistent_burst_error_code', 'homogeneous_burst_responses', `${id} body unseen.`)
  let expectedStatus: number | null = null,
    envelopeBurst = false,
    wireParityPending = false,
    burstLocation: string | null = null
  let remSig: string | null = null
  const lat: number[] = []
  for (const row of orderedBurst) {
    const { ex, ref, guessKey } = row
    if (seenGuesses.has(guessKey))
      return rej(
        'duplicate_guess_payload',
        'distinct_invalid_guess_payloads',
        `Duplicate guess in ${ex.exchangeId}.`,
      )
    seenGuesses.add(guessKey)
    const sealed = sealedResponse(view, ref)
    const m = detectMitigation(ex)
    if (m) return rej(m.suffix, m.need, m.reason, { exchangeId: ex.exchangeId, status: ex.status })
    const wire = foldStatus(ex.status) // C84-W2: the burst's wire class, never a raw status literal
    if (wire.kind === 'error')
      return rej('server_error_in_burst', 'consistent_auth_failure_status', `${ex.exchangeId} 5xx.`)
    if (!sealed) return unseen(ex.exchangeId)
    const document = sealed.doc
    // C107: a 2xx is an auth failure only as a GraphQL failure or a typed-code envelope denial (never `40022`).
    const answer = burstAnswerOf(ex.status, locationOf(ex), target!)
    envelopeBurst = answer?.kind === 'page_2xx'
    const envelopeDenied =
      isGraphqlFailure(contentType(ex), document) || typedEnvelopeDenial(view, ref)
    // DJ-AFL: any other `2xx` page or redirect is a failed guess only on host wire parity (judged once custody binds).
    if (!(answer?.kind === 'auth_denied' || (envelopeBurst && envelopeDenied)))
      if (!answer || !input.wireParity)
        return rej(
          'non_auth_failure_in_burst',
          'consistent_auth_failure_status',
          `${ex.exchangeId} status ${String(ex.status)} not auth failure.`,
        )
      else wireParityPending = true
    if ((expectedStatus ?? ex.status) !== ex.status)
      return rej(
        'inconsistent_burst_status',
        'consistent_auth_failure_status',
        `${ex.exchangeId} shifted.`,
      )
    if (answer?.kind === 'login_redirect') {
      if ((burstLocation ?? answer.location) !== answer.location)
        return rej(
          'inconsistent_burst_error_code',
          'homogeneous_burst_responses',
          `${ex.exchangeId} redirect target shifted.`,
        )
      burstLocation = answer.location
    }
    const rem = remSignature(ex.responseHeaders)
    if (!rem.ok)
      return rej(
        'invalid_ratelimit_header',
        'valid_ratelimit_remaining_headers',
        `${ex.exchangeId}: ${rem.reason}.`,
      )
    if (rem.zero || (remSig ?? rem.sig) !== rem.sig)
      return rej(
        'ratelimit_remaining_decay',
        'zero_ratelimit_remaining_decay',
        `${ex.exchangeId} moved.`,
      )
    const response = responseRow(row, sealed.text)
    if (!response)
      return rej('malformed_exchange', 'unique_response_headers', `${ex.exchangeId} headers.`)
    responses.push(response)
    documents.push(document)
    const xff = getUniqueHeaderCI(ex.requestHeaders, 'x-forwarded-for')
    expectedStatus = ex.status
    remSig = rem.sig
    if (xff.ok && xff.value && xff.value.trim()) distinctXff.add(xff.value.trim().toLowerCase())
    const l = ex.latencyMs
    if (l != null && !(typeof l === 'number' && l >= 0 && l <= 864e5))
      return rej('malformed_exchange', 'valid_latency', ex.exchangeId)
    if (l != null) lat.push(l)
  }
  if (lat.length % orderedBurst.length) return rej('malformed_exchange', 'valid_latency', 'partial')
  const tp = tarpit(lat)
  if (tp)
    return rej(
      'tarpit_backoff_detected',
      'zero_progressive_latency_backoff',
      'Burst latency backs off.',
      tp,
    )
  // C60 straddle: the control is sent at or after every burst response landed in its host window (send + latency) on
  // the ms clock (strict host order is the event-order check above). Validated latencies are on every arm or none: an
  // out-of-order (non-FIFO) burst may confirm only when host landings rise with completion seq (preventing completion
  // order from inverting a tarpit ramp or masking an unmeasured in-flight guess with zero/under-reported latency).
  const landings = lat.length
    ? orderedBurst.map(({ ex }, i) => clockAt(ex.timestampMs! + lat[i]!))
    : []
  const orderedLandings =
    fifoSends ||
    (landings.length > 0 &&
      landings.every((l, i) => i === 0 || legacyClockBefore(landings[i - 1]!, l)))
  if (!orderedLandings || !landings.every(l => legacyClockBefore(l, ctrlArm)))
    return rej(
      'control_not_after_burst',
      'post_burst_valid_control_timestamp',
      'validControl sent while a burst request was in flight.',
    )
  // C107: variance is masked only by observed self-churn on both control populations, never echoed.
  const ctrlSealed = sealedResponse(view, ctrlRef!)
  const churn = orderedBurst.map((b, i) => ({
    doc: documents[i],
    responseText: responses[i]!.text,
    requestPlanes: b.planes,
  }))
  const ctrlChurn = {
    doc: ctrlSealed?.doc,
    responseText: ctrlSealed?.text ?? null,
    requestPlanes: ctrlPlanes,
  }
  const mask = maskSelfChurn(churn, ctrlChurn, MAX_FIELD_DEPTH)
  if (!homogeneousDocument([...mask.burst], responses) || !homogeneousHeaders(responses))
    return rej(
      'inconsistent_burst_error_code',
      'homogeneous_burst_responses',
      'Burst response shifted.',
    )
  const ctrlMit = detectMitigation(ctrl)
  if (ctrlMit)
    return rej('valid_control_failed', 'succeeding_post_burst_valid_control', ctrlMit.reason, {
      status: ctrl.status,
    })
  const custody = input.authCustody // unbound => missing evidence, never a refutation
  if (!custody) return rej('custody_unbound', 'host_auth_custody_facts', 'Custody unbound.')
  const burstFields = orderedBurst.map(b => b.fields)
  const fieldCheck = checkFields(burstFields, ctrlFields, custody)
  if (!('varying' in fieldCheck)) return rej(fieldCheck.suffix, fieldCheck.need, fieldCheck.reason)
  const control = ctrlSealed && responseRow({ ex: ctrl, fields: ctrlFields }, ctrlSealed.text)
  /** A sealed arm host-ordered after `after`, never a burst / control id (else `null`). */
  const readArm = (ex: AntiAbuseExchange | null, after: string) => {
    const ref = ex && !seenIds.has(ex.exchangeId) ? view.ref(ex.exchangeId) : null
    const route = ex && parseTarget(ex)
    if (!ex || !ref || 'kind' in ref || !route || !hostBefore(view, after, ex.exchangeId))
      return null
    const headerNames = Object.keys(ex.requestHeaders ?? {}).map(k => k.toLowerCase())
    return { ref, headerNames, route, wire: { method: ex.method, target: ex.pathAndQuery } }
  }
  /** DJ-AFL: the sealed pre-control (never a burst / control id) bound to the control's operation (C-BIND-1), else `null`. */
  const preArm = (ex: AntiAbuseExchange | null) => {
    const ref = ex && !seenIds.has(ex.exchangeId) ? view.ref(ex.exchangeId) : null
    if (!ex || !ref || 'kind' in ref) return null
    const route = parseTarget(ex),
      body = sealedRequestText(view, ref)
    if (!route || body === undefined || !bindEvidence([operationRequirement(ctrl, ex)]).bound)
      return null
    const guess = extractGuess(ex, route.query, body)
    return guess.ok ? { id: ex.exchangeId, ref, fields: guess.fields } : null
  }
  /** The sealed page reads on the target origin (never a burst / control id). */
  const sealedPageReads = () =>
    pageReads.flatMap(ex => {
      const ref = seenIds.has(ex.exchangeId) ? null : view.ref(ex.exchangeId)
      const route = parseTarget(ex)
      if (!ref || 'kind' in ref || route?.method !== 'GET' || route.origin !== target!.origin)
        return []
      return [{ id: ex.exchangeId, ref, url: route.origin + ex.pathAndQuery.trim() }]
    })
  const preBracket = () => {
    const [r, n, l] = [preRb?.readback, preRb?.negativeControl, preRb?.livenessReplay]
    const a = pre && r ? readArm(r, pre.exchangeId) : null
    const b = a && n ? readArm(n, r!.exchangeId) : null
    const c = b && l ? readArm(l, n!.exchangeId) : null
    return a && b && c ? { readback: a, negativeControl: b, livenessReplay: c, custody } : null
  }
  // Host order pos -> neg -> pos2: each bracket arm strictly after the one before it (a missing arm never credits).
  const rb = readArm(readback, ctrl.exchangeId)
  const nc = rb && negative && readArm(negative, readback!.exchangeId)
  const live = nc && liveness && readArm(liveness, negative!.exchangeId)
  const wireGate = wireParityPending
    ? evaluateWireParityGate({
        facts: input.wireParity!,
        view,
        before: (a, b) => hostBefore(view, a, b) && hostBefore(stamps, a, b),
        custody,
        target: target!,
        burst: orderedBurst.map(b => ({ id: b.ex.exchangeId, ref: b.ref, fields: b.fields })),
        preControl: preArm(pre),
        postControl: { id: ctrl.exchangeId, ref: ctrlRef!, fields: ctrlFields },
        pageReads: sealedPageReads(),
        readback: preBracket(),
        postReadback:
          rb && nc && live
            ? { readback: rb, negativeControl: nc, livenessReplay: live, custody }
            : null,
      })
    : null
  if (wireGate && !wireGate.ok) return rej(wireGate.suffix, wireGate.need, wireGate.reason)
  // A guess sent where a valid login is sent proves no failed guess.
  const landsWithBurst = (ex: AntiAbuseExchange | null) =>
    ex !== null && redirectLocation(ex.status, locationOf(ex), target!) === burstLocation
  if (burstLocation !== null && (landsWithBurst(pre) || landsWithBurst(ctrl)))
    return rej(
      'non_auth_failure_in_burst',
      'burst_redirect_apart_from_valid_controls',
      'Guesses redirect where a valid control does.',
    )
  // R3-05 (0f47de6db3ef): a body token stands in for a minted custody carrier only when it rides one. A bearer
  // `authorization` the auth lifecycle never used (a cookie-session app) is an uncorroborated stand-in (e.g. a token a
  // 200 lockout or pending-challenge envelope mints), so the bracket credits only on an attested carrier.
  const attestedCarrier = (ref: AttestedExchangeRef): boolean => {
    const bearer = view.wireHeaders(ref, 'request', 'authorization')
    return (
      !('kind' in bearer) &&
      (bearer.length === 0 || custody.authLifecycleNamespaces.includes('header:authorization'))
    )
  }
  const bodyLive = () =>
    rb !== null &&
    nc !== null &&
    live !== null &&
    [rb, nc, live].every(arm => attestedCarrier(arm.ref)) &&
    bodyTokenLive(
      {
        view,
        target: target!,
        custody,
        burst: churn,
        control: { ...ctrlChurn, fields: ctrlFields },
      },
      { readback: rb, negativeControl: nc, livenessReplay: live, custody },
      MAX_FIELD_DEPTH,
    )
  const proof: ControlLivenessProof = wireGate?.ok
    ? { kind: 'wire_parity_ablated', carrier: wireGate.carrier }
    : { kind: 'redirect_without_ablation', bodyTokenLive: bodyLive() }
  if (
    !control ||
    // A wire-proven burst's control is the pre-control's twin (its session ablation-proven): a PRG `302` credits.
    (envelopeBurst &&
      proof.kind === 'redirect_without_ablation' &&
      !controlFlipsToOk(view, ctrlRef!)) ||
    !controlLiveness(
      control,
      target!,
      responses,
      [...mask.burst],
      custody,
      mask.control,
      foldSealedOutcome(view, ctrlRef!),
      proof,
    )
  )
    return rej(
      'valid_control_failed',
      'succeeding_post_burst_valid_control',
      `validControl ${ctrl.exchangeId} failed (${String(ctrl.status)}).`,
    )
  return Object.freeze({
    confirmed: true,
    oracleId: 'anti_abuse_parity',
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    reason: `No mitigation within ${seenGuesses.size} attempts on ${target!.method} ${target!.origin}${target!.path}.`,
    evidence: Object.freeze({
      origin: target!.origin,
      method: target!.method,
      normalizedPath: target!.path,
      distinctInvalidCount: seenGuesses.size,
      burstStatus: expectedStatus,
      varyingGuessFields: Object.freeze([...fieldCheck.varying]),
      burstExchangeIds: Object.freeze(orderedBurst.map(b => b.ex.exchangeId)),
      validControlExchangeId: ctrl.exchangeId,
      validControlStatus: ctrl.status,
      xffRotated: distinctXff.size > 1,
      distinctXffCount: distinctXff.size,
      ...(proof.kind === 'wire_parity_ablated' ? { wireProvenSessionCarrier: proof.carrier } : {}),
    }),
  })
}
