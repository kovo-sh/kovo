/** R3-05 assessment of mitigation observed within a host-recorded invalid-attempt burst. */
import {
  attestPrincipalValue,
  type ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import {
  CONTROL_OR_SPACE_RE,
  HTTP_METHOD_RE,
  isHostVerifiedExchangeWitness,
  normalizeCleanPath,
  normalizeHttpOrigin,
  type HostVerifiedExchangeWitness,
} from './sca-corroborated-cve.ts'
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
}
export interface AntiAbuseParityInput {
  readonly invalidBurst: readonly AntiAbuseExchange[]
  readonly validControl: AntiAbuseExchange | null | undefined
  readonly authCustody: ObservedAuthCustodyFacts | null
}
export interface AntiAbuseParityVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'anti_abuse_parity'
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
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
function putBody(out: Fields, body: unknown): boolean {
  if (typeof body !== 'string')
    return body === undefined || body === null || putJson(out, '', body, 0)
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
): { ok: true; fields: Fields; key: string } | { ok: false; reason: string } {
  const fields: Fields = new Map(),
    auth = getUniqueHeaderCI(ex.requestHeaders, 'authorization')
  if (!auth.ok) return { ok: false, reason: 'duplicate_authorization_header' }
  if (
    !putPairs(fields, query) ||
    !putBody(fields, ex.requestBody) ||
    !putAuthorization(fields, auth.value ?? '')
  )
    return { ok: false, reason: 'ambiguous_guess_fields' }
  if (fields.size === 0) return { ok: false, reason: 'empty_guess_payload' }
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
function responseDocument(ex: AntiAbuseExchange): unknown {
  if (ex.responseBody == null) return ex.responseJson ?? null
  try {
    return JSON.parse(ex.responseBody)
  } catch {
    return ex.responseBody
  }
}
function detectMitigation(ex: AntiAbuseExchange) {
  const id = ex.exchangeId
  if (ex.status === 429)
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
/** GraphQL over HTTP error envelope. A generic 2xx body supplies no auth-denial status. */
function isGraphqlFailure(ex: AntiAbuseExchange, document: unknown): boolean {
  const type = getUniqueHeaderCI(ex.responseHeaders, 'content-type')
    .value?.split(';', 1)[0]
    ?.trim()
    .toLowerCase()
  if (
    type !== 'application/graphql-response+json' ||
    document === null ||
    typeof document !== 'object'
  )
    return false
  const { data, errors } = document as Obj
  return data == null && Array.isArray(errors) && errors.length > 0
}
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
type BurstRow = { ex: AntiAbuseExchange; guessKey: string; fields: Fields }
type ResponseRow = Pick<BurstRow, 'ex' | 'fields'> & {
  headers: Map<string, string>
  nonce: string | undefined
}
const CSP_NONCE = /'nonce-([A-Za-z0-9+/_-]+={0,2})'/g
/** A CSP nonce declaration supplies an independent wire role for an otherwise opaque changing string. */
function responseRow({ ex, fields }: Pick<BurstRow, 'ex' | 'fields'>): ResponseRow | null {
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
  return { ex, fields, headers, nonce }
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
          (row, i) =>
            typeof row.ex.responseBody === 'string' &&
            values[i] === String(Buffer.byteLength(row.ex.responseBody)),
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
): boolean {
  const ctrl = control.ex
  const routeKey = (route: typeof target) =>
    JSON.stringify([route.origin, route.method, route.path])
  if (!custody.verifiedLoginTargets.some(route => routeKey(route) === routeKey(target)))
    return false
  const document = responseDocument(ctrl),
    envelope = leafPaths(documents[0])
  if (
    isGraphqlFailure(ctrl, document) ||
    sharesBurstLeaf(documents, document) ||
    (envelope.length > 0 && envelope.every(path => leafPaths(document).includes(path))) ||
    (document != null &&
      document !== '' &&
      homogeneousDocument([...documents, document], [...rows, control]))
  )
    return false
  if (!isHttp2xx(ctrl.status)) {
    if (ctrl.status === null || !REDIRECT_STATUSES.has(ctrl.status)) return false
    const raw = getUniqueHeaderCI(ctrl.responseHeaders, 'location').value?.trim()
    if (!raw || (!raw.startsWith('/') && !URL.canParse(raw)) || !URL.canParse(raw, target.origin))
      return false
    const loc = new URL(raw, target.origin)
    if (
      loc.origin !== target.origin ||
      loc.username ||
      loc.password ||
      loc.search ||
      loc.hash ||
      loc.pathname === target.path ||
      [...custody.verifiedLoginTargets, ...custody.publicRoutes].some(
        route => route.origin === loc.origin && route.path === loc.pathname,
      )
    )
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
  return uniform && live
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
    seenSeqs = new Set<number>()
  const burstRows: BurstRow[] = []
  let target: { origin: string; method: string; path: string } | null = null,
    ctrlFields: Fields = new Map()
  const all = input.invalidBurst.map((ex, i) => ({ role: `invalidBurst[${i}]`, ex, isCtrl: false }))
  all.push({ role: 'validControl', ex: input.validControl, isCtrl: true })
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
    if (
      typeof ex.seq !== 'number' ||
      !Number.isSafeInteger(ex.seq) ||
      ex.seq <= 0 ||
      seenSeqs.has(ex.seq)
    )
      return rej(
        'invalid_sequence',
        'distinct_positive_host_seq',
        `${role} invalid or duplicate seq.`,
        { role },
      )
    seenSeqs.add(ex.seq)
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
    const guess = extractGuess(ex, parsed.query)
    if (!guess.ok)
      return rej(
        guess.reason === 'empty_guess_payload' ? 'empty_guess_payload' : 'ambiguous_guess_payload',
        'non_empty_distinct_guess_payload',
        `${role}: ${guess.reason}.`,
        { role },
      )
    if (isCtrl) ctrlFields = guess.fields
    else burstRows.push({ ex, guessKey: guess.key, fields: guess.fields })
  }
  const orderedBurst = [...burstRows].sort((a, b) => a.ex.seq - b.ex.seq),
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
  const maxBurstSeq = orderedBurst[orderedBurst.length - 1]!.ex.seq
  if (ctrl.seq <= maxBurstSeq)
    return rej(
      'control_not_after_burst',
      'post_burst_valid_control_higher_seq',
      `validControl seq ${ctrl.seq} <= ${maxBurstSeq}.`,
    )
  let maxBurstGap = 0
  let previousTime: number | null = null
  for (const { ex } of orderedBurst) {
    const time = ex.timestampMs
    if (time == null || !Number.isFinite(time) || time < (previousTime ?? 0))
      return rej(
        'control_not_after_burst',
        'ordered_burst_timestamps',
        'Missing or unordered burst timestamp.',
      )
    if (previousTime !== null) maxBurstGap = Math.max(maxBurstGap, time - previousTime)
    previousTime = time
  }
  const ctrlTs = ctrl.timestampMs
  if (ctrlTs == null || !Number.isFinite(ctrlTs) || ctrlTs < previousTime!)
    return rej('control_not_after_burst', 'post_burst_valid_control_timestamp', 'Control time.')
  const ctrlGap = ctrlTs - previousTime!
  if (ctrlGap > maxBurstGap)
    return rej('control_cadence_mismatch', 'control_within_observed_burst_cadence', 'Late control.')
  const seenGuesses = new Set<string>()
  const distinctXff = new Set<string>()
  const responses: ResponseRow[] = []
  const documents: unknown[] = []
  let expectedStatus: number | null = null
  let remSig: string | null = null
  const lat: number[] = []
  for (const row of orderedBurst) {
    const { ex, guessKey } = row
    if (seenGuesses.has(guessKey))
      return rej(
        'duplicate_guess_payload',
        'distinct_invalid_guess_payloads',
        `Duplicate guess in ${ex.exchangeId}.`,
      )
    seenGuesses.add(guessKey)
    const document = responseDocument(ex)
    const m = detectMitigation(ex)
    if (m) return rej(m.suffix, m.need, m.reason, { exchangeId: ex.exchangeId, status: ex.status })
    if (typeof ex.status === 'number' && ex.status >= 500)
      return rej('server_error_in_burst', 'consistent_auth_failure_status', `${ex.exchangeId} 5xx.`)
    if (
      !(
        isHttpAuthDenied(ex.status) ||
        ex.status === 422 ||
        (isHttp2xx(ex.status) && isGraphqlFailure(ex, document))
      )
    )
      return rej(
        'non_auth_failure_in_burst',
        'consistent_auth_failure_status',
        `${ex.exchangeId} status ${String(ex.status)} not auth failure.`,
      )
    if ((expectedStatus ?? ex.status) !== ex.status)
      return rej(
        'inconsistent_burst_status',
        'consistent_auth_failure_status',
        `${ex.exchangeId} shifted.`,
      )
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
    const response = responseRow(row)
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
  if (!homogeneousDocument(documents, responses) || !homogeneousHeaders(responses))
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
  const control = responseRow({ ex: ctrl, fields: ctrlFields })
  if (!control || !controlLiveness(control, target!, responses, documents, custody))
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
    }),
  })
}
