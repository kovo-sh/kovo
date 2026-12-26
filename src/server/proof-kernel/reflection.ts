/**
 * Proof Kernel — Single Fail-Closed Reflection & Carrier Normalization Stage (`R3-17`).
 * Near-leaf module: its runtime imports are the kernel volatile trace-header predicate and the `EvidenceView` seal (every
 * body plane is read through it). Owns `normalizeRequestCarrier()` and all oracle echo/anti-reflection predicates.
 */

import { sealLiveEvidenceView } from '../kernel/evidence-view/seal.ts'
import {
  collectJsonLeavesBounded,
  leafVisitor,
  walkJsonBounded,
  walkJsonLeavesBounded,
} from '../kernel/support/bounded-json-walk.ts'
import type {
  OutcomeOracleSealExchange,
  TimelineEpoch,
  WirePlane,
} from '../kernel/evidence-view/types.ts'
import { isVolatileTransportHeader } from '../kernel/support/request-credentials.ts'
import { queryValues } from '../kernel/support/resource-identity.ts'
import { decodeHtmlCharRefs } from '../core/http/html-char-refs.ts'

export interface RequestCarrierInput {
  pathAndQuery?: string | null | undefined
  requestBody?: string | null | undefined
  requestJson?: unknown
  requestHeaders?: Readonly<Record<string, string>> | null | undefined
}

export interface NormalizeCarrierOptions {
  decodePercent?: boolean
  malformedMode?: 'flag' | 'reject'
  strictJson?: boolean
}

/** Decoded parameter name -> every copy sent, in wire order: a repeated name is never folded last-wins (L7-01). */
export type CarrierParams = Readonly<Record<string, readonly string[]>>
type ParamSink = Record<string, string[]>

export interface NormalizedRequestCarrier {
  readonly raw: string
  readonly malformedEscape: boolean
  readonly hadMalformedPercentEscape: boolean
  readonly malformedReason: string | null
  readonly malformedJson: boolean
  readonly inputComponents: string[]
  readonly transportHeaderComponents: string[]
  readonly combinedDecoded: string
  readonly comparable: string
  readonly alnumCore: string
  readonly comparables: string[]
  /** Per-component ASCII `[a-z0-9]` cores, each followed by its Unicode `\p{L}\p{N}` core where that differs. */
  readonly alnumCores: string[]
  readonly params: CarrierParams
  /** Wire-level components (backslash/unicode + percent decoded, never HTML-entity decoded) for confirm-direction checks. */
  readonly wireComponents: readonly string[]
  /** Wire-level parameters (without HTML-entity decoding) for confirm-direction checks. */
  readonly wireParams: CarrierParams
}

export class MalformedCarrierError extends Error {
  readonly reason: string
  constructor(reason: string) {
    super(`Malformed request carrier (${reason}); anti-reflection fails closed.`)
    this.name = 'MalformedCarrierError'
    this.reason = reason
  }
}

export interface ExpressionChallengeShape {
  readonly operandA: number
  readonly operandB: number
  readonly operator: '*' | '+'
  readonly expectedOutput: string
}

export interface SignedUrlResponseInput {
  responseBody?: string | null
  responseJson?: unknown
  responseHeaders?: Record<string, string> | null
}

/**
 * RFC 9110 / Fetch transport headers, W3C Trace Context and host-set trace headers that never carry a principal (exact
 * names). The one authoritative structural allowlist: any other request header is a potential credential / bypass carrier.
 */
// @syntactic-regex: wire-grammar RFC 9110 §10.1 / §12.5 / §7.2, Fetch §3.1 `Sec-Fetch-*`, W3C Trace Context §3
export const TRANSPORT_HEADERS: ReadonlySet<string> = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'content-type',
  'content-length',
  'user-agent',
  'host',
  'origin',
  'referer',
  'connection',
  'cache-control',
  'pragma',
  'x-requested-with',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
  'x-kovo-sdk-version',
])

/**
 * The one structural credential / bypass carrier rule (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`, no header-name wordlist):
 * a lowercase request header name outside `TRANSPORT_HEADERS` and the volatile trace set may carry a credential or bypass.
 */
export function isNonTransportRequestHeader(lower: string): boolean {
  return !TRANSPORT_HEADERS.has(lower) && !isVolatileTransportHeader(lower)
}

/**
 * Host-side (`verify/coding-prove`) credential-stripping vocabulary for anonymous replay and CSRF-carrier selection only.
 * The confirmation kernel never decides on it (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`): kernel credential / bypass
 * carriers are structural (`isNonTransportRequestHeader` above).
 */
export const AUTH_OR_BYPASS_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|x-api-key|api-key|x-auth(?:[-_][a-z0-9_-]+)?|x-access-token|x-token(?:[-_][a-z0-9_-]+)?|x-session(?:[-_][a-z0-9_-]+)?|x-user(?:name|[-_][a-z0-9_-]+)?|x-forwarded-(?:for|host|proto|user|email|groups|roles|uri|url)|x-original-(?:url|uri|forwarded-for)|x-rewrite-url|x-real-ip|x-client-ip|x-remote-(?:user|addr|ip)|x-custom-ip-authorization|x-admin(?:[-_][a-z0-9_-]+)?|x-role(?:s)?|x-impersonate(?:[-_][a-z0-9_-]+)?|x-internal(?:[-_][a-z0-9_-]+)?|x-bypass(?:[-_][a-z0-9_-]+)?|x-middleware-(?:subrequest|invoke)|forwarded|client-ip|true-client-ip|cf-connecting-ip|x-tenant(?:[-_][a-z0-9_-]+)?|x-signature|x-hub-signature(?:[-_][a-z0-9_-]+)?)$/i

const CARRIER_TRANSPORT_HEADERS: ReadonlySet<string> = new Set(
  (
    'host content-length content-type accept accept-encoding accept-language connection user-agent date ' +
    'cache-control pragma upgrade-insecure-requests'
  ).split(' '),
)
const SEC_FETCH_HEADER_RE = /^sec-fetch-[a-z-]+$/
const SIGNED_URL_INLINE_RE = /https?:\/\/[^\s"'<>\\]+/gi
const NONCE_LIKE_RUN_RE = /[A-Za-z0-9_-]{16,}/g
const INVIS_CTRL_RE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u034F\u061C\u115F\u1160]/g
const INVIS_FMT_RE =
  /[\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g

const isTransportHeader = (lk: string): boolean =>
  CARRIER_TRANSPORT_HEADERS.has(lk) || SEC_FETCH_HEADER_RE.test(lk)
const isHexDigitCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
const safeJsonText = (value: unknown): string => {
  try {
    return JSON.stringify(value) ?? ''
  } catch {
    return ''
  }
}
const decodeCodePoint = (full: string, code: number): string => {
  if (!Number.isInteger(code) || code < 1 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff))
    return full
  try {
    return String.fromCodePoint(code)
  } catch {
    return full
  }
}

/**
 * S7-N19: one JSON flatten walk over the registered kernel walk budget (`walkJsonLeavesBounded`: no per-array prefix,
 * no private depth / leaf cage). `exhausted` past a ceiling; `collided` when two leaves flatten to one path (overwrite).
 */
function walkFlatJson(value: unknown): {
  readonly flat: Map<string, string>
  readonly exhausted: boolean
  readonly collided: boolean
} {
  const flat = new Map<string, string>()
  let collided = false
  const walk = walkJsonLeavesBounded(value, leaf => {
    if (flat.has(leaf.path)) collided = true
    flat.set(leaf.path, String(leaf.value))
    return false
  })
  return { flat, exhausted: walk.kind === 'exhausted', collided }
}

/**
 * Shared JSON flattener (a lossy view): every leaf within the registered walk budget. Past a ceiling it holds only the
 * leaves walked so far: a caller that must prove a field absent or unchanged reads {@link flattenJsonPathExact}.
 */
export function flattenJson(value: unknown): Map<string, string> {
  return walkFlatJson(value).flat
}

/**
 * Audit 15 (A1): `flattenJson` as a path-exact reading, or `exhausted`. The registered walk budget drops leaves by
 * traversal order (a benign added field pushes a protected one past it) and a path collision overwrites one leaf with
 * another: a delta over such a map can invent an added / removed field, so either reads `exhausted` (S7-N19).
 */
export type FlatJsonReading =
  | { readonly kind: 'path_exact'; readonly flat: ReadonlyMap<string, string> }
  | { readonly kind: 'exhausted' }

export function flattenJsonPathExact(value: unknown): FlatJsonReading {
  const walk = walkFlatJson(value)
  return walk.exhausted || walk.collided
    ? { kind: 'exhausted' }
    : { kind: 'path_exact', flat: walk.flat }
}

/** Strip HTML comments (`<!-- ... -->`) in linear O(n) time. */
export function stripHtmlComments(html: string): string {
  let out = '',
    pos = 0
  while (pos < html.length) {
    const start = html.indexOf('<!--', pos)
    if (start < 0) {
      out += html.slice(pos)
      break
    }
    out += html.slice(pos, start)
    const end = html.indexOf('-->', start + 4)
    if (end < 0) break
    pos = end + 3
  }
  return out
}

/**
 * Decode WHATWG HTML character references (`html-char-refs.ts`, 1 exact case-sensitive browser pass) the way a browser
 * decodes an attribute value: confirm-direction callers read attribute values, so double-escaped, non-WHATWG case-folded
 * and legacy-before-`=`/alnum references stay literal.
 */
export function decodeHtmlAndNumericEntities(input: string): string {
  return decodeHtmlCharRefs(input, 'attribute')
}

function decodePercentSafe(
  raw: string,
  plusAsSpace: boolean,
  strictBarePercent: boolean,
): { decoded: string; malformedReason: string | null } {
  const bounded = raw.slice(0, 64 * 1024)
  let current = plusAsSpace ? bounded.replace(/\+/g, ' ') : bounded
  let malformedReason: string | null = null
  for (let pass = 0; pass < 3 && current.includes('%'); pass += 1) {
    let out = '',
      changed = false,
      i = 0
    const hasValidHexPercent = /%[0-9a-fA-F]{2}/.test(current)
    while (i < current.length) {
      if (current[i] !== '%') {
        out += current[i]!
        i += 1
        continue
      }
      if (
        i + 2 >= current.length ||
        !isHexDigitCode(current.charCodeAt(i + 1)) ||
        !isHexDigitCode(current.charCodeAt(i + 2))
      ) {
        const looksMalformed =
          i + 1 < current.length &&
          (/[g-zG-Z]/.test(current[i + 1]!) ||
            (isHexDigitCode(current.charCodeAt(i + 1)) &&
              (i + 2 >= current.length || !isHexDigitCode(current.charCodeAt(i + 2)))))
        const truncated = i + 1 >= current.length
        if (
          pass === 0
            ? strictBarePercent || hasValidHexPercent || looksMalformed || truncated
            : looksMalformed || truncated
        ) {
          malformedReason ??= 'malformed_percent_escape'
        }
        out += '%'
        i += 1
        continue
      }
      let runEnd = i
      while (
        runEnd + 2 < current.length &&
        current[runEnd] === '%' &&
        isHexDigitCode(current.charCodeAt(runEnd + 1)) &&
        isHexDigitCode(current.charCodeAt(runEnd + 2))
      )
        runEnd += 3
      const run = current.slice(i, runEnd)
      try {
        const dec = decodeURIComponent(run)
        out += dec
        if (dec !== run) changed = true
      } catch {
        malformedReason ??= 'invalid_utf8_percent_escape'
        for (let k = i; k < runEnd; k += 3) {
          const b = Number.parseInt(current.slice(k + 1, k + 3), 16)
          if (b >= 0x09 && b <= 0x7e) {
            out += String.fromCharCode(b)
            changed = true
          } else out += current.slice(k, k + 3)
        }
      }
      i = runEnd
    }
    current = out
    if (!changed) break
  }
  return { decoded: current, malformedReason }
}

const decodePercentLenient = (raw: string, plusAsSpace = false): string =>
  decodePercentSafe(raw, plusAsSpace, false).decoded

function decodeUnicodeAndBackslashEscapes(raw: string): {
  decoded: string
  malformedReason: string | null
} {
  if (!raw.includes('\\')) return { decoded: raw, malformedReason: null }
  const malformedReason = /\\u(?![0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/.test(raw)
    ? 'malformed_unicode_escape'
    : null
  const decoded = raw
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (f, h: string) =>
      decodeCodePoint(f, Number.parseInt(h, 16)),
    )
    .replace(/\\u([0-9a-f]{4})/gi, (_f, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (_f, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\(["'\\/])/g, '$1')
    .replace(/\\[nrt]/g, ' ')
  return { decoded, malformedReason }
}

const stripZeroWidthAndInvisible = (input: string): string =>
  input
    .replace(INVIS_CTRL_RE, '')
    .replace(INVIS_FMT_RE, '')
    .replace(/\p{Cf}/gu, '')

function stripMarkupTagsLinear(input: string): string {
  let current = input
  for (let pass = 0; pass < 3; pass += 1) {
    const wc = stripHtmlComments(current)
    let out = '',
      i = 0
    while (i < wc.length) {
      const ch = wc[i]!
      if (ch === '<') {
        const nx = wc[i + 1] ?? ''
        if (
          (nx >= 'a' && nx <= 'z') ||
          (nx >= 'A' && nx <= 'Z') ||
          nx === '/' ||
          nx === '!' ||
          nx === '?'
        ) {
          let closeIdx = -1
          for (let j = i + 1, lim = Math.min(wc.length, i + 512); j < lim; j += 1) {
            if (wc[j] === '>') {
              closeIdx = j
              break
            }
            if (wc[j] === '<') break
          }
          if (closeIdx > i) {
            i = closeIdx + 1
            continue
          }
        }
      }
      out += ch
      i += 1
    }
    if (out === current) break
    current = out
  }
  return current
}

function decodeWire(
  value: string,
  decodePercent: boolean,
  plusAsSpace: boolean,
  strictBarePercent: boolean,
): {
  decoded: string
  malformedReason: string | null
} {
  const uni = decodeUnicodeAndBackslashEscapes(value.slice(0, 64 * 1024))
  const pct = decodePercent
    ? decodePercentSafe(uni.decoded, plusAsSpace, strictBarePercent)
    : { decoded: uni.decoded, malformedReason: null }
  return {
    decoded: pct.decoded,
    malformedReason: uni.malformedReason ?? pct.malformedReason,
  }
}

function decodeAndFold(
  value: string,
  decodePercent: boolean,
  plusAsSpace: boolean,
  strictBarePercent: boolean,
): {
  wireDecoded: string
  decoded: string
  foldedClean: string
  malformedReason: string | null
} {
  const wire = decodeWire(value, decodePercent, plusAsSpace, strictBarePercent)
  const decoded = decodeHtmlCharRefs(wire.decoded, 'text')
  return {
    wireDecoded: wire.decoded,
    decoded,
    foldedClean: stripZeroWidthAndInvisible(decoded.normalize('NFKC')),
    malformedReason: wire.malformedReason,
  }
}

function normalizeFragment(
  value: string,
  decodePercent: boolean,
  plusAsSpace: boolean,
  strictBarePercent: boolean,
): {
  wireDecoded: string
  decoded: string
  comparable: string
  alnumCore: string
  alnumCores: string[]
  malformedReason: string | null
} {
  const base = decodeAndFold(value, decodePercent, plusAsSpace, strictBarePercent)
  const comparable = stripMarkupTagsLinear(base.foldedClean)
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
  const alnumCore = comparable.replace(/[^a-z0-9]/g, '')
  // @syntactic-regex: Unicode general categories L (letter) and N (number); the non-ASCII superset of `alnumCore`.
  const unicodeCore = comparable.replace(/[^\p{L}\p{N}]/gu, '')
  return {
    wireDecoded: base.wireDecoded,
    decoded: base.decoded,
    comparable,
    alnumCore,
    alnumCores: [alnumCore, ...(unicodeCore !== alnumCore ? [unicodeCore] : [])].filter(Boolean),
    malformedReason: base.malformedReason,
  }
}

const addParam = (out: ParamSink, k: string, v: string): void => {
  ;(out[k] ??= []).push(v)
}

/**
 * S7-N19: every object key and scalar leaf (in walk order) and every `body:<path>` leaf param of a JSON request body over
 * the registered kernel walk budget, or `false` when the walk could not see the whole value (no partial carrier).
 */
function collectJsonLeavesWithPaths(
  value: unknown,
  outLeaves: string[],
  outParams: readonly ParamSink[],
): boolean {
  const leaves: string[] = []
  const walk = walkJsonBounded(
    value,
    leafVisitor(
      v => {
        leaves.push(String(v))
      },
      {
        onEntry: k => {
          leaves.push(k)
          return 'descend'
        },
      },
    ),
  )
  const paths = collectJsonLeavesBounded(value)
  if (walk.kind === 'budget_exhausted' || paths.kind === 'exhausted') return false
  outLeaves.push(...leaves)
  for (const l of paths.value)
    for (const p of outParams) addParam(p, `body:${l.path || '$'}`, String(l.value))
  return true
}

function finalizeCarrier(
  carrier: NormalizedRequestCarrier,
  options?: NormalizeCarrierOptions,
): NormalizedRequestCarrier {
  if (options?.malformedMode === 'reject' && carrier.malformedEscape)
    throw new MalformedCarrierError(carrier.malformedReason ?? 'malformed_carrier')
  return carrier
}

const PLANE_EPOCH: TimelineEpoch = Object.freeze({ id: 'reflection-body-plane' })
const PLANE_EXCHANGE = 'reflection-body-plane'
type PlaneArm = Pick<
  OutcomeOracleSealExchange,
  'requestBody' | 'requestJson' | 'responseBody' | 'responseJson'
>
/**
 * C60: one body plane as a single-arm sealed view shows it (`outcome_oracle_exchanges`: raw wire text wins over the
 * losslessly re-encoded record; an empty text is no body). `ambiguous`: a repeated JSON key (two readings); `unseen`: a
 * record with no wire text; `unwalked`: whole sent text with no decoded reading (at the registered envelope ceiling, R3-05
 * review: the text still feeds every echo veto). The view only decodes: it is never asked an order or window question.
 */
type BodyPlane =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string; readonly value: unknown }
  | { readonly kind: 'text' | 'ambiguous' | 'unwalked'; readonly text: string }
  | { readonly kind: 'unseen' }
const NO_PLANE: BodyPlane = Object.freeze({ kind: 'none' })
const UNSEEN_PLANE: BodyPlane = Object.freeze({ kind: 'unseen' })

function sealedBodyPlane(arm: PlaneArm, plane: WirePlane): BodyPlane {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: PLANE_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      {
        ...arm,
        exchangeId: PLANE_EXCHANGE,
        seq: 0,
        method: 'POST',
        pathAndQuery: '/',
        status: 0,
        // Body planes only: no recorded header (a declared length) cuts the captured text.
        requestHeaders: null,
        responseHeaders: null,
      },
    ],
  })
  const ref = view.ref(PLANE_EXCHANGE)
  if ('kind' in ref) return UNSEEN_PLANE
  const att = view.rawBodyText(ref, plane)
  if ('kind' in att) return att.suffix === 'envelope_absent' ? NO_PLANE : UNSEEN_PLANE
  const text = view.read(att)
  if (text === '') return NO_PLANE
  const walk = view.walkPayload(ref, plane, null)
  // A walk ceiling is reached only after a lossless (single-reading) decode.
  if (walk.kind !== 'unwalked' || walk.fact.suffix === 'walk_ceiling')
    return { kind: 'json', text, value: JSON.parse(text) as unknown }
  if (walk.fact.suffix === 'json_malformed') return { kind: 'text', text }
  return walk.fact.suffix === 'json_duplicate_key'
    ? { kind: 'ambiguous', text }
    : { kind: 'unwalked', text }
}

/** The request plane; an empty wire text beside a record reads the record's own sealed rendering. */
function sealedRequestPlane(arm: PlaneArm): BodyPlane {
  const wire = sealedBodyPlane(arm, 'request')
  return wire.kind === 'none'
    ? sealedBodyPlane({ ...arm, requestBody: undefined }, 'request')
    : wire
}

type CarrierPushFn = (
  raw: string,
  plusAsSpace: boolean,
  strictBarePercent: boolean,
  decodePct?: boolean,
) => { readonly decoded: string; readonly wireDecoded: string }

function ingestAmpPairs(
  raw: string,
  keyPrefix: string,
  pushInput: CarrierPushFn,
  params: ParamSink,
  wireParams: ParamSink,
): void {
  for (const pair of raw.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const dk = pushInput(eq >= 0 ? pair.slice(0, eq) : pair, true, true)
    const dv =
      eq >= 0 ? pushInput(pair.slice(eq + 1), true, true) : { decoded: '', wireDecoded: '' }
    if (dk.decoded) addParam(params, `${keyPrefix}${dk.decoded}`, dv.decoded)
    if (dk.wireDecoded) addParam(wireParams, `${keyPrefix}${dk.wireDecoded}`, dv.wireDecoded)
  }
}

function ingestCarrierHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  decodePercent: boolean,
  pushInput: CarrierPushFn,
  out: {
    headerLines: string[]
    transportHeaderComponents: string[]
    comparables: string[]
    alnumCores: string[]
    setMalformed: (r: string) => void
  },
): string {
  let contentType = ''
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase(),
      sv = String(v ?? '')
    out.headerLines.push(`${k}:${sv}`)
    if (lk === 'content-type') contentType = sv.toLowerCase()
    if (isTransportHeader(lk)) {
      if (!sv) continue
      out.transportHeaderComponents.push(sv)
      const frag = normalizeFragment(sv, decodePercent, false, false)
      if (frag.malformedReason) out.setMalformed(frag.malformedReason)
      if (frag.decoded !== sv) out.transportHeaderComponents.push(frag.decoded)
      if (frag.comparable) out.comparables.push(frag.comparable)
      out.alnumCores.push(...frag.alnumCores)
    } else if (sv) {
      pushInput(sv, false, false)
    }
  }
  return contentType
}

function ingestCarrierBody(
  body: BodyPlane,
  contentType: string,
  strictJson: boolean,
  pushInput: CarrierPushFn,
  out: {
    inputComponents: string[]
    wireComponents: string[]
    params: ParamSink
    wireParams: ParamSink
    setMalformed: (r: string) => void
  },
): boolean {
  let malformedJson = false
  if (body.kind === 'unseen' || body.kind === 'unwalked')
    out.setMalformed(`request_body_${body.kind}`)
  if ('text' in body) {
    const rawBody = body.text,
      trimmed = rawBody.trim()
    const isForm =
      contentType.includes('application/x-www-form-urlencoded') ||
      (!contentType.includes('json') &&
        !trimmed.startsWith('{') &&
        !trimmed.startsWith('[') &&
        !trimmed.startsWith('<') &&
        !trimmed.startsWith('--') &&
        trimmed.includes('=') &&
        !trimmed.includes('\n'))
    const looksJson =
      contentType.includes('json') ||
      trimmed.startsWith('{') ||
      trimmed.startsWith('[') ||
      trimmed.startsWith('"')
    if (isForm) {
      ingestAmpPairs(rawBody, 'body:', pushInput, out.params, out.wireParams)
    } else if (looksJson) {
      const rawUni = decodeUnicodeAndBackslashEscapes(rawBody)
      if (rawUni.malformedReason) out.setMalformed(rawUni.malformedReason)
      else if (rawUni.decoded !== rawBody) {
        out.inputComponents.push(rawUni.decoded)
        out.wireComponents.push(rawUni.decoded)
      }
      if (body.kind === 'unwalked') pushInput(rawBody, false, false)
      else if (body.kind === 'text') {
        malformedJson = true
        if (strictJson) out.setMalformed('malformed_json_body')
        pushInput(rawBody, false, false)
      } else {
        // A repeated key: the raw text (pushed below) keeps every copy; the last-wins leaves only add carrier text.
        const leaves: string[] = []
        const value = body.kind === 'json' ? body.value : (JSON.parse(rawBody) as unknown)
        // S7-N19: a body past the registered walk budget reads as `unwalked` (raw text only, malformed carrier).
        if (!collectJsonLeavesWithPaths(value, leaves, [out.params, out.wireParams]))
          out.setMalformed('request_body_unwalked')
        for (const leaf of leaves) pushInput(leaf, false, false)
        pushInput(rawBody, false, false, false)
      }
    } else {
      addParam(out.params, 'body:$', rawBody)
      addParam(out.wireParams, 'body:$', rawBody)
      pushInput(rawBody, false, false)
    }
  }
  return malformedJson
}

/**
 * R3-05 review: an object-id query key (`id`/`uuid`/`slug`, `*_id`, `*Id`) carried by BOTH requests whose values may name
 * different objects. Keys and values decode losslessly with every repeated copy kept (QA 7d9f4030b n6: a last-wins
 * fold of `?id=A&id=B` or a raw `?i%64=A` key hid the swap), so any server reading (first-, last- or any-of) that can
 * act on a second object counts; an undecodable or `?`/`;`-ambiguous query fails closed (veto fires).
 */
export function swapsQueryObjectId(
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
  // R3-05 review: `+` is a space to a form decoder but a literal plus elsewhere; a swap under either reading counts.
  return ['+', '%2B'].some(plus => {
    const qa = queryValues((a ?? '').replaceAll('+', plus)),
      qb = queryValues((b ?? '').replaceAll('+', plus))
    if (!qa || !qb) return true
    return [...qa].some(([k, va]) => {
      const vb = qb.get(k)
      return (
        vb !== undefined &&
        /^(?:\w+[_-])?(?:id|uuid|slug)$|[a-z\d]Id$/.test(k) &&
        new Set([...va, ...vb]).size > 1
      )
    })
  })
}

/** Single canonical fail-closed request carrier normalizer (`R3-17`, merging `R4-C-2`, `R4-C-3`, `R4-C-6`). */
export function normalizeRequestCarrier(
  input: RequestCarrierInput | string,
  options?: NormalizeCarrierOptions,
): NormalizedRequestCarrier {
  const decodePercent = options?.decodePercent !== false,
    strictJson = options?.strictJson !== false
  if (typeof input === 'string') {
    const frag = normalizeFragment(input, decodePercent, false, true),
      malformedEscape = frag.malformedReason !== null
    return finalizeCarrier(
      {
        raw: input.slice(0, 64 * 1024),
        malformedEscape,
        hadMalformedPercentEscape: malformedEscape,
        malformedReason: frag.malformedReason,
        malformedJson: false,
        inputComponents: input ? [input, ...(frag.decoded !== input ? [frag.decoded] : [])] : [],
        transportHeaderComponents: [],
        combinedDecoded: frag.decoded,
        comparable: frag.comparable,
        alnumCore: frag.alnumCore,
        comparables: frag.comparable ? [frag.comparable] : [],
        alnumCores: frag.alnumCores,
        params: Object.create(null) as ParamSink,
        wireComponents: input
          ? [input, ...(frag.wireDecoded !== input ? [frag.wireDecoded] : [])]
          : [],
        wireParams: Object.create(null) as ParamSink,
      },
      options,
    )
  }

  const inputComponents: string[] = [],
    wireComponents: string[] = [],
    transportHeaderComponents: string[] = []
  const comparables: string[] = [],
    alnumCores: string[] = [],
    headerLines: string[] = []
  // Null prototype: a decoded `__proto__` name stays an own key and an unsent `constructor` reads undefined.
  const params = Object.create(null) as ParamSink,
    wireParams = Object.create(null) as ParamSink
  let malformedReason: string | null = null
  const setMalformed = (r: string) => {
    malformedReason ??= r
  }

  const pushInput: CarrierPushFn = (raw, plusAsSpace, strictBarePercent, decodePct) => {
    if (!raw) return { decoded: '', wireDecoded: '' }
    inputComponents.push(raw)
    wireComponents.push(raw)
    const frag = normalizeFragment(raw, decodePct ?? decodePercent, plusAsSpace, strictBarePercent)
    if (frag.malformedReason) setMalformed(frag.malformedReason)
    if (frag.decoded !== raw) inputComponents.push(frag.decoded)
    if (frag.wireDecoded !== raw) wireComponents.push(frag.wireDecoded)
    if (frag.comparable) comparables.push(frag.comparable)
    alnumCores.push(...frag.alnumCores)
    return { decoded: frag.decoded, wireDecoded: frag.wireDecoded }
  }

  const pq = input.pathAndQuery ?? ''
  if (pq) {
    const withoutHash = pq.split('#', 1)[0] ?? ''
    const qIdx = withoutHash.indexOf('?')
    const rawPath = qIdx >= 0 ? withoutHash.slice(0, qIdx) : withoutHash
    const rawQuery = qIdx >= 0 ? withoutHash.slice(qIdx + 1) : ''
    for (const seg of rawPath.split('/')) if (seg) pushInput(seg, false, true)
    if (rawQuery) ingestAmpPairs(rawQuery, '', pushInput, params, wireParams)
  }

  const contentType = ingestCarrierHeaders(input.requestHeaders, decodePercent, pushInput, {
    headerLines,
    transportHeaderComponents,
    comparables,
    alnumCores,
    setMalformed,
  })
  const body = sealedRequestPlane(input),
    rawBody = 'text' in body ? body.text : ''
  const malformedJson = ingestCarrierBody(body, contentType, strictJson, pushInput, {
    inputComponents,
    wireComponents,
    params,
    wireParams,
    setMalformed,
  })
  const malformedEscape = malformedReason !== null
  return finalizeCarrier(
    {
      raw: `${pq}\n${headerLines.join('\n')}\n${rawBody}`.slice(0, 64 * 1024),
      malformedEscape,
      hadMalformedPercentEscape: malformedEscape,
      malformedReason,
      malformedJson,
      inputComponents,
      transportHeaderComponents,
      combinedDecoded: inputComponents.join('\n'),
      comparable: comparables.join(' ').replace(/\s+/g, ' ').trim(),
      alnumCore: alnumCores.join(''),
      comparables,
      alnumCores,
      params,
      wireComponents,
      wireParams,
    },
    options,
  )
}

function maskExpressionOperands(text: string, challenge: ExpressionChallengeShape): string {
  const a = String(challenge.operandA),
    b = String(challenge.operandB)
  if (!a || !b) return text
  let out = '',
    cursor = 0,
    searchFrom = 0
  while (searchFrom <= text.length - a.length) {
    const pos = text.indexOf(a, searchFrom)
    if (pos === -1) break
    let i = pos + a.length,
      opMatched = false
    while (i < text.length && /\s/.test(text[i]!)) i += 1
    if (challenge.operator === '+') {
      if (text[i] === '+') {
        i += 1
        opMatched = true
      }
    } else if (text[i] === '\\' && text[i + 1] === '*') {
      i += 2
      opMatched = true
    } else if (text[i] === '*') {
      i += 1
      opMatched = true
    }
    if (opMatched) {
      while (i < text.length && /\s/.test(text[i]!)) i += 1
      if (text.startsWith(b, i)) {
        out += `${text.slice(cursor, pos)} `
        cursor = i + b.length
        searchFrom = cursor
        continue
      }
    }
    searchFrom = pos + 1
  }
  return cursor === 0 ? text : out + text.slice(cursor)
}

function isOrderedSubsequence(needle: string, haystack: string): boolean {
  if (!needle) return false
  let j = 0
  for (let i = 0; i < haystack.length && j < needle.length; i += 1)
    if (haystack[i] === needle[j]) j += 1
  return j === needle.length
}

const stripInertSanitizerChars = (v: string): string =>
  stripMarkupTagsLinear(stripZeroWidthAndInvisible(decodeHtmlCharRefs(v, 'text').normalize('NFKC')))

/** Anti-reflection predicate for host-minted evaluated-expression challenges (`R4-C-2`). */
export function carrierReflectsExpressionOutput(
  carrier: NormalizedRequestCarrier,
  challenge: ExpressionChallengeShape,
): boolean {
  if (carrier.malformedEscape) return true
  const expected = challenge.expectedOutput,
    expectedDigits = expected.replace(/[^0-9]/g, '')
  if (!expected || !expectedDigits) return true
  for (const comp of carrier.inputComponents) {
    if (comp.includes(expected)) return true
    const cleaned = stripInertSanitizerChars(comp)
    if (cleaned.includes(expected) || cleaned.replace(/[^0-9]/g, '').includes(expectedDigits))
      return true
    if (
      isOrderedSubsequence(
        expectedDigits,
        maskExpressionOperands(cleaned, challenge).replace(/[^0-9]/g, ''),
      )
    )
      return true
  }
  const joinedCleaned = stripInertSanitizerChars(carrier.combinedDecoded)
  if (
    joinedCleaned.includes(expected) ||
    joinedCleaned.replace(/[^0-9]/g, '').includes(expectedDigits)
  )
    return true
  return carrier.transportHeaderComponents.some(
    th => th.includes(expected) || stripInertSanitizerChars(th).includes(expected),
  )
}

/**
 * Extract signed URL and signature needles from an HTTP response for anti-reflection checks. Needles only veto, so every
 * sealed rendering is a haystack: the wire text, its JSON reading (unescaped `\/`) and the record's own rendering.
 * Every inline-URL query value of `>= 16` chars is a needle whatever its key (C71 M4: signature key names vary by issuer).
 */
export function extractSignedUrlNeedlesFromResponse(exchange: SignedUrlResponseInput): string[] {
  const haystacks: string[] = []
  for (const arm of [exchange, { ...exchange, responseBody: undefined }]) {
    const plane = sealedBodyPlane(arm, 'response')
    if ('text' in plane) haystacks.push(plane.text)
    if (plane.kind === 'json') haystacks.push(safeJsonText(plane.value))
  }
  for (const v of Object.values(exchange.responseHeaders ?? {})) if (v) haystacks.push(v)
  const needles = new Set<string>()
  for (const text of haystacks) {
    for (const m of text.matchAll(SIGNED_URL_INLINE_RE)) {
      const rawUrl = m[0].replace(/[),.;]+$/, '')
      if (rawUrl.length >= 24) needles.add(rawUrl)
      try {
        for (const [, v] of new URL(rawUrl).searchParams.entries()) {
          if (v.length < 16) continue
          needles.add(v)
          const dec = decodePercentLenient(v)
          if (dec.length >= 16) needles.add(dec)
        }
      } catch {
        /* ignore malformed URL */
      }
    }
  }
  return [...needles]
}

/** Single canonical signed-URL / cryptographic-signature anti-reflection predicate (`R4-C-6` / `R3-17`). */
export function carrierEchoesSignedUrlNeedles(
  carrier: NormalizedRequestCarrier,
  needles: readonly string[],
): boolean {
  if (carrier.malformedEscape) return true
  const expanded: string[] = []
  for (const needle of needles) {
    if (needle.length < 16) continue
    expanded.push(needle)
    const dec = decodePercentSafe(needle, false, false)
    if (!dec.malformedReason && dec.decoded !== needle && dec.decoded.length >= 16)
      expanded.push(dec.decoded)
  }
  if (expanded.length === 0) return false
  const allComponents = [
    ...carrier.inputComponents,
    ...carrier.transportHeaderComponents,
    carrier.combinedDecoded,
  ]
  for (const needle of expanded) {
    const normNeedle = normalizeRequestCarrier(needle, { decodePercent: false }),
      cleanedNeedle = stripInertSanitizerChars(needle)
    if (carrier.raw.includes(needle)) return true
    if (
      normNeedle.comparable.length >= 16 &&
      carrier.comparables.some(c => c.includes(normNeedle.comparable))
    )
      return true
    if (
      normNeedle.alnumCores.some(n => n.length >= 16 && carrier.alnumCores.some(c => c.includes(n)))
    )
      return true
    if (
      allComponents.some(
        c => c && (c.includes(needle) || stripInertSanitizerChars(c).includes(cleanedNeedle)),
      )
    )
      return true
  }
  return false
}

/** Every copy of `k`; an unsent parameter reads as one empty copy (`?k=` and no `k` are one request here). */
const paramCopies = (p: CarrierParams, k: string): readonly string[] => p[k] ?? ['']
/** The parameter names whose copies differ (value, count or order) between two carriers. */
export const differingParams = (a: CarrierParams, b: CarrierParams): string[] =>
  [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(k => {
    const [x, y] = [paramCopies(a, k), paramCopies(b, k)]
    return x.length !== y.length || x.some((v, i) => v !== y[i])
  })

/** The one copy the probe changed in place or inserted, with the control copies it stands against; else `null`. */
function soleChangedCopy(
  ctl: readonly string[],
  prb: readonly string[],
): { readonly value: string; readonly against: readonly string[] } | null {
  const i = prb.findIndex((v, j) => v !== ctl[j])
  if (i < 0) return null
  const inserted = prb.length === ctl.length + 1
  if (!inserted && prb.length !== ctl.length) return null
  const rest = ctl.slice(inserted ? i : i + 1)
  if (rest.some((v, j) => v !== prb[i + 1 + j])) return null
  return { value: prb[i]!, against: inserted ? ctl : [ctl[i]!] }
}

/**
 * Shared traversal/path-separator differential check over two normalized carriers (`R4-C-6` / `R3-17`).
 * Confirm-direction: inspects wire-level decoding only (backslash/unicode + percent + NFKC), never HTML character
 * references (`&sol;` / `&bsol;` / `&period;` are not HTTP or filesystem path separators).
 */
export function hasTraversalOrSeparatorDifferential(
  ctlCarrier: NormalizedRequestCarrier,
  prbCarrier: NormalizedRequestCarrier,
  mode: 'single_param' | 'any_component' = 'single_param',
): boolean {
  if (mode === 'any_component') {
    const ctlSet = new Set(ctlCarrier.wireComponents.map(c => c.toLowerCase()))
    return prbCarrier.wireComponents.some(
      comp => !ctlSet.has(comp.toLowerCase()) && /(?:\.\.|[\\/])/.test(comp),
    )
  }
  // A swapped sibling copy is a second change (`?dir=B&dir=Z`): never a single-parameter differential.
  const diffKeys = differingParams(ctlCarrier.wireParams, prbCarrier.wireParams)
  if (diffKeys.length !== 1) return false
  const changed = soleChangedCopy(
    paramCopies(ctlCarrier.wireParams, diffKeys[0]!),
    paramCopies(prbCarrier.wireParams, diffKeys[0]!),
  )
  if (!changed) return false
  const { value: prbVal, against } = changed
  const prbNorm = stripZeroWidthAndInvisible(
    decodeWire(prbVal, true, false, true).decoded.normalize('NFKC'),
  )
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
  if (prbVal.includes('..') || prbNorm.includes('..')) return true
  if (!against.some(c => /[\\/]/.test(c)) && (/[\\/]/.test(prbVal) || /[\\/]/.test(prbNorm)))
    return true
  return against.some(
    c => c.length > 0 && prbVal.startsWith(c) && /[\\/]/.test(prbVal.slice(c.length)),
  )
}

const looksVolatileValue = (text: string): boolean =>
  /(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z0-9_-]{8,}/.test(text) || /[0-9a-f]{12,}/i.test(text)

function stripInjectedAndNonces(text: string, injected: readonly string[]): string {
  let out = text
  for (const v of injected) if (v) out = out.split(v).join('')
  return out.replace(NONCE_LIKE_RUN_RE, '').trim()
}

/** Boolean-differential anti-reflection predicate (`R3-17`). */
export function isBooleanDifferentialEchoOnly(
  controlRaw: string,
  probeRaw: string,
  leaf: string,
  param: string,
  injectedValues: readonly string[],
): boolean {
  const lowerLeaf = leaf.toLowerCase(),
    lowerParam = param.toLowerCase()
  return (
    lowerLeaf === lowerParam ||
    lowerLeaf.endsWith(lowerParam) ||
    (probeRaw !== controlRaw &&
      stripInjectedAndNonces(probeRaw, injectedValues) ===
        stripInjectedAndNonces(controlRaw, injectedValues)) ||
    (probeRaw !== controlRaw &&
      looksVolatileValue(probeRaw) &&
      (controlRaw === '' || looksVolatileValue(controlRaw))) ||
    (probeRaw.includes(param) && controlRaw.includes(param))
  )
}

/** Request payload arms compared by `bodyProbeAdditions` (`requestBody` is the raw wire text when not JSON). */
export interface RequestPayload {
  readonly requestJson?: unknown
  readonly requestBody?: string | null
}

/** Recursively key-sorted JSON (key order is no request difference; every leaf, at any depth, is compared). */
const sortedJson = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) =>
    x && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([p], [q]) => (p < q ? -1 : p > q ? 1 : 0)))
      : x,
  )

/**
 * R3-05 review: every JSON number reads back as exactly its wire numeral. A double decode folds `2^53 + 1` onto `2^53`
 * (and `1.0` / `-0` / `1e2` onto other numerals), which would hide a changed object id behind an added carrier.
 */
function exactJsonNumerals(text: string): boolean {
  let exact = true
  JSON.parse(text, (_k: string, v: unknown, ctx?: { readonly source?: string }) => {
    if (typeof v === 'number' && String(v) !== ctx?.source) exact = false
    return v
  })
  return exact
}

/**
 * Body probe additions (`BH85`, structural, key-name free): `null` unless the probe payload equals the control's after
 * dropping probe-added top-level carriers (a key the control lacks or leaves empty whose value is a primitive or a flat
 * object of them). Nested wrappers, a changed subtree, raw form / GraphQL text or a leaf past any walk never hide another
 * operation; JSON never matches raw. Else whether the probe adds >= 1 non-empty carrier value. C60: both arms are sealed
 * body planes; identical wire text adds nothing, and a body with no single lossless reading never credits (`null`).
 */
export function bodyProbeAdditions(control: RequestPayload, probe: RequestPayload): boolean | null {
  const [c, p] = [sealedRequestPlane(control), sealedRequestPlane(probe)]
  if (c.kind === 'unseen' || p.kind === 'unseen') return null
  if (('text' in c ? c.text : '') === ('text' in p ? p.text : '')) return false
  if ((c.kind !== 'json' && c.kind !== 'none') || (p.kind !== 'json' && p.kind !== 'none'))
    return null
  if ([c, p].some(b => b.kind === 'json' && !exactJsonNumerals(b.text))) return null
  const ctl = c.kind === 'json' ? c.value : {}
  const prb = p.kind === 'json' ? p.value : {}
  const plain = (v: unknown): v is Record<string, unknown> =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
  if (!plain(ctl) || !plain(prb)) return sortedJson(ctl) === sortedJson(prb) ? false : null
  const filled = (v: unknown): boolean => v !== null && String(v).trim().length > 0
  const leaf = (v: unknown): boolean => v === null || typeof v !== 'object'
  const ctlRest = { ...ctl }
  const prbRest = { ...prb }
  let added = false
  for (const [k, v] of Object.entries(prb)) {
    if (Object.hasOwn(ctl, k) && !(leaf(ctl[k]) && !filled(ctl[k]))) continue
    if (!leaf(v) && !(plain(v) && Object.values(v).every(leaf))) return null
    added ||= (plain(v) ? Object.values(v) : [v]).some(filled)
    delete ctlRest[k]
    delete prbRest[k]
  }
  return sortedJson(ctlRest) === sortedJson(prbRest) ? added : null
}
