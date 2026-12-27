/**
 * Request-carrier normalization: one fail-closed decoded reading of everything a request sent (path, query, headers, body),
 * plus the echo and separator differentials computed over it. Bodies are read only through the `EvidenceView` seal.
 */
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { asJson } from './json-leaves.ts'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { TimelineEpoch, OutcomeOracleSealExchange, WirePlane } from '../evidence-view/types.ts'
import { walkJsonBounded, leafVisitor, collectJsonLeavesBounded } from './bounded-json-walk.ts'

export interface RequestCarrierInput {
  pathAndQuery?: string | null | undefined
  requestBody?: string | null | undefined
  requestJson?: unknown
  requestHeaders?: HeaderBag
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

const CARRIER_TRANSPORT_HEADERS: ReadonlySet<string> = new Set(
  (
    'host content-length content-type accept accept-encoding accept-language connection user-agent date ' +
    'cache-control pragma upgrade-insecure-requests'
  ).split(' '),
)
// @syntactic-regex: wire-grammar W3C Fetch Metadata §2
const SEC_FETCH_HEADER_RE = /^sec-fetch-[a-z-]+$/
const INVIS_CTRL_RE =
  // @syntactic-regex: wire-grammar Unicode §23.1 control and invisible code points
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u034F\u061C\u115F\u1160]/g
const INVIS_FMT_RE =
  // @syntactic-regex: wire-grammar Unicode §23.2 format code points
  /[\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g

const isTransportHeader = (lk: string): boolean =>
  CARRIER_TRANSPORT_HEADERS.has(lk) || SEC_FETCH_HEADER_RE.test(lk)
const isHexDigitCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
const decodeCodePoint = (full: string, code: number): string => {
  if (!Number.isInteger(code) || code < 1 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff))
    return full
  try {
    return String.fromCodePoint(code)
  } catch {
    return full
  }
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

export function decodePercentSafe(
  raw: string,
  plusAsSpace: boolean,
  strictBarePercent: boolean,
): { decoded: string; malformedReason: string | null } {
  const bounded = raw.slice(0, 64 * 1024)
  // @syntactic-regex: wire-grammar WHATWG URL §5.1 plus as space
  let current = plusAsSpace ? bounded.replace(/\+/g, ' ') : bounded
  let malformedReason: string | null = null
  for (let pass = 0; pass < 3 && current.includes('%'); pass += 1) {
    let out = '',
      changed = false,
      i = 0
    // @syntactic-regex: rfc RFC 3986 §2.1 pct-encoded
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
          // @syntactic-regex: rfc RFC 3986 §2.1 pct-encoded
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

function decodeUnicodeAndBackslashEscapes(raw: string): {
  decoded: string
  malformedReason: string | null
} {
  if (!raw.includes('\\')) return { decoded: raw, malformedReason: null }
  // @syntactic-regex: wire-grammar ECMA-262 §12.9.4 UnicodeEscapeSequence
  const malformedReason = /\\u(?![0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/.test(raw)
    ? 'malformed_unicode_escape'
    : null
  const decoded = raw
    // @syntactic-regex: wire-grammar ECMA-262 §12.9.4 UnicodeEscapeSequence
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (f, h: string) =>
      decodeCodePoint(f, Number.parseInt(h, 16)),
    )
    // @syntactic-regex: wire-grammar ECMA-262 §12.9.4 UnicodeEscapeSequence
    .replace(/\\u([0-9a-f]{4})/gi, (_f, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    // @syntactic-regex: wire-grammar ECMA-262 §12.9.4 HexEscapeSequence
    .replace(/\\x([0-9a-f]{2})/gi, (_f, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    // @syntactic-regex: wire-grammar ECMA-262 §12.9.4 SingleEscapeCharacter
    .replace(/\\(["'\\/])/g, '$1')
    // @syntactic-regex: wire-grammar ECMA-262 §12.9.4 SingleEscapeCharacter
    .replace(/\\[nrt]/g, ' ')
  return { decoded, malformedReason }
}

const stripZeroWidthAndInvisible = (input: string): string =>
  input
    .replace(INVIS_CTRL_RE, '')
    .replace(INVIS_FMT_RE, '')
    // @syntactic-regex: wire-grammar Unicode general category Cf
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

export function sealedBodyPlane(arm: PlaneArm, plane: WirePlane): BodyPlane {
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
  if (walk.kind !== 'unwalked' || walk.fact.suffix === 'walk_ceiling') {
    const reading = creditReading(parseWireJsonText(text))
    return reading ? { kind: 'json', text, value: reading.value } : { kind: 'unwalked', text }
  }
  if (walk.fact.suffix === 'json_malformed') return { kind: 'text', text }
  return walk.fact.suffix === 'json_duplicate_key'
    ? { kind: 'ambiguous', text }
    : { kind: 'unwalked', text }
}

/** The request plane; an empty wire text beside a record reads the record's own sealed rendering. */
export function sealedRequestPlane(arm: PlaneArm): BodyPlane {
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
        const value = body.kind === 'json' ? body.value : asJson(rawBody)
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

export const stripInertSanitizerChars = (v: string): string =>
  stripMarkupTagsLinear(stripZeroWidthAndInvisible(decodeHtmlCharRefs(v, 'text').normalize('NFKC')))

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

/** The one copy the probe changed in place or inserted; `null` when any other copy differs too. */
function soleChangedCopy(ctl: readonly string[], prb: readonly string[]): string | null {
  const i = prb.findIndex((v, j) => v !== ctl[j])
  if (i < 0) return null
  const inserted = prb.length === ctl.length + 1
  if (!inserted && prb.length !== ctl.length) return null
  const rest = ctl.slice(inserted ? i : i + 1)
  return rest.some((v, j) => v !== prb[i + 1 + j]) ? null : prb[i]!
}

/**
 * NFKC one code point at a time, keeping only one-to-one folds: `．．` is two dots a client typed, while a punctuation
 * character whose compatibility form is a run of dots (an ellipsis or a leader) is a single character of an ordinary name.
 */
const foldOneToOne = (v: string): string =>
  Array.from(v, ch => {
    const folded = ch.normalize('NFKC')
    return folded.length === 1 ? folded : ch
  }).join('')

/**
 * A whole `..` path segment (or `..;`, an empty path parameter), ended by a separator or the end of the value. Any other
 * character makes it a flat name: `v1..v2`, `..#1`, `.. drafts`, or a name whose next letter is still percent-encoded.
 */
const namesParentSegment = (path: string): boolean =>
  // @syntactic-regex: rfc RFC 3986 §3.3 path separators and dot segments
  /(?:^|[\\/])\.\.;?(?=$|[\\/])/.test(path)

/**
 * A parent-directory segment as sent, or after wire decoding (backslash/unicode + percent) with one-to-one folds and
 * invisible characters removed. `....//` and `..././` also count: each is a `../` once a server deletes `../` a single time.
 * The deletion must leave `..` before a separator (the appended `.` is no end of value): a folder `..../` stays flat.
 */
const carriesParentTraversal = (v: string): boolean =>
  [v, stripZeroWidthAndInvisible(foldOneToOne(decodeWire(v, true, false, true).decoded))]
    .map(reading => reading.trim())
    .flatMap(path => [path, `${path.replaceAll('../', '').replaceAll('..\\', '')}.`])
    .some(namesParentSegment)

/**
 * Shared traversal differential check over two normalized carriers (`R4-C-6` / `R3-17`): the probe adds a `..` segment.
 * A separator alone (`docs/2024`, however it is encoded: `docs%2F2024` is how a benign client sends that folder) only
 * names a nested folder and is never a traversal construct.
 * Confirm-direction: inspects wire-level decoding only (backslash/unicode + percent + one-to-one NFKC), never HTML
 * character references (`&sol;` / `&bsol;` / `&period;` are not HTTP or filesystem path separators).
 */
export function hasTraversalOrSeparatorDifferential(
  ctlCarrier: NormalizedRequestCarrier,
  prbCarrier: NormalizedRequestCarrier,
  mode: 'single_param' | 'any_component' = 'single_param',
): boolean {
  if (mode === 'any_component') {
    const ctlSet = new Set(ctlCarrier.wireComponents.map(c => c.toLowerCase()))
    return prbCarrier.wireComponents.some(
      comp => !ctlSet.has(comp.toLowerCase()) && carriesParentTraversal(comp),
    )
  }
  // A swapped sibling copy is a second change (`?dir=B&dir=Z`): never a single-parameter differential.
  const diffKeys = differingParams(ctlCarrier.wireParams, prbCarrier.wireParams)
  if (diffKeys.length !== 1) return false
  const changed = soleChangedCopy(
    paramCopies(ctlCarrier.wireParams, diffKeys[0]!),
    paramCopies(prbCarrier.wireParams, diffKeys[0]!),
  )
  return changed !== null && carriesParentTraversal(changed)
}
