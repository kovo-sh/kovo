/**
 * Pure R3-05 confirmation-kernel exchange-level helpers for the `signed_url_mint` oracle (W4-A3):
 * signed-URL extraction from host-recorded exchanges, request-plane redaction checks, canonical
 * origin/route/body keys and persona handle normalization.
 * Moved verbatim out of the demoted I/O shell `src/server/verify/script/verify-support.ts`.
 *
 * C60-TINY-BATCH-4: request and response bodies are read only through a sealed `EvidenceView`
 * (`outcome_oracle_exchanges`): the raw wire text wins over the host's pre-parsed record, a cut / lossy response
 * envelope or a repeated response JSON key is unobserved, and a repeated request JSON key never canonicalises.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { TRACE_CORRELATION_REQUEST_HEADERS } from '../../core/http/header-read.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { isTransportHeaderKey } from '../fact-graph/predicates.ts'
import { hasAmbiguousQuerySyntax } from './shared-authz-bedrock.ts'
import { decodeUrlencodedPlane } from './decoded-request-plane.ts'
import { stableCanonicalJson } from './json-leaves.ts'
import { decodeHtmlAndNumericEntities } from './wire-carrier-primitives.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import {
  HTTPS_URL_CANDIDATE_RE,
  REDACTED_PLACEHOLDER_RE,
  readSignedCloudUrl,
  type ParsedSignedCloudUrl,
  type SignedCloudUrlAmbiguityKind,
  type SignedCloudUrlExtraction,
  type SignedCloudUrlReading,
  type SignedUrlMintExchange,
} from './signed-url-parse.ts'

// Moved below the EvidenceView seal (the seal and `impact-step-binding.ts` import it; this module imports the seal).
export { stableCanonicalJson }

const EXCHANGE_EPOCH: TimelineEpoch = Object.freeze({ id: 'signed-url-exchange' })
const ARM = 'arm'

/** One exchange sealed alone (re-keyed, seq `0`, status `0`: only its body planes are read). */
function sealExchange(exchange: SignedUrlMintExchange): {
  readonly view: EvidenceView
  readonly ref: AttestedExchangeRef | null
} {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: EXCHANGE_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [{ ...exchange, exchangeId: ARM, seq: 0, status: 0 }],
  })
  const ref = view.ref(ARM)
  return { view, ref: 'kind' in ref ? null : ref }
}

/** The sealed response body: complete raw text (`null` = none sent) and its JSON (`undefined` = not JSON). */
interface SealedResponse {
  readonly text: string | null
  readonly json: unknown
  /** Exactly one whole reading: no cut or lossy envelope and no repeated JSON key. */
  readonly observed: boolean
}

/**
 * R3-05: a host response record beside the wire text (sealed alone) must be that same one body, else two readings
 * (unobserved): the record may hold the URL whose presence in a negative control vetoes while the wire text does not.
 */
function sealedResponse(exchange: SignedUrlMintExchange): SealedResponse {
  const wire = sealedResponseReading(exchange)
  // `wire` already judged the response headers against the wire bytes. The record is re-encoded compactly, so a wire
  // `Content-Length` (pretty-printed or escaped JSON) never measures it.
  const alone = sealedResponseReading({ ...exchange, responseBody: null, responseHeaders: {} })
  // No record (sealed alone it is an absent envelope): the wire text is the one reading.
  if (!wire.observed || (alone.observed && alone.text === null)) return wire
  const record = canonicalResponse(alone)
  return record !== null && record === canonicalResponse(wire) ? wire : { ...wire, observed: false }
}

/** Canonical text of one whole response reading: key-sorted JSON, else trimmed text, `''` for none; `null` = unobserved. */
function canonicalResponse(r: SealedResponse): string | null {
  if (!r.observed) return null
  if (r.text === null) return ''
  return r.json === undefined ? r.text.trim() : stableCanonicalJson(r.json)
}

function sealedResponseReading(exchange: SignedUrlMintExchange): SealedResponse {
  const { view, ref } = sealExchange(exchange)
  if (!ref) return { text: null, json: undefined, observed: false }
  const raw = view.rawBodyText(ref, 'response')
  if ('kind' in raw)
    return { text: null, json: undefined, observed: raw.suffix === 'envelope_absent' }
  const walk = view.walkPayload(ref, 'response', null)
  const json = view.responseJson(ref)
  return {
    text: view.read(raw),
    json: 'kind' in json ? undefined : view.read(json),
    observed: walk.kind !== 'unwalked' || walk.fact.kind !== 'contradicted',
  }
}

/**
 * One sealed request body: none sent, unobserved (a lossy record only), or raw wire text with its JSON reading
 * (`{ value }` = the one reading, `undefined` = not JSON, `null` = no single reading: a repeated key or a cut body).
 */
type SealedRequest =
  | { readonly kind: 'none' }
  | { readonly kind: 'unobserved' }
  | {
      readonly kind: 'text'
      readonly text: string
      readonly json: { readonly value: unknown } | undefined | null
    }

function sealedRequest(exchange: SignedUrlMintExchange): SealedRequest {
  const { view, ref } = sealExchange(exchange)
  if (!ref) return { kind: 'unobserved' }
  const raw = view.rawBodyText(ref, 'request')
  if ('kind' in raw) return { kind: raw.suffix === 'envelope_absent' ? 'none' : 'unobserved' }
  const text = view.read(raw)
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind !== 'unwalked') return { kind: 'text', text, json: { value: JSON.parse(text) } }
  return { kind: 'text', text, json: walk.fact.suffix === 'json_malformed' ? undefined : null }
}

/** Canonical text of one sealed body: key-sorted JSON, else the trimmed raw text, `''` for none; `null` = unobserved. */
function canonicalSealedBody(body: SealedRequest): string | null {
  if (body.kind !== 'text') return body.kind === 'none' ? '' : null
  if (body.json === null) return null
  return body.json === undefined ? body.text.trim() : stableCanonicalJson(body.json.value)
}

/**
 * L7-Row12: a URL scheme is case-insensitive (RFC 3986 §3.1), so `HTTPS://` names the same URL as `https://`; the
 * prefilter matches either spelling (the candidate regex and `readSignedCloudUrl` already fold case).
 */
const hasHttpsScheme = (text: string): boolean => text.toLowerCase().includes('https://')
/** Every `https://` candidate inside `text`, in order. */
const httpsCandidates = (text: string): string[] => text.match(HTTPS_URL_CANDIDATE_RE) ?? []

/**
 * `text` with every JSON / JS string escape resolved at every nesting depth (`\\\\/`, `\\u005cu002f`), in one linear pass
 * from the end: the text after a backslash is already resolved, and a backslash that itself decodes applies again.
 */
function stringEscapesResolved(text: string): string {
  const out: string[] = [] // resolved suffix, last element first
  for (let i = text.length - 1; i >= 0; i--) {
    let ch = text[i]!
    while (ch === '\\' && out.length > 0) {
      const next = out.pop()!
      const width = next === 'u' ? 4 : next === 'x' ? 2 : 0
      const digits = width === 0 ? '' : out.slice(-width).reverse().join('')
      const code = digits.length === width && width > 0 ? Number(`0x${digits}`) : Number.NaN
      if (Number.isInteger(code)) {
        out.length -= width
        ch = String.fromCharCode(code)
      } else ch = 'bfnrt'.includes(next) ? ' ' : next
    }
    out.push(ch)
  }
  return out.reverse().join('')
}

/** `text` starts a `name=` query pair somewhere. */
// @syntactic-regex: rfc RFC 3986 §3.4 — `?name=` or `&name=`
const holdsQueryPair = (text: string): boolean => /[?&][^?&=]+=/.test(text)

/**
 * `run`, opened by a single quote, is only whole single-quoted literals: every query pair in it sits in a literal that
 * is itself an `https://` URL. Text outside a literal, or in any other one, that holds a pair may be the rest of a URL.
 */
const isQuotedUrlList = (run: string): boolean =>
  run
    .split("'")
    .every(
      (part, i) =>
        !holdsQueryPair(part) || (i % 2 === 0 && part.toLowerCase().startsWith('https://')),
    )

/**
 * The first URL of a quoted URL list may hold quoted URLs of its own (in its key or a query value), and then a later
 * literal's query is the rest of its query. One reading per later literal: the first URL with every query so far, a later
 * copy of a name winning. In a real list that reading carries a signature its own literal already shows, or none.
 */
function listTailReadings(run: string): SignedCloudUrlReading[] {
  const [first = '', ...rest] = run.split("'")
  const pairsOf = (text: string): string[] => text.split('?').slice(1).join('?').split('&')
  const nameOf = (pair: string): string => pair.split('=', 1)[0]!.trim().toLowerCase()
  const withPair = (pairs: readonly string[], pair: string): readonly string[] => [
    ...pairs.filter(p => nameOf(p) !== nameOf(pair)),
    pair,
  ]
  let pairs = pairsOf(first).reduce(withPair, [])
  // The last part has no closing quote: the run's length limit may cut it, and a cut signature is no signature.
  const literals = rest.slice(0, -1)
  return literals.filter(holdsQueryPair).map(part => {
    pairs = pairsOf(part).reduce(withPair, pairs)
    // `%27`: the key goes on past the quote that cut it, so it is never empty.
    return readSignedCloudUrl(`${first.split('?', 1)[0]}%27?${pairs.join('&')}`)
  })
}

/**
 * Readings of `decoded` with an apostrophe as a URL character (RFC 3986 sub-delims: legal in an object key). The same
 * character also closes a JS string, so each text is read whole, and with every query value ended at its first apostrophe:
 * no signature holds one, so that single reading covers each quote that can end a signed URL.
 *
 * Before a single-quoted URL the first URL is `split` off at its closing quote. That quote may instead be a character
 * of the first URL itself, so the split alone never drops text: `joined` reads the run up to the next URL's opening
 * quote, and whole. Only the repeated query names of a proven list of quoted URLs ({@link isQuotedUrlList}) are no
 * ambiguity: they are the names of two URLs. The first URL may still hold a quoted URL of its own, so the list is also
 * read by {@link listTailReadings}.
 */
function apostropheReadings(decoded: string): {
  readonly split: readonly SignedCloudUrlReading[]
  readonly joined: readonly SignedCloudUrlReading[]
} {
  const read = (text: string): SignedCloudUrlReading[] => {
    const [path = '', ...query] = text.split('?')
    // @syntactic-regex: rfc RFC 3986 §3.4 — the rest of one query value
    const closed = `${path}?${query.join('?').replace(/'[^&]*/g, '')}`
    return [text, closed].map(t => readSignedCloudUrl(t.replaceAll("'", '%27')))
  }
  const split: SignedCloudUrlReading[] = []
  const joined: SignedCloudUrlReading[] = []
  // @syntactic-regex: rfc RFC 3986 §2.2 — a URL run, apostrophe included, from every scheme start (one may sit inside another)
  const starts = decoded.matchAll(/(?=(https:\/\/[^\s"<>\\`]{16,4096}))/gi)
  for (const { 1: raw = '', index } of starts) {
    if (!raw.includes("'")) continue
    // @syntactic-regex: lexer ECMA-262 §12.9.4 — closing quote, separator, then the next literal's opening quote and URL
    const next = raw.search(/'[^']*'https:\/\//i)
    split.push(...read(next < 0 ? raw : raw.slice(0, next)))
    if (next < 0) continue
    if (decoded[index - 1] === "'" && isQuotedUrlList(raw))
      joined.push(
        ...read(raw).filter(r => r.kind !== 'ambiguous_repeated_query_key'),
        ...listTailReadings(raw),
      )
    else joined.push(...read(raw.slice(0, raw.indexOf("'", next + 1))), ...read(raw))
  }
  return { split, joined }
}

/** The cause a reading outside the plain body text and `Location` gives its arm. */
function ambiguityKindOf(
  reading: Exclude<SignedCloudUrlReading, { kind: 'not_signed' }>,
): SignedCloudUrlAmbiguityKind {
  switch (reading.kind) {
    case 'signed':
      return 'decoded_or_header_carrier'
    case 'ambiguous_dot_segment_key':
      return 'dot_segment_key'
    case 'ambiguous_repeated_query_key':
      return 'repeated_query_key'
    default:
      return assertNever(reading)
  }
}

export function extractSignedCloudUrls(exchange: SignedUrlMintExchange): SignedCloudUrlExtraction {
  const candidates: string[] = []
  const seen = new Set<string>()
  // c60-a486f5353b: a write hint speaks only for the signed URLs its own JSON object holds as direct string values,
  // or as string items of a direct array value (`{ method: 'PUT', urls: [...] }`): no other object can describe those.
  const writeHints = new Map<string, string>()

  // c60-b99f315dd5: lossless walk. A candidate, array-item or depth ceiling silently drops URLs, and the
  // unauth_write_mint clean-control veto would then read "zero URLs extracted" as a clean negative control (fail-open).
  // The walk is iterative (explicit stack, preorder) so arbitrarily deep sealed JSON cannot overflow the call stack.
  const pushCandidate = (value: string) => {
    const trimmed = value.trim()
    if (!trimmed || seen.has(trimmed)) return
    seen.add(trimmed)
    candidates.push(trimmed)
  }
  const stringCandidates = (val: string): string[] => {
    if (!hasHttpsScheme(val)) return []
    // Whole value first (key-agnostic): the regex stops at quotes/whitespace inside a storage object key.
    const whole = val.trimStart().toLowerCase().startsWith('https://') ? [val.trim()] : []
    return [...whole, ...httpsCandidates(val)]
  }

  for (const [k, v] of Object.entries(exchange.responseHeaders ?? {})) {
    if (k.toLowerCase() === 'location' && typeof v === 'string') pushCandidate(v)
  }

  const response = sealedResponse(exchange)
  const parsedJson = response.json
  const pending: unknown[] = parsedJson === undefined ? [] : [parsedJson]
  while (pending.length > 0) {
    const val = pending.pop()
    if (val === null || val === undefined) continue
    if (typeof val === 'string') {
      stringCandidates(val).forEach(pushCandidate)
      continue
    }
    if (Array.isArray(val)) {
      for (let i = val.length - 1; i >= 0; i--) pending.push(val[i])
      continue
    }
    if (typeof val !== 'object') continue
    const deferred: unknown[] = []
    let objectHint: string | null = null
    const held: Array<{ readonly value: string; readonly ownHint: string | null }> = []
    for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
      const lk = k.toLowerCase()
      if (typeof child === 'string') {
        // Key-context write hints are read here; the string's URL candidates are collected in preorder below.
        if (/^(?:method|http_?method|verb)$/i.test(lk) && /^(?:PUT|POST)$/i.test(child.trim())) {
          objectHint = `response_method:${child.trim().toUpperCase()}`
        } else {
          const namesUpload = /(?:upload|put|write)_?url/i.test(lk)
          held.push({ value: child, ownHint: namesUpload ? `response_field:${k}` : null })
        }
      } else if (lk === 'fields' && child && typeof child === 'object' && !Array.isArray(child)) {
        // S3 presigned POST policy envelope
        const fObj = child as Record<string, unknown>
        if (
          Object.hasOwn(fObj, 'Policy') ||
          Object.hasOwn(fObj, 'policy') ||
          Object.hasOwn(fObj, 'X-Amz-Signature') ||
          Object.hasOwn(fObj, 'x-amz-signature')
        ) {
          objectHint = 's3_presigned_post_fields'
        }
      } else if (Array.isArray(child)) {
        for (const item of child)
          if (typeof item === 'string') held.push({ value: item, ownHint: null })
      }
      // A member name is response text too: escaped (`https:\/\/`), only its decoded reading shows the URL it holds.
      deferred.push(k, child)
    }
    for (const { value, ownHint } of held) {
      const hint = ownHint ?? objectHint
      if (hint !== null) for (const url of stringCandidates(value)) writeHints.set(url, hint)
    }
    for (let i = deferred.length - 1; i >= 0; i--) pending.push(deferred[i])
  }
  if (response.text !== null && hasHttpsScheme(response.text)) {
    for (const url of httpsCandidates(response.text)) pushCandidate(url)
  }

  const signedUrls: ParsedSignedCloudUrl[] = []
  const hintOf = new Map<string, string>()
  const ambiguousKeyUrls: string[] = []
  const ambiguousKinds = new Set<SignedCloudUrlAmbiguityKind>()
  const seenUrls = new Set<string>()
  for (const raw of candidates) {
    const reading = readSignedCloudUrl(raw)
    if (reading.kind === 'not_signed') continue
    const rawUrl = reading.kind === 'signed' ? reading.url.rawUrl : reading.rawUrl
    const hint = writeHints.get(raw)
    if (hint !== undefined) hintOf.set(rawUrl, hint)
    if (seenUrls.has(rawUrl)) continue
    seenUrls.add(rawUrl)
    if (reading.kind === 'signed') signedUrls.push(reading.url)
    else {
      ambiguousKeyUrls.push(rawUrl)
      ambiguousKinds.add(ambiguityKindOf(reading))
    }
  }
  const urls = signedUrls.map(u => ({
    ...u,
    writeReason: u.writeReason ?? hintOf.get(u.rawUrl) ?? null,
  }))
  const writeHintReason = urls.find(u => hintOf.has(u.rawUrl))?.writeReason ?? null
  // R3-05: a signed URL only the decoded text shows (JSON held in a string, NDJSON, script or HTML text), or one another
  // response header carries (`Link`, a custom field), is still in the response. Its exact spelling is a guess, so it is
  // never evidence, but an arm holding one is never clean: fail closed. An apostrophe either ends a URL or is a legal
  // character of its object key, so the text is read both ways.
  const shown = [response.text ?? '', ...Object.values(exchange.responseHeaders ?? {})].join('\n')
  const decoded = decodeHtmlAndNumericEntities(stringEscapesResolved(shown))
  const signatures = new Set(urls.map(u => u.signature))
  const noteShown = (reading: SignedCloudUrlReading): void => {
    if (reading.kind === 'not_signed') return
    if (reading.kind === 'signed' && signatures.has(reading.url.signature)) return
    const rawUrl = reading.kind === 'signed' ? reading.url.rawUrl : reading.rawUrl
    if (seenUrls.has(rawUrl)) return
    seenUrls.add(rawUrl)
    ambiguousKeyUrls.push(rawUrl)
    ambiguousKinds.add(ambiguityKindOf(reading))
  }
  const { split, joined } = apostropheReadings(decoded)
  for (const reading of [...httpsCandidates(decoded).map(readSignedCloudUrl), ...split])
    noteShown(reading)
  // A joined reading spans several URLs, so it names the cause only when no single URL already fails the arm closed.
  if (ambiguousKeyUrls.length === 0) joined.forEach(noteShown)
  return {
    urls,
    ambiguousKeyUrls,
    ambiguousKinds: [...ambiguousKinds],
    hasWriteEnvelopeHint: writeHintReason !== null,
    writeHintReason,
  }
}

/** Request-plane text (target, headers, raw wire body); `null` when the body is unobserved (a lossy record only). */
export function requestCarrierText(exchange: SignedUrlMintExchange): string | null {
  const headerVals = Object.entries(exchange.requestHeaders ?? {})
    .map(([k, v]) => `${k}:${v}`)
    .join('\n')
  const body = sealedRequest(exchange)
  if (body.kind === 'unobserved') return null
  return `${exchange.pathAndQuery}\n${headerVals}\n${body.kind === 'text' ? body.text : ''}`
}

export function normalizeOriginKey(origin: string): string {
  if (typeof origin !== 'string') return ''
  const trimmed = origin.trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    if (parsed.username || parsed.password) return ''
    if (!parsed.origin || parsed.origin === 'null') return ''
    return parsed.origin.toLowerCase()
  } catch {
    return ''
  }
}

export function canonicalRoutePath(pathAndQuery: string): string {
  return pathAndQuery.split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase() || '/'
}

/**
 * The kernel cannot read the arm's planes cleanly (fail closed, checked on every arm before extraction): the request
 * plane carries a redacted placeholder or only a lossy body record, or the response is not one whole reading (a cut or
 * lossy envelope, a repeated JSON key) - a hidden tail or shadowed copy could hold the URL whose presence vetoes.
 */
export function containsRedactedRequestPlane(exchange: SignedUrlMintExchange): boolean {
  const text = requestCarrierText(exchange)
  return text === null || REDACTED_PLACEHOLDER_RE.test(text) || !sealedResponse(exchange).observed
}

/**
 * Canonical request body over the sealed raw wire body; `null` (fail closed) when the body is unobserved (lossy record),
 * a JSON body nests past the depth ceiling, the raw text repeats a key (BH67: `JSON.parse` folds it last-wins while a
 * first-wins server routes on the shadowed copy, so two bodies that canonicalise equal could still name different
 * requests), or a host body record beside the wire text (sealed alone) is not that same one body.
 */
export function canonicalExchangeBody(exchange: SignedUrlMintExchange): string | null {
  const body = canonicalSealedBody(sealedRequest(exchange))
  const record = sealedRequest({ ...exchange, requestBody: null })
  if (body === null || record.kind === 'none') return body
  return canonicalSealedBody(record) === body ? body : null
}

/**
 * Canonical query plane over both `+` readings of the one `decodeUrlencodedPlane` (n13): `null` (fail closed) on a
 * fragment (`#`), a malformed `%` escape, or invalid UTF-8, never its raw spelling (`%zz` and `%25zz` would read alike).
 * Any query with multi-parser ambiguity (`;`, leading `?`, repeated/case-colliding/trimmed/PHP/bracket/dot-colliding
 * keys, `=`-less flags, or empty `&` segments) never reorders across spellings and keys as its exact raw wire text.
 * Unambiguous queries sort on the case-folded name so distinct-key reordering still binds.
 */
function queryPlaneIdentity(pathAndQuery: string): string | null {
  if (pathAndQuery.includes('#')) return null
  const qi = pathAndQuery.indexOf('?')
  if (qi < 0) return ''
  const query = pathAndQuery.slice(qi + 1)
  const readings: string[] = []
  let rawOnly = query.includes(';') || query.startsWith('?')
  for (const plus of ['form', 'literal'] as const) {
    const plane = decodeUrlencodedPlane(query, plus)
    if (plane.kind === 'unreadable') return null
    if (
      !rawOnly &&
      (hasAmbiguousQuerySyntax(query, plane.pairs) ||
        new Set(plane.pairs.map(([k]) => k.trim().toLowerCase())).size !== plane.pairs.length)
    )
      rawOnly = true
    readings.push(
      plane.pairs
        .map(([k, v]) => ({ fk: k.toLowerCase(), pair: JSON.stringify([k, v]) }))
        .sort((a, b) => (a.fk < b.fk ? -1 : a.fk > b.fk ? 1 : 0))
        .map(p => p.pair)
        .join(','),
    )
  }
  return rawOnly ? `#raw:${JSON.stringify(query)}` : readings.join('\n')
}

/**
 * c60-7b04425a97: the per-request volatile trace headers both parity checks exempt: W3C trace context and the de-facto
 * request / correlation ids (`TRACE_CORRELATION_REQUEST_HEADERS`), plus the two exact host-volatile `x-kovo-*` names
 * the broker rotates per send. Never the open `x-kovo-` prefix: a host staging tag (`x-kovo-tenant-tag`,
 * `x-kovo-run-id`) that differs between the arms names another staged run, so it must match like any other header.
 */
// @syntactic-regex: wire-grammar W3C Trace Context Level 1 + host broker trace / verify-nonce field names
const HOST_VOLATILE_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
])
const isVolatileTraceHeader = (name: string): boolean =>
  TRACE_CORRELATION_REQUEST_HEADERS.includes(name) || HOST_VOLATILE_REQUEST_HEADERS.has(name)

/**
 * Request-plane parity for the `unauth_write_mint` negative control: both arms must carry the same query parameters and
 * non-transport headers (API key, token, tenant selector, ...), so a 401/403 -> 2xx flip can never be explained by a
 * credential only the probe sent, nor the 401 by a bad credential only the control sent. Only the per-request volatile
 * trace headers (`isVolatileTraceHeader`) are excluded. Returns the first differing carrier, or null when the arms are
 * request-plane equivalent.
 */
export function requestPlaneParityGap(
  control: SignedUrlMintExchange,
  probe: SignedUrlMintExchange,
): 'query' | 'header' | null {
  const controlQuery = queryPlaneIdentity(control.pathAndQuery)
  if (controlQuery === null || controlQuery !== queryPlaneIdentity(probe.pathAndQuery))
    return 'query'
  // Both directions (BH39): a control-only header explains the control's own 401 just as a probe-only one explains the
  // 2xx. Pairs are compared un-collapsed, so case-variant duplicate keys cannot hide a value (R3-05). The stable sort
  // keys on the name only: same-name field order is significant on the wire, so swapped duplicate values still differ.
  const identityHeaders = (ex: SignedUrlMintExchange): string =>
    Object.entries(ex.requestHeaders ?? {})
      .map(([k, v]): [string, string] => [k.trim().toLowerCase(), String(v).trim()])
      .filter(([k]) => !isTransportHeaderKey(k) && !isVolatileTraceHeader(k))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(p => JSON.stringify(p))
      .join(',')
  return identityHeaders(control) === identityHeaders(probe) ? null : 'header'
}

/**
 * Request headers exempt from the `unauth_write_mint` raw header parity (c60-9e0b6c170a): the credential carriers
 * `isUnauthenticatedExchange` already screens on both arms, and the derived / volatile transport fields a client or the
 * host rotates per request (`Date`, `Content-Length` (the bodies are already bound), the volatile trace headers
 * `isVolatileTraceHeader` names). Every OTHER header — `Host`, `Accept*`, `Content-Type`, `User-Agent`, custom app headers — can select a
 * handler, vhost or bot/login gate, so it must match byte-for-byte. (`requestPlaneParityGap`, run first, still binds the
 * non-transport members of this set; this list only keeps them out of the raw-header comparison.)
 */
// @syntactic-regex: rfc RFC 9110 §11.6.2 Authorization, §11.7.2 Proxy-Authorization, §6.6.1 Date, §8.6 Content-Length; RFC 6265 Cookie
const PARITY_EXEMPT_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'date',
  'content-length',
])
const isParityExemptHeader = (name: string): boolean =>
  PARITY_EXEMPT_HEADERS.has(name) || isVolatileTraceHeader(name)

/**
 * The first (sorted lower-cased name) non-exempt request header whose raw wire values (every case-variant field,
 * trimmed, in wire order; `[]` when absent) differ between the two arms, or `null` when every non-exempt header agrees
 * byte-for-byte. Absent vs present always differs. Replaces the closed handler-selecting name list (c60-6970849678):
 * a 401 control sent with another `User-Agent` (or any other header) may have hit a bot / login gate the probe skipped.
 */
export function rawHeaderParityGap(
  control: SignedUrlMintExchange,
  probe: SignedUrlMintExchange,
): string | null {
  const names = (ex: SignedUrlMintExchange): string[] =>
    Object.keys(ex.requestHeaders ?? {}).map(k => k.trim().toLowerCase())
  const raw = (ex: SignedUrlMintExchange, name: string): string =>
    JSON.stringify(
      Object.entries(ex.requestHeaders ?? {})
        .filter(([k]) => k.trim().toLowerCase() === name)
        .map(([, v]) => String(v).trim()),
    )
  return (
    [...new Set([...names(control), ...names(probe)])]
      .filter(n => !isParityExemptHeader(n))
      .sort()
      .find(h => raw(control, h) !== raw(probe, h)) ?? null
  )
}

export function normalizedPersonaHandle(value: string | null | undefined): string | null {
  const trimmed = (value ?? '').trim().toLowerCase()
  if (!trimmed || /^(?:anonymous|anon|unauthenticated|none)$/.test(trimmed)) return null
  return trimmed
}

export function isUnauthenticatedExchange(exchange: SignedUrlMintExchange): boolean {
  if (normalizedPersonaHandle(exchange.actorHandle)) return false
  if (exchange.consumedCapabilityId) return false
  if (exchange.consumedCapabilities && exchange.consumedCapabilities.length > 0) return false
  const wp = exchange.wireCredentialProvenance
  if (
    wp &&
    (wp.authenticated === true ||
      Boolean(normalizedPersonaHandle(wp.personaHandle)) ||
      wp.sources.some(
        s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed',
      ) ||
      wp.source === 'persona_and_jar' ||
      wp.vaultHeaderNames.length > 0 ||
      wp.vaultCookieNames.length > 0 ||
      wp.jarCookieNames.length > 0)
  ) {
    return false
  }
  for (const [k, v] of Object.entries(exchange.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase() // c60-7b04425a97: a padded wire name is still the credential header
    if (
      (lk === 'authorization' || lk === 'cookie' || lk === 'proxy-authorization') &&
      v.trim().length > 0
    ) {
      return false
    }
  }
  return true
}
