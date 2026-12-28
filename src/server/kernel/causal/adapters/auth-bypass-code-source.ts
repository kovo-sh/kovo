/**
 * The code source of the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM): the earlier
 * exchange that already held a code the probe adds. Whoever presents a code its owner set, or an answer issued, may cross
 * no gate, and the wire cannot tell that from a forged identity selector. It only ever rejects, into an open premise.
 */
import { decodeHtmlWireCharRefs, setCookiePairs } from '../../../core/http/html-wire-codec.ts'
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import { isTransportResponseHeaderKey } from '../../fact-graph/transport-response-headers.ts'
import { hostPartFields } from '../../support/host-part-fields.ts'
import { foldStatus, outcomeIsOk, outcomeIsRedirect } from '../../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import {
  headerSlots,
  isAnonymousHop,
  isBefore,
  isBypassAgain,
  isDigit,
  isIn,
  isRead,
  isReplay,
  leafReadings,
  leafSlots,
  mayShareOrigin,
  NON_ID_CHARS,
  payloadSlots,
  percentDecoded,
  standsIn,
  type AddedCarrier,
  type ArmEntry,
  type ContentRound,
} from './auth-bypass-content-witness.ts'

// ---- Which added values may be a code. ----

/** Below this a value is a flag or a counter (`1`, `v2`), short enough to guess: nobody needs it issued. */
const MIN_ISSUED_CODE_CHARS = 4
/** A dotted IPv4 address (`x-forwarded-for: 127.0.0.1`): it names a host, and no answer issues one as a key. */
function isIpv4(run: string): boolean {
  const octets = run.split('.')
  return (
    octets.length === 4 &&
    octets.every(o => o !== '' && o.length <= 3 && [...o].every(isDigit) && Number(o) <= 255)
  )
}

/**
 * The value, on any request plane, may be a key or code an answer issued: an id-grade run, or a shorter or all-digit one
 * (an access code, a one-time code), however it is grouped (`482 139`, `482/139`). A plain name (`qa-reviewer`), a flag,
 * an IP address and a rooted path of short segments (`/admin/v2`) are none.
 */
function mayBeIssued(value: string): boolean {
  const isCode = (run: string): boolean =>
    run.length >= MIN_ISSUED_CODE_CHARS && [...run].some(isDigit)
  const segments = value.trim().startsWith('/') ? value.split('/') : [value]
  return segments.some(segment => {
    const runs = segment.split(NON_ID_CHARS).filter(run => !isIpv4(run))
    return isCode(runs.join('')) || runs.some(isValidBaselineObjectId)
  })
}

/**
 * The value may be a code an owner chose. An owner may choose a plain word (`sunrise`), so a word counts here, where only
 * the same whole value in an earlier request rejects. An IP address and a rooted path of short segments still are none.
 */
function mayBeOwnerCode(value: string): boolean {
  const text = value.trim()
  const isWord =
    text.length >= MIN_ISSUED_CODE_CHARS &&
    !text.startsWith('/') &&
    text.split(NON_ID_CHARS).some(run => run !== '' && !isIpv4(run))
  return isWord || mayBeIssued(value)
}

// @syntactic-regex: rfc RFC 9110 §5.6.3 whitespace between a scheme and its credential
const HEADER_WHITESPACE = /[ \t]+/
/** A header value whole, and each token of it (`Bearer <code>`). */
const headerReadings = (value: string): readonly string[] => [
  value,
  ...value.split(HEADER_WHITESPACE),
]

export interface AddedCodes {
  /** Sought in earlier requests, as whole values. */
  readonly requestCodes: readonly string[]
  /** Sought in earlier answers. A plain word stands in any answer (`"role":"admin"`), so none is sought there. */
  readonly responseCodes: readonly string[]
}

/** The codes among the added query and body values, and the added header values and their tokens. */
export function addedCodes(payload: readonly string[], headers: readonly string[]): AddedCodes {
  // The first of several tokens is a scheme (`Bearer`), a word every authenticated request repeats.
  const words = headers.flatMap(value => [value, ...value.split(HEADER_WHITESPACE).slice(1)])
  const responseCodes = [...new Set([...payload, ...headers.flatMap(headerReadings)])].filter(
    mayBeIssued,
  )
  const owned = [...payload, ...words].filter(mayBeOwnerCode)
  return { requestCodes: [...new Set([...responseCodes, ...owned])], responseCodes }
}

// ---- Earlier requests. ----

// @syntactic-regex: rfc RFC 2046 §5.1.1 the line breaks around the content of a multipart part
const LINE_BREAK = /\r?\n/
// @syntactic-regex: rfc RFC 8259 §3 the literal names, which are no string unless quoted
const JSON_LITERAL_NAME = /^(?:true|false|null)$/

/** The hop rides the probe's own caller. */
const isSameCaller = ({ probe }: ContentRound, e: ArmEntry): boolean =>
  e.arm.fact.canonicalActor === probe.arm.fact.canonicalActor ||
  (isAnonymousHop(e) && isAnonymousHop(probe))

const readingsOf = ({ plane, value }: AddedCarrier): readonly string[] =>
  plane === 'header' || plane === 'cookie' ? headerReadings(value) : leafReadings(value)

/** The added codes the probe's own caller already sent in `e`, each in the very slot where the probe adds it. */
function triedCodes(round: ContentRound, e: ArmEntry): ReadonlySet<string> {
  if (!isSameCaller(round, e)) return new Set()
  const filled = [...headerSlots(e), ...payloadSlots(e).slots]
  return new Set(round.added.filter(c => isIn(filled, c)).flatMap(readingsOf))
}

/** A write body holds one of the codes as a whole string or number, form field, multipart part or line. */
function writesCode(e: ArmEntry, codes: readonly string[], body: string): boolean {
  const wire = parseWireJsonText(body.trim())
  const isJson = wire.kind === 'unique'
  const { slots, whole } = isJson
    ? leafSlots(wire, 'text_and_number')
    : payloadSlots({ ...e, sentText: body, step: { ...e.step, pathAndQuery: '' } })
  const parts = (hostPartFields(body) ?? []).map(part => part.value)
  const lines = isJson ? [] : body.split(LINE_BREAK)
  const written = new Set([...slots.map(s => s.value), ...parts, ...lines].flatMap(leafReadings))
  // A body without one whole reading (a repeated key) shows no list of its values, only where one stands in the text.
  const stands = (code: string): boolean =>
    JSON_LITERAL_NAME.test(code) ? body.includes(`"${code}"`) : standsIn(body, code)
  return codes.some(code => written.has(code) || (!whole && stands(code)))
}

/**
 * An earlier request sent one of the codes as a whole value of its write body or of a header or cookie. A path, a query
 * and a longer value that contains the code are never searched: a forged `x-user-id` names a user whose number stands
 * there. The probe's own caller filling the same header on a read, or on the same request, only tried the bypass before;
 * so did one that sent the same plain word in the same slot of the bypass again (a write of an earlier proof round).
 * `body`: the text the host recorded of the request body.
 */
function resendsCode(
  round: ContentRound,
  e: ArmEntry,
  codes: readonly string[],
  body: string,
): boolean {
  const { p, probe } = round
  const isTry = isRead(p, e) || isReplay(probe, e)
  const tried = isTry && isSameCaller(round, e) ? headerSlots(probe) : []
  const headers = headerSlots(e).filter(slot => !isIn(tried, slot))
  const sent = new Set(headers.flatMap(slot => headerReadings(slot.value)))
  const tries = !isTry && isBypassAgain(round, e) ? triedCodes(round, e) : new Set<string>()
  const sought = codes.filter(code => mayBeIssued(code) || !tries.has(code))
  return sought.some(code => sent.has(code)) || (!isTry && writesCode(e, sought, body))
}

// ---- Earlier answers. ----

// @syntactic-regex: wire-grammar id-alphabet separators that end a word or label one (`code:482913.`)
const EDGE_SEPARATORS = /[.:_-]+(?![A-Za-z0-9])|:/g

/** The text shows the code between delimiters: as written, or under the HTML references or percent escapes of a link. */
function showsCode(text: string, code: string): boolean {
  const unescaped = [text, decodeHtmlWireCharRefs(text)]
  return [...unescaped, ...unescaped.map(percentDecoded)].some(
    t => standsIn(t, code) || standsIn(t.replace(EDGE_SEPARATORS, ' '), code),
  )
}

/** The path segments, query and fragment of a redirect. Its host names where it points, which is no code. */
function locationTexts(location: string, origin: string): readonly string[] {
  if (!URL.canParse(location, origin)) return [location]
  const { pathname, search, hash } = new URL(location, origin)
  const planes = [search.slice(1), hash.slice(1)]
  return [...pathname.split('/'), ...planes, ...planes.map(text => text.replaceAll('+', ' '))]
}

const headerTexts = (name: string, value: string, origin: string): readonly string[] => {
  if (name === 'location') return locationTexts(value, origin)
  if (name === 'set-cookie') return setCookiePairs(value).map(([, cookie]) => cookie)
  return isTransportResponseHeaderKey(name) ? [] : [value]
}

/** Every text of an answer that may issue a code: the strings and numbers of its JSON, else its body, and its headers. */
function servedTexts({ origin, servedText, step }: ArmEntry): readonly string[] {
  const body = servedText ?? step.body ?? ''
  const wire = parseWireJsonText(body)
  const leaves = wire.kind === 'unique' ? leafSlots(wire, 'text_and_number') : null
  const inBody = leaves?.slots.flatMap(slot => leafReadings(slot.value)) ?? []
  const headers = Object.entries(step.responseHeaders ?? {}).flatMap(([name, value]) =>
    headerTexts(name.trim().toLowerCase(), value, origin),
  )
  return [...inBody, ...(leaves?.whole ? [] : [body]), ...headers]
}

/**
 * An earlier `2xx` or `3xx` answer issued one of the codes. An answer to the probe's own caller that already filled the
 * same slot with the same value only echoes an earlier try of the bypass.
 */
function servesCode(round: ContentRound, e: ArmEntry, codes: readonly string[]): boolean {
  const status = foldStatus(e.step.status)
  if (!outcomeIsOk(status) && !outcomeIsRedirect(status)) return false
  const echoed = triedCodes(round, e)
  const sought = codes.filter(code => !echoed.has(code))
  if (sought.length === 0) return false
  return servedTexts(e).some(text => sought.some(code => showsCode(text, code)))
}

/**
 * The exchange that already sent ({@link resendsCode}) or issued ({@link servesCode}) one of the codes: on the probe's
 * origin and not provably after the probe. A denied request set nothing. A hop without a status was sent all the same,
 * and its answer is refused before this scan. `keptRequests`: the body text the seal does not show.
 */
export function codeSource(
  round: ContentRound,
  { requestCodes, responseCodes }: AddedCodes,
  keptRequests: ReadonlyMap<string, string>,
): ArmEntry | undefined {
  const { p, probe, ledger, prior, unanswered, isDenied } = round
  const isEarlier = (e: ArmEntry): boolean =>
    e.exchangeId !== probe.exchangeId && !isBefore(p, probe, e)
  const sends = (e: ArmEntry): boolean =>
    resendsCode(round, e, requestCodes, e.sentText ?? keptRequests.get(e.exchangeId) ?? '')
  const unread = unanswered.filter(u => mayShareOrigin(u, probe)).map(u => u.entry)
  return (
    [...prior, ...ledger].find(
      e =>
        e.origin === probe.origin &&
        isEarlier(e) &&
        ((!isDenied(e) && sends(e)) || servesCode(round, e, responseCodes)),
    ) ?? unread.find(e => isEarlier(e) && sends(e))
  )
}
