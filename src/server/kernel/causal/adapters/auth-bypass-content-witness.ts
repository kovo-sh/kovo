/**
 * The content witness of the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM): what one
 * served body or readback proves about whose data the bypass reached. It never reads what a body looks like. It credits
 * one of three wire facts of the sealed round, and `none` is no refutation:
 *  - `state_delta`: a value the probe wrote is absent from an authenticated read before it and present in the same read
 *    after it, and no other accepted exchange that may lie between the two reads sent it.
 *  - `canary`: a host mint an authenticated persona planted before the probe is in the probe's body.
 *  - `owner_read`: an authenticated persona read the same operation, and one id-grade value of that answer, which the
 *    same persona itself sent in an earlier write, is in the probe's body. A value the target alone authored (a build id
 *    on every page) is on both answers too, so the matching read alone proves nothing.
 *
 * A disclosed value counts only when the probe's side never sent it and no denied or anonymous answer shows it.
 */
import { isBodilessReadMethod, isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import { decodeHtmlWireCharRefs } from '../../../core/http/html-wire-codec.ts'
import { isNonTransportRequestHeader } from '../../../core/http/rfc-transport-headers.ts'
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import {
  creditReading,
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../../core/json/wire-json.ts'
import {
  isUnauthenticatedPersonaId,
  type WireCredentialProvenance,
} from '../../../core/ports/kernel-host-ports.ts'
import { differentialCookiePairs } from '../../../proof-kernel/control-legitimacy.ts'
import type { MintedCanaryInput } from '../../fact-graph/types.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  walkJsonLeavesBounded,
} from '../../support/bounded-json-walk.ts'
import { decodeUrlencodedPlane } from '../../support/decoded-request-plane.ts'
import { evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { bindEvidence, entryOperationRequirement } from '../../support/evidence-binding.ts'
import { hostPartFields } from '../../support/host-part-fields.ts'
import { normalizeExchangeOrigin } from '../../support/origin-and-body-primitives.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import { sealedBodyText } from '../../wire-leaves.ts'

// ---- The request plane: what one request sent, and in which slot. A value the probe adds is bound to its slot (plane,
// name and value), so a short one (`x-admin: 1`) is never found again in the path or page number of another request. ----

/** One exchange of the run as the reject-only scans read it. */
export interface RunEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: ImpactStep
  /** The request body text (`''`: none; `null`: cut, or kept only as a pre-parsed record). */
  readonly sentText: string | null
  /** Outside the round: the request headers, and a body text the seal cannot show, which reject-only scans search. */
  readonly carrierText?: string
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

/** One filled slot of a request. A body slot is a JSON leaf path or a form field (`''`: the text as a whole). */
type AddedCarrier =
  | { readonly plane: 'header'; readonly name: string; readonly value: string }
  | { readonly plane: 'cookie'; readonly name: string; readonly value: string }
  | { readonly plane: 'query'; readonly name: string; readonly value: string }
  | { readonly plane: 'body'; readonly name: string; readonly value: string }

interface SpelledValues {
  readonly values: ReadonlySet<string>
  /** `false`: a part has no whole, lossless reading, so `values` may miss one. */
  readonly whole: boolean
}

interface SpelledSlots {
  readonly slots: readonly AddedCarrier[]
  readonly whole: boolean
}

type JsonWire = Parameters<typeof spelledJsonReading>[0]

/** The scalar leaves of a JSON text as spelled; `whole` is `false` past a walk ceiling or at a leaf without a spelling. */
function leafSlots(wire: JsonWire): SpelledSlots {
  const slots: AddedCarrier[] = []
  let isSpelled = true
  const walk = walkJsonLeavesBounded(spelledJsonReading(wire), ({ path, value }) => {
    const spelled = typeof value === 'string' ? readSpelledLeaf(value)?.spelling : String(value)
    if (spelled === undefined) isSpelled = false
    else slots.push({ plane: 'body', name: path, value: spelled })
    return false
  })
  return { slots, whole: isSpelled && walk.kind === 'ok' }
}

const valuesOf = ({ slots, whole }: SpelledSlots): SpelledValues => ({
  values: new Set(slots.map(s => s.value)),
  whole,
})

const spelledLeaves = (wire: JsonWire): SpelledValues => valuesOf(leafSlots(wire))

// @syntactic-regex: rfc RFC 8259 number: signed integer part, fraction, exponent
const JSON_NUMERAL = /^(-?(?:0|[1-9][0-9]*)(?:\.([0-9]+))?)(?:[eE]([+-]?[0-9]+))?$/
// @syntactic-regex: rfc RFC 8259 zeros an integer part never leads with
const LEADING_ZEROS = /^(-?)0+(?=[0-9])/

/** `spelled`, plus the plain digits of an integer spelled with a fraction or exponent (`1.5e1` is `15`), off the text. */
export function leafReadings(spelled: string): readonly string[] {
  const m = JSON_NUMERAL.exec(spelled)
  if (m === null) return [spelled]
  const digits = m[1]!.replace('.', '')
  const shift = Number(m[3] ?? 0) - (m[2]?.length ?? 0)
  let end = digits.length
  while (end > 1 && digits[end - 1] === '0') end -= 1
  const trailingZeros = shift + digits.length - end
  // Three trailing zeros are no id (`isValidBaselineObjectId`), so a larger exponent is never expanded.
  if (trailingZeros < 0 || trailingZeros > 2) return [spelled]
  const plain = shift < 0 ? digits.slice(0, shift) : digits.padEnd(digits.length + shift, '0')
  return [spelled, plain.replace(LEADING_ZEROS, '$1')]
}

/** Every query and body slot of a request as spelled, each urlencoded plane under both `+` readings. */
function payloadSlots(e: RunEntry): SpelledSlots {
  const slots: AddedCarrier[] = []
  let whole = true
  const readPlane = (text: string, plane: 'query' | 'body'): void => {
    for (const plus of ['form', 'literal'] as const) {
      const read = decodeUrlencodedPlane(text, plus)
      if (read.kind === 'unreadable') whole = false
      const pairs = read.kind === 'pairs' ? read.pairs : read.segmentPairs
      for (const [name, value] of pairs) slots.push({ plane, name, value })
    }
  }
  const pathAndQuery = e.step.pathAndQuery ?? ''
  const at = pathAndQuery.indexOf('?')
  if (at >= 0) readPlane(pathAndQuery.slice(at + 1), 'query')
  if (e.sentText === null) return { slots, whole: false }
  const text = e.sentText.trim()
  if (text === '') return { slots, whole }
  const wire = parseWireJsonText(text)
  if (wire.kind === 'unique') {
    const leaves = leafSlots(wire)
    return { slots: [...slots, ...leaves.slots], whole: whole && leaves.whole }
  }
  slots.push({ plane: 'body', name: '', value: text })
  if (wire.kind !== 'invalid_or_truncated' || wire.reason !== 'malformed') whole = false
  else if (text.includes('=')) readPlane(text, 'body')
  return { slots, whole }
}

/** Every query and body value of a request as spelled. */
export const requestValues = (e: RunEntry): SpelledValues => valuesOf(payloadSlots(e))

/** Every non-transport header of a request, its cookies pair by pair. */
const headerSlots = ({ step }: RunEntry): readonly AddedCarrier[] =>
  Object.entries(step.requestHeaders ?? {}).flatMap(([raw, text]): AddedCarrier[] => {
    const name = raw.trim().toLowerCase()
    if (!isNonTransportRequestHeader(name)) return []
    if (name !== 'cookie') return [{ plane: 'header', name, value: text.trim() }]
    return differentialCookiePairs(undefined, text).map(([k, value]) => ({
      ...{ plane: 'cookie', name: k, value },
    }))
  })

const isSameSlot = (a: AddedCarrier, b: AddedCarrier): boolean =>
  a.plane === b.plane && a.name === b.name
const isSameCarrier = (a: AddedCarrier, b: AddedCarrier): boolean =>
  isSameSlot(a, b) && a.value === b.value
const isIn = (of: readonly AddedCarrier[], c: AddedCarrier): boolean =>
  of.some(o => isSameCarrier(o, c))

/** Every slot of `crossed` that `denied` lacks or fills with another value. */
export function addedCarriers(denied: RunEntry, crossed: RunEntry): readonly AddedCarrier[] {
  const base = [...headerSlots(denied), ...payloadSlots(denied).slots]
  return [...headerSlots(crossed), ...payloadSlots(crossed).slots].filter(c => !isIn(base, c))
}

/** Each non-transport header value, or cookie pair value, the probe sends and the control does not. */
export const addedHeaderValues = (control: RunEntry, probe: RunEntry): readonly string[] =>
  addedCarriers(control, probe).flatMap(({ plane, value }) =>
    plane === 'cookie' || (plane === 'header' && value !== '') ? [value] : [],
  )

const isSameAddition = (a: readonly AddedCarrier[], b: readonly AddedCarrier[]): boolean =>
  a.every(c => isIn(b, c)) && b.every(c => isIn(a, c))

/** The request fills each added slot with the added value and no other (`false` when it has no whole reading). */
function carriesExactAdded(e: RunEntry, added: readonly AddedCarrier[]): boolean {
  const { slots, whole } = payloadSlots(e)
  const sent = [...headerSlots(e), ...slots]
  return (
    whole &&
    added.every(c => isIn(sent, c)) &&
    sent.every(s => isIn(added, s) || !added.some(c => isSameSlot(c, s)))
  )
}

const isAnonymousHop = ({ step }: RunEntry): boolean =>
  step.actor.handle === null || isUnauthenticatedPersonaId(step.actor.handle)

/** An anonymous request with no header or cookie that may carry a credential or a bypass. */
const isBareAnonymous = (e: RunEntry): boolean => isAnonymousHop(e) && headerSlots(e).length === 0

/** One sealed arm in the entry shape the shared control-legitimacy and evidence-binding readers take. */
export interface ArmEntry extends RunEntry {
  readonly arm: CustodyArm
  readonly origin: string
  /** The sealed response body text (`''`: an empty answer; `null`: cut, or never kept). */
  readonly servedText: string | null
  readonly wireCredentialProvenance: WireCredentialProvenance | null
}

// ---- Unanswered hops: requests the host recorded no status of (a dropped dial, a timeout). ----

/**
 * Such a hop is no arm and proves nothing, but it was sent and the target may have acted on it: the guards read what it
 * sent, what came back and where it lies, only to reject.
 */
export interface UnansweredHop {
  /** Read as any other exchange outside the round; its step has no status, so no outcome is ever read off it. */
  readonly entry: ArmEntry
  /** Bytes of an answer came back, whole or not: nothing shows who may read them. */
  readonly hasResponseBytes: boolean
}

/** `keptAnswer`: the answer text the host kept outside the seal. An answer the seal cannot show whole had bytes. */
export const unansweredHopOf = (
  p: FactEvidenceProjection,
  entry: ArmEntry,
  keptAnswer: string,
): UnansweredHop => ({
  entry: { ...entry, step: { ...entry.step, status: null } },
  hasResponseBytes: keptAnswer !== '' || sealedBodyText(p.view, entry.arm.ref, 'response') !== '',
})

/** The hop reached the arm's origin, or nothing shows that it did not. */
export const mayShareOrigin = ({ entry }: UnansweredHop, arm: ArmEntry): boolean =>
  entry.origin === arm.origin || !normalizeExchangeOrigin({ origin: entry.origin })

/**
 * The target may carry the request out after the host gave up on it, so no recorded end bounds its effect. A decoded read,
 * and a socket dial that sent no frame, have none; a body the host cannot show whole decodes to no read.
 */
export const mayLandLate = (p: FactEvidenceProjection, { entry }: UnansweredHop): boolean => {
  const { method, transport } = entry.arm.fact
  const isDial = transport === 'ws' && (method === 'WS' || isBodilessReadMethod(method))
  return !isRead(p, entry) && !(isDial && entry.sentText === '')
}

export interface ContentRound {
  readonly p: FactEvidenceProjection
  readonly probe: ArmEntry
  readonly ledger: readonly ArmEntry[]
  /** Every other exchange of the run, sealed on the round's own host order (reject-only). */
  readonly prior: readonly ArmEntry[]
  /** Every hop of the run without a status, on the same host order (reject-only). */
  readonly unanswered: readonly UnansweredHop[]
  /** The host's canary ledger of the round (`[]`: no host mint is attested). */
  readonly canaries: readonly MintedCanaryInput[]
  /** The hop is on the probe's method, route and decoded operation. */
  readonly isSameOperation: (hop: RunEntry) => boolean
  /** The target refused the hop for want of authentication (`401` / `403`, or its anonymous login redirect). */
  readonly isDenied: (hop: RunEntry) => boolean
  /** Every header, cookie, query and body slot the probe adds to its denied control. */
  readonly added: readonly AddedCarrier[]
  /** Both hops are one operation on one origin. */
  readonly isOneRoute: (a: ArmEntry, b: ArmEntry) => boolean
  /** `crossed` only adds to `denied`, on no other attested universe, and no write between may have opened the operation. */
  readonly crossesGateOf: (denied: ArmEntry, crossed: ArmEntry) => boolean
}

export type ContentWitness = 'canary' | 'owner_read' | 'state_delta' | 'none'

// ---- Values: what a request sent, what an answer served. ----

/** Every value a write authors: {@link requestValues}, and the text parts the host recorded of a multipart body. */
const authoredValues = (hop: ArmEntry): readonly string[] => [
  ...requestValues(hop).values,
  ...(hostPartFields(hop.sentText ?? '') ?? []).map(part => part.value),
]

// @syntactic-regex: wire-grammar kernel entity-id alphabet (`value-provenance.ts` BASELINE_ID_RE)
const NON_ID_CHARS = /[^A-Za-z0-9_.:-]+/
// @syntactic-regex: rfc RFC 4648 characters outside both base64 alphabets
const NON_BASE64_CHARS = /[^A-Za-z0-9_+/-]+/
// @syntactic-regex: rfc RFC 3986 §2.1 a run of pct-encoded octets
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2})+/g
// @syntactic-regex: rfc RFC 8259 §7 a run of string escapes
const JSON_ESCAPES = /(?:\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))+/g

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
/** A letter that no ISO 8601 date or time spells (`T`, `W` and `Z` are its designators). */
const isNamingLetter = (ch: string): boolean =>
  ch.toLowerCase() !== ch.toUpperCase() && !'TWZ'.includes(ch.toUpperCase())

/**
 * The value names one thing: it holds an id-grade run with a digit and a letter. A word may be an enum any answer
 * repeats, and digits and separators alone may be a date, a clock reading, a version or an amount.
 */
const isNamingValue = (value: string): boolean =>
  value
    .split(NON_ID_CHARS)
    .some(r => isValidBaselineObjectId(r) && [...r].some(isDigit) && [...r].some(isNamingLetter))

/** A part of the value is long and mixed enough to name one object or key. */
export const carriesIdGradeRun = (value: string): boolean =>
  value.split(NON_ID_CHARS).some(isValidBaselineObjectId)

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
export function mayBeIssued(value: string): boolean {
  const isCode = (run: string): boolean =>
    run.length >= MIN_ISSUED_CODE_CHARS && [...run].some(isDigit)
  const segments = value.trim().startsWith('/') ? value.split('/') : [value]
  return segments.some(segment => {
    const runs = segment.split(NON_ID_CHARS).filter(run => !isIpv4(run))
    return isCode(runs.join('')) || runs.some(isValidBaselineObjectId)
  })
}

// ---- Reject-only: a value or code of the probe that an earlier request already sent. ----

// @syntactic-regex: rfc RFC 8259 runs of characters no number holds
const NON_NUMERAL_CHARS = /[^0-9eE.+-]+/
// @syntactic-regex: rfc RFC 9110 §5.6.3 whitespace between a scheme and its credential
const HEADER_WHITESPACE = /[ \t]+/
// @syntactic-regex: rfc RFC 2046 §5.1.1 the line breaks around the content of a multipart part
const LINE_BREAK = /\r?\n/

/** An id-grade value of the probe's query or body occurs in the request, whichever plane or path carries it. */
export function resendsValue(e: RunEntry, added: readonly string[]): boolean {
  // The raw text too: a repeated-key or lossy body has no leaves, and an embedded document is one opaque leaf.
  const raw = `${e.step.pathAndQuery ?? ''}\n${e.sentText ?? ''}\n${e.carrierText ?? ''}`
  const seen = new Set(
    [...requestValues(e).values, ...raw.split(NON_NUMERAL_CHARS)].flatMap(leafReadings),
  )
  return added.some(v => seen.has(v) || raw.includes(v))
}

/** A header value whole, and each token of it (`Bearer <code>`). */
const headerReadings = (value: string): readonly string[] => [
  value,
  ...value.split(HEADER_WHITESPACE),
]

/** Every added value, and every token of an added header, that {@link mayBeIssued}. */
export const issuedCodes = (
  payload: readonly string[],
  headers: readonly string[],
): readonly string[] =>
  [...new Set([...payload, ...headers.flatMap(headerReadings)])].filter(mayBeIssued)

/**
 * An earlier request sent one of the codes as a whole value of its write body or of a header or cookie. A path, a query
 * and a longer value that contains the code are never searched: a forged `x-user-id` names a user whose number stands
 * there. The probe's own caller filling the same header on a read, or on the same request, only tried the bypass before.
 * `body`: the text the host recorded of the request body.
 */
function resendsCode(
  { p, probe }: ContentRound,
  e: ArmEntry,
  codes: readonly string[],
  body: string,
): boolean {
  const isSameCaller =
    e.arm.fact.canonicalActor === probe.arm.fact.canonicalActor ||
    (isAnonymousHop(e) && isAnonymousHop(probe))
  const isEarlierTry = isSameCaller && (isRead(p, e) || isReplay(probe, e))
  const tried = isEarlierTry ? headerSlots(probe) : []
  const headers = headerSlots(e).filter(slot => !isIn(tried, slot))
  const sent = new Set(headers.flatMap(slot => headerReadings(slot.value)))
  if (codes.some(code => sent.has(code))) return true
  if (isRead(p, e) || isReplay(probe, e)) return false
  const { values, whole } = requestValues({
    ...e,
    sentText: body,
    step: { ...e.step, pathAndQuery: '' },
  })
  const parts = (hostPartFields(body) ?? []).map(part => part.value)
  const written = new Set([...values, ...parts, ...body.split(LINE_BREAK)].flatMap(leafReadings))
  // A body without one whole reading (a repeated key) shows no list of its values, only where one stands in the text.
  return codes.some(code => written.has(code) || (!whole && standsIn(body, code)))
}

/**
 * The exchange that already sent one of the codes ({@link resendsCode}): on the probe's origin, neither denied nor provably
 * after the probe. A hop without a status was sent all the same. `keptRequests`: the body text the seal does not show.
 */
export function codeSource(
  round: ContentRound,
  codes: readonly string[],
  keptRequests: ReadonlyMap<string, string>,
): ArmEntry | undefined {
  const { p, probe, ledger, prior, unanswered, isDenied } = round
  const answered = [...prior, ...ledger].filter(e => e.origin === probe.origin && !isDenied(e))
  const unread = unanswered.filter(u => mayShareOrigin(u, probe)).map(u => u.entry)
  return [...answered, ...unread].find(
    e =>
      e.exchangeId !== probe.exchangeId &&
      !isBefore(p, probe, e) &&
      resendsCode(round, e, codes, e.sentText ?? keptRequests.get(e.exchangeId) ?? ''),
  )
}

/** The one whole reading the host holds of an answer: its JSON wire, else its uncut text (`null`: none). */
function servedReading({ servedText, step }: ArmEntry): ServedReading | null {
  if (servedText === null || carriesBrokerCutMark(step.responseHeaders)) return null
  const wire = parseWireJsonText(servedText)
  if (wire.kind === 'unique') return { kind: 'json', values: spelledLeaves(wire).values }
  return wire.kind === 'invalid_or_truncated' && wire.reason === 'malformed'
    ? { kind: 'text', text: servedText }
    : null
}

type ServedReading =
  | { readonly kind: 'json'; readonly values: ReadonlySet<string> }
  | { readonly kind: 'text'; readonly text: string }

const isIdChar = (ch: string | undefined): boolean => ch !== undefined && !NON_ID_CHARS.test(ch)

/** `value` stands verbatim in the text, and no id character touches either end (`x-12a34` is not in `x-12a3456`). */
function standsIn(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!isIdChar(text[at - 1]) && !isIdChar(text[at + value.length])) return true
  return false
}

/** The answer serves the (non-empty) value: an exact JSON leaf (one read before a walk ceiling counts), or text. */
function servesValue(reading: ServedReading, value: string): boolean {
  switch (reading.kind) {
    case 'json':
      return reading.values.has(value)
    case 'text':
      return standsIn(reading.text, value)
    default:
      return assertNever(reading)
  }
}

/** Every well-formed percent escape decoded once; a stray `%` stays as written. */
const percentUnescaped = (text: string): string =>
  text.replace(PERCENT_RUN, run => Buffer.from(run.replaceAll('%', ''), 'hex').toString('utf8'))

/** {@link percentUnescaped}, however often the escapes were nested. */
function percentDecoded(text: string): string {
  const next = percentUnescaped(text)
  return next === text ? text : percentDecoded(next)
}

/** Whether the request carries `value`: raw, decoded, or inside a base64 run (a claim of a token the caller wrote). */
function sends(hop: RunEntry, value: string): boolean {
  const { pathAndQuery, requestHeaders } = hop.step
  const headers = Object.values(requestHeaders ?? {})
  const raw = [pathAndQuery ?? '', ...headers, hop.sentText ?? '', hop.carrierText ?? '']
  const texts = [...raw, ...raw.map(percentDecoded), ...requestValues(hop).values]
  const wrapped = texts
    .flatMap(t => t.split(NON_BASE64_CHARS))
    .map(run => Buffer.from(run, 'base64').toString('utf8'))
  return [...texts, ...wrapped].some(t => holds(t, value))
}

const holds = (text: string, value: string): boolean =>
  text.toLowerCase().includes(value.toLowerCase())

/** The characters a run of JSON escapes spells; a run without one lossless reading stays as written. */
const jsonUnescaped = (run: string): string => {
  const read = creditReading(parseWireJsonText(`"${run}"`))?.value
  return typeof read === 'string' ? read : run
}

/**
 * The escape layers an answer may wrap a value in, each undone in one pass. The script layer respells the two escapes a
 * script string has and JSON lacks (`\'`, and `\x22` as `\u0022`), which the JSON layer then reads.
 */
const UNWRAP_LAYER: readonly ((text: string) => string)[] = [
  text => text.replace(JSON_ESCAPES, jsonUnescaped),
  decodeHtmlWireCharRefs,
  text => text.replaceAll('""', '"'),
  percentUnescaped,
  text => text.replaceAll("\\'", "'").replaceAll('\\x', '\\u00'),
]

/** `+` read as the space a form-encoded link spells with it, on both sides of a comparison that only rejects. */
const plusAsSpace = (text: string): string => text.replaceAll('+', ' ')

/**
 * Whether an answer shows `value` in any spelling: raw, or under JSON and script escapes, HTML references, CSV quotes
 * and the percent escapes of a link, nested in any order (rendered HTML inside a JSON string). Each reading is searched,
 * not only the last: the value may itself hold an escape. Every caller rejects on `true`, so an answer nested past the
 * registered depth ceiling counts as showing it; the deepest reading is opened first, so a body of nothing but nested
 * escapes meets that ceiling at once.
 */
function shows(text: string, value: string): boolean {
  const sought = plusAsSpace(value)
  const seen = new Set([text])
  const open = [{ text, depth: 0 }]
  for (let next = open.pop(); next !== undefined; next = open.pop()) {
    if (next.depth > KERNEL_JSON_WALK_MAX_DEPTH || holds(plusAsSpace(next.text), sought))
      return true
    for (const unwrap of UNWRAP_LAYER) {
      const inner = unwrap(next.text)
      if (seen.has(inner)) continue
      seen.add(inner)
      open.push({ text: inner, depth: next.depth + 1 })
    }
  }
  return false
}

// ---- Order, outcome and identity of a hop. ----

const FIRST = need({ kind: 'before', a: 'first', b: 'then' }, 'not_before')
const isBefore = (p: FactEvidenceProjection, first: ArmEntry, then: ArmEntry): boolean =>
  evaluateObligationTree(FIRST, p.view, {
    arms: { first: first.exchangeId, then: then.exchangeId },
    groups: {},
  }).ok

const isServed = (hop: RunEntry): boolean => outcomeIsOk(foldTranscriptEntryOutcome(hop))
const isAccepted = (hop: RunEntry): boolean => {
  const o = foldTranscriptEntryOutcome(hop)
  return outcomeIsOk(o) || (outcomeIsRedirect(o) && !outcomeIsAuthDenial(o))
}

const isRead = (p: FactEvidenceProjection, { arm }: ArmEntry): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}
/** A decoded write; the seal decodes no operation of a recorded multipart form, which a state-changing method sends. */
export const isWrite = (p: FactEvidenceProjection, { arm, step, sentText }: ArmEntry): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  if (op.ok) return !op.value.isReadOperation
  return isStateChangingMethod(step.method) && hostPartFields(sentText ?? '') !== null
}

/** The authenticated persona of a hop (`null`: anonymous, or a derived `cap:` credential). */
function personaOf({ arm: { fact } }: ArmEntry): string | null {
  return fact.actorPersona?.startsWith('cap:') ? null : fact.canonicalActor
}

// ---- The three witnesses. ----

/** `e` repeats the request of `of`: method, target, body and decoded operation (its headers are not compared). */
export const isReplay = (of: RunEntry, e: RunEntry): boolean =>
  e.step.method.toUpperCase() === of.step.method.toUpperCase() &&
  e.step.pathAndQuery === of.step.pathAndQuery &&
  e.sentText === of.sentText &&
  bindEvidence([entryOperationRequirement(of, e)]).bound

/** One persona's read again, under the same non-credential headers: a tenant selector there names another object. */
const isSameRead = (p: FactEvidenceProjection, a: ArmEntry, b: ArmEntry): boolean =>
  personaOf(a) === personaOf(b) &&
  isReplay(a, b) &&
  !('kind' in p.view.bind(a.arm.ref, b.arm.ref, ['origin', 'requestPlane'], { baseline: null }))

/**
 * The hop's route is gated, and the hop crossed that gate as the probe did: a bare anonymous request was denied there, the
 * hop adds to it exactly what the probe adds to its control, and no bare anonymous request was ever served there.
 */
function isGatedSibling(round: ContentRound, e: ArmEntry): boolean {
  const { ledger, prior, added, isDenied, isOneRoute, crossesGateOf } = round
  const bare = [...ledger, ...prior].filter(d => isBareAnonymous(d) && isOneRoute(d, e))
  return (
    !bare.some(d => outcomeIsOk(foldStatus(d.step.status)) && !carriesExactAdded(d, added)) &&
    bare.some(d => isDenied(d) && isSameAddition(addedCarriers(d, e), added) && crossesGateOf(d, e))
  )
}

/**
 * The hop is the bypass again: on the probe's operation, or with every added value in its own slot on a sibling object
 * (an earlier round of the same proof seeds a new one) or on another gated route (a list before its detail). Its answer
 * shows what the bypass reaches, not what is public. A bare anonymous read of the probe's own operation is refused before
 * any witness is asked, by the adapter's publicness guard.
 */
function isBypassAgain(round: ContentRound, e: ArmEntry): boolean {
  if (round.isSameOperation(e)) return true
  if (round.added.length === 0 || !carriesExactAdded(e, round.added)) return false
  // The decoded operation folds object ids (`GET /notes/:id`).
  return bindEvidence([entryOperationRequirement(round.probe, e)]).bound || isGatedSibling(round, e)
}

const isShownTo = (round: ContentRound, e: ArmEntry): boolean =>
  round.isDenied(e) || (isAnonymousHop(e) && !isBypassAgain(round, e))

/** The value is no secret of its owner's: the probe's side sent it, or a denied or anonymous answer shows it. */
function isKnownOutside(round: ContentRound, value: string): boolean {
  const { probe, ledger, prior, unanswered } = round
  const actor = probe.arm.fact.canonicalActor
  const isOutsider = (e: RunEntry): boolean =>
    isAnonymousHop(e) || (actor !== null && e.step.actor.handle === actor)
  if ([probe, ...ledger, ...prior].some(e => isOutsider(e) && sends(e, value))) return true
  // A body the host cannot show whole may have sent it too.
  const maySend = ({ entry }: UnansweredHop): boolean =>
    entry.sentText === null || sends(entry, value)
  if (unanswered.some(u => isOutsider(u.entry) && maySend(u))) return true
  const shown = (e: ArmEntry, served: string): boolean =>
    isShownTo(round, e) && shows(served, value)
  return (
    ledger.some(e => e.exchangeId !== probe.exchangeId && shown(e, e.servedText ?? '')) ||
    prior.some(e => shown(e, e.step.body ?? ''))
  )
}

/** `e` may show a value to outsiders and the seal cannot read it whole, so it proves no value absent from it. */
const mayShowUnread = (round: ContentRound, e: ArmEntry): boolean =>
  e.origin === round.probe.origin && e.servedText === null && isShownTo(round, e)

/** The hop rides an authenticated persona other than the probe's own. */
const isThirdParty = ({ probe }: ContentRound, hop: ArmEntry): boolean => {
  const persona = personaOf(hop)
  return persona !== null && persona !== probe.arm.fact.canonicalActor
}

function servesCanary(round: ContentRound): boolean {
  const { p, probe, ledger, prior, canaries } = round
  return canaries.some(({ value, mintExchangeId }) => {
    const plant = ledger.find(e => e.exchangeId === mintExchangeId)
    return (
      plant !== undefined &&
      carriesIdGradeRun(value) &&
      (probe.servedText ?? '').includes(value) &&
      isThirdParty(round, plant) &&
      isAccepted(plant) &&
      isBefore(p, plant, probe) &&
      !isKnownOutside(round, value) &&
      // Its absence is part of the proof: an unread answer shows none, unless it came before the host drew the mint.
      [...ledger, ...prior].every(e => !mayShowUnread(round, e) || isBefore(p, e, plant))
    )
  })
}

function servesOwnerValue(round: ContentRound): boolean {
  const { p, probe, ledger, prior, isSameOperation } = round
  const served = servedReading(probe)
  if (served === null) return false
  // The host drew no value here, so it may have been public before its owner wrote it: no unread page is exempt.
  if ([...ledger, ...prior].some(e => mayShowUnread(round, e))) return false
  return ledger.some(read => {
    if (read.exchangeId === probe.exchangeId || !isThirdParty(round, read)) return false
    if (!isServed(read) || !isSameOperation(read)) return false
    const own = servedReading(read)
    if (own === null) return false
    const seeds = ledger.filter(
      e =>
        personaOf(e) === personaOf(read) &&
        isWrite(p, e) &&
        isAccepted(e) &&
        isBefore(p, e, read) &&
        isBefore(p, e, probe),
    )
    const authored = new Set(seeds.flatMap(authoredValues))
    return [...authored].some(
      v =>
        isNamingValue(v) &&
        servesValue(own, v) &&
        servesValue(served, v) &&
        !isKnownOutside(round, v),
    )
  })
}

function changesState(round: ContentRound): boolean {
  const { p, probe, ledger, prior, unanswered } = round
  if (!isWrite(p, probe)) return false
  const written = [...new Set(authoredValues(probe))].filter(isNamingValue)
  if (written.length === 0) return false
  const reads = ledger.filter(e => personaOf(e) !== null && isRead(p, e) && isServed(e))
  const sentElsewhere = (e: RunEntry, v: string): boolean => !round.isDenied(e) && sends(e, v)
  return reads
    .filter(after => isBefore(p, probe, after))
    .some(after => {
      const shown = servedReading(after)
      if (shown === null) return false
      // A hop without a status may land after the read before the probe, however early it was sent.
      const pending = unanswered.filter(u => !isBefore(p, after, u.entry))
      if (pending.some(u => u.entry.sentText === null)) return false
      const landed = written.filter(
        v =>
          servesValue(shown, v) &&
          !prior.some(e => sentElsewhere(e, v)) &&
          !pending.some(u => sends(u.entry, v)),
      )
      return reads.some(
        before =>
          isBefore(p, before, probe) &&
          isSameRead(p, before, after) &&
          servedReading(before) !== null &&
          landed.some(
            v =>
              !shows(before.servedText ?? v, v) &&
              ledger.every(
                e =>
                  e.exchangeId === probe.exchangeId ||
                  (e.exchangeId !== before.exchangeId && isBefore(p, e, before)) ||
                  (e.exchangeId !== after.exchangeId && isBefore(p, after, e)) ||
                  !sentElsewhere(e, v),
              ),
          ),
      )
    })
}

/** The write witness alone: it rests on a readback, so it stands whatever the probe's own body says. */
export const stateDeltaWitness = (round: ContentRound): ContentWitness =>
  changesState(round) ? 'state_delta' : 'none'

/** What the probe's whole served body discloses. */
export const servedContentWitness = (round: ContentRound): ContentWitness =>
  servesCanary(round) ? 'canary' : servesOwnerValue(round) ? 'owner_read' : 'none'

function assertNever(x: never): never {
  throw new TypeError(`unknown served reading ${JSON.stringify(x)}`)
}
