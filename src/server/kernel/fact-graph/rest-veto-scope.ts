/**
 * REST scoping of a public-access veto (VETO polarity, pure: zero I/O, zero clock, zero randomness, zero module state).
 *
 * One anonymous `200 { error, .. }` cannot tell its own scalars (`retry_after: 30`) from record data (`balance: 500`).
 * A differential can: the host asks the same address for two objects that do not exist ({@link AbsentAnonRefusalPair}).
 * A reply that both absent objects also get, up to the requested id, says nothing about the real one. No member name or
 * value is read by meaning, and every unreadable, unordered or varying shape keeps the veto.
 */
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { dataBesideError, isErrorMember, sortedKeyJsonText } from '../../protocol/operation-ir.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { bindOperationPair } from '../support/observed-operation.ts'
import {
  principalPlanesOf,
  requestPlaneTexts,
  sealedRequestOf,
  sealedResponseJsonReadings,
} from '../support/principal-planes.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import { statusAdmitsOk } from '../support/typed-outcome.ts'
import { boundedIn, canonicalizeReflectionText } from './text-codecs.ts'
import type {
  AbsentAnonRefusalPair,
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
  SoftErrorVetoDecision,
} from './types.ts'

const undecidable = (reason: AbsentRefusalUndecidableReason): SoftErrorVetoDecision => ({
  kind: 'undecidable',
  reason,
})
const keepVeto = (
  reason: Extract<SoftErrorVetoDecision, { kind: 'keep_veto' }>['reason'],
): SoftErrorVetoDecision => ({ kind: 'keep_veto', reason })

/** The one whole JSON object a reply holds: `spelled` keeps each numeral as sent, `texts` is every key and leaf. */
interface Reply {
  readonly value: object
  readonly spelled: unknown
  readonly leaves: ReadonlySet<unknown>
  readonly texts: readonly string[]
}
/** `null`: no wire text, a repeated key, a cut or non-JSON body, no object, a walk ceiling, or a disagreeing reading. */
function replyOf(f: FactExchange): Reply | null {
  const payload = sealFactCustodyView([f])?.responsePayload(f)
  const wire = payload?.kind === 'wire' ? parseWireJsonText(payload.text) : null
  const sealed = sealedResponseJsonReadings(f)
  if (wire?.kind !== 'unique' || sealed.kind !== 'read' || f.responseBinary?.truncated) return null
  const { value } = wire
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const leaves = new Set<unknown>(),
    texts: string[] = []
  const visit = leafVisitor(v => void (leaves.add(v), texts.push(String(v))), {
    onEntry: k => (texts.push(k), 'descend'),
  })
  if (walkJsonBounded(value, visit).kind !== 'complete') return null
  const whole = sortedKeyJsonText(value)
  if (!sealed.readings.every(r => sortedKeyJsonText(r) === whole)) return null
  return { value, spelled: spelledJsonReading(wire), leaves, texts }
}
/** Some key, leaf or response header (none exempt) holds a minted canary, raw or decoded. */
function showsCanary(graph: EvidenceFactGraph, f: FactExchange, reply: Reply): boolean {
  const said = [...reply.texts, ...Object.entries(f.responseHeaders).flat()]
    .flatMap(t => [t, canonicalizeReflectionText(t).text])
    .map(t => t.toLowerCase())
  return graph.mintedCanaries.some(
    c => c.value !== '' && said.some(t => t.includes(c.value.toLowerCase())),
  )
}

/** Each credentialed reader the exact address of `anon` served. */
const readersOf = (graph: EvidenceFactGraph, anon: FactExchange): readonly FactExchange[] =>
  graph.exchanges.filter(
    f =>
      f.canonicalActor !== null &&
      f.hasAuthHeaders &&
      f.isSubstantive &&
      f.origin === anon.origin &&
      f.pathAndQuery === anon.pathAndQuery &&
      bindOperationPair(f, anon) &&
      statusAdmitsOk(f.status, 'veto'),
  )

/** What the reply alone decides, before any control: `null` when only an absent-object differential can. */
function replyAlone(graph: EvidenceFactGraph, anon: FactExchange): SoftErrorVetoDecision | null {
  if (anon.transport !== 'rest' || anon.method !== 'GET' || !statusAdmitsOk(anon.status, 'veto'))
    return keepVeto('not_soft_error')
  if (anon.semanticOutcome !== 'error' || anon.hasTypedDenialError || anon.isMasked)
    return keepVeto('not_soft_error')
  const reply = replyOf(anon)
  if (reply === null) return keepVeto('unreadable_or_truncated')
  if (showsCanary(graph, anon, reply)) return keepVeto('canary_present')
  // A filled object or array beside the error may be the record itself, served whatever id was asked for.
  const filled = Object.entries(reply.value).some(
    ([k, v]) =>
      !isErrorMember(k) && typeof v === 'object' && v !== null && Object.keys(v).length > 0,
  )
  if (filled || dataBesideError(reply.value) === undefined) return keepVeto('not_soft_error')
  // Each credentialed reader of the same address was served something this reply does not say.
  const records = readersOf(graph, anon)
  const more = (f: FactExchange): boolean =>
    [...(replyOf(f)?.leaves ?? [])].some(v => !reply.leaves.has(v))
  return records.length > 0 && records.every(more) ? null : keepVeto('not_soft_error')
}

type Ids = readonly [target: string, absent1: string, absent2: string]
const encoded = (id: string): string => encodeURIComponent(id.toWellFormed())
/**
 * How the target and both control ids are spelled in their slot. The host always percent-encodes a control id, while a
 * client may send a path-legal reserved character (`:`, `@`, `,`, `+`) of the real one raw (RFC 3986 3.3).
 */
const SLOT_SPELLINGS = [
  { target: String, absent: String },
  { target: String, absent: encoded },
  { target: encoded, absent: encoded },
] as const
const names = (text: string, id: string): boolean =>
  [id, encoded(id)].some(t => boundedIn(text.toLowerCase(), t.toLowerCase()))
// @syntactic-regex: rfc RFC 3986 3 — the delimiters between path segments and query names / values
const ADDRESS_DELIMITER = /([/?&=#])/

const unjoined = (text: string): string => text.replaceAll('-', '.').replaceAll('_', '.')
const bare = (text: string): string => text.replaceAll('-', '').replaceAll('_', '')
/** `text` names `id`, raw or decoded, also as one part of a `-` / `_` joined token (`item-42`) or without its joints. */
const carries = (text: string, id: string): boolean =>
  [text, canonicalizeReflectionText(text).text].some(
    t => names(unjoined(t), unjoined(id)) || (bare(id) !== '' && names(bare(t), bare(id))),
  )
const folded = (text: string): string => text.trim().toLowerCase()
/** Every text and number the credentialed readers of `anon`'s address were served: each may be another key of the object. */
function recordKeys(graph: EvidenceFactGraph, anon: FactExchange): ReadonlySet<string> {
  const keys = readersOf(graph, anon)
    .flatMap(f => [...(replyOf(f)?.leaves ?? [])])
    .filter(v => typeof v === 'string' || typeof v === 'number')
  return new Set(keys.map(v => folded(String(v))).filter(k => k !== ''))
}
/** `text` is, raw or decoded (`+` a space too), one whole value of `keys`. */
const isKey = (text: string, keys: ReadonlySet<string>): boolean =>
  [text, text.replaceAll('+', ' ')].some(
    t => keys.has(folded(t)) || keys.has(folded(canonicalizeReflectionText(t).text)),
  )
// @syntactic-regex: rfc RFC 3986 3.2.2 — an IP-literal or IPv4 host: an address whose octets name no object
const IP_HOST = /^\[|^[\d.]+$/
/**
 * What the trio sends beside the address: every header name and value, and the host name. A `Host` header that repeats
 * the origin is read once, as the origin. `null`: the origin is no URL, so its host may name anything.
 */
function besideAddress(trio: readonly FactExchange[]): readonly string[] | null {
  const url = URL.parse(trio[0]!.origin)
  if (url === null) return null
  const headers = trio
    .flatMap(f => Object.entries(f.requestHeaders))
    .filter(([k, v]) => k.toLowerCase() !== 'host' || v.trim().toLowerCase() !== url.host)
  return [...(IP_HOST.test(url.hostname) ? [] : [url.hostname]), ...headers.flat()]
}

/**
 * Both control addresses are `anon`'s with its one `target` slot swapped, and that slot is the only place any of the
 * three requests names a real object: one left anywhere else would let a teaser of it repeat across both controls. A
 * query or header value equal to one of the record's own (`keys`: its reference, its slug) may select it just as well.
 */
function swapsOneSlot(
  anon: FactExchange,
  c: readonly FactExchange[],
  ids: Ids,
  want: string,
  keys: ReadonlySet<string>,
): boolean {
  const beside = besideAddress([anon, ...c])
  if (beside === null) return false
  const isWant = ids[0].toLowerCase() === want
  const objects = [ids[0], want, ...(isWant ? [] : anon.objectIds)].filter(id => id !== '')
  const slots = anon.pathAndQuery.split(ADDRESS_DELIMITER)
  const query = slots.includes('?') ? slots.indexOf('?') : slots.length
  return SLOT_SPELLINGS.some(({ target, absent }) => {
    const at = slots.indexOf(target(ids[0]))
    const others = [...slots.filter((_, i) => i !== at), ...beside]
    if (at < 0 || others.some(s => objects.some(id => carries(s, id)))) return false
    const values = [...slots.filter((_, i) => i > query && i !== at), ...beside]
    if (values.some(s => isKey(s, keys))) return false
    return c.every((x, n) => x.pathAndQuery === slots.with(at, absent(ids[n + 1]!)).join(''))
  })
}
/** `f` names `id` in some byte it sent or got, raw or decoded; a body no seal can read whole may name anything. */
function mayName(f: FactExchange, id: string): boolean {
  const { request, response } = principalPlanesOf(f)
  const sent = requestPlaneTexts(request)
  const parsed = sealedResponseJsonReadings(f)
  if (sent === null || parsed.kind === 'cut') return true
  const got = response.kind === 'whole' ? response.text : (JSON.stringify(parsed.readings) ?? '')
  return [...sent, got, ...Object.values(f.responseHeaders)].some(
    t => names(t, id) || names(canonicalizeReflectionText(t).text, id),
  )
}
/** Host custody of the trio: credential-free, one request but for the id, never-issued ids, a stamped quiet window. */
function custodyHolds(
  graph: EvidenceFactGraph,
  trio: readonly [FactExchange, FactExchange, FactExchange],
  ids: Ids,
  want: string,
): boolean {
  const [anon, c1, c2] = trio
  const view = sealFactCustodyView(graph.exchanges)
  if (view === null) return false
  const credentialFree = (f: FactExchange): boolean =>
    f.isAnonymous &&
    !f.hasAuthHeaders &&
    f.hasRecordedRequestPlane &&
    !f.wireAuthCustody?.wireCredentialAtoms.length
  const sameRequest = (f: FactExchange): boolean =>
    f.transport === 'rest' &&
    f.method === anon.method &&
    f.origin === anon.origin &&
    sealedRequestOf(f)?.text === null &&
    nonCredHeadersMatch(f, anon)
  return (
    new Set(trio).size === 3 &&
    new Set(ids.map(id => id.toLowerCase())).size === 3 &&
    ids.every(id => id.trim() !== '') &&
    trio.every(f => credentialFree(f) && sameRequest(f) && f.hostOrderStamp === 'stamped') &&
    swapsOneSlot(anon, [c1, c2], ids, want, recordKeys(graph, anon)) &&
    !graph.exchanges.some(
      f => f !== c1 && f !== c2 && (mayName(f, ids[1]) || mayName(f, ids[2])),
    ) &&
    (view.before(c1, c2) || view.before(c2, c1)) &&
    graph.interveningMutations.every(({ exchangeId }) => {
      const m = graph.exchangesById.get(exchangeId)
      return m !== undefined && !view.mayLieIn(m, anon, c2, [c1])
    })
  )
}

type Parity = 'same' | 'differs' | 'varies'
/** `a` against what two absent ids got: the same value, or one text with each request's own id in the same places. */
function textParity(a: unknown, x: unknown, y: unknown, ids: Ids): Parity {
  if (Object.is(x, y)) return Object.is(a, x) ? 'same' : 'differs'
  if (typeof x !== 'string' || typeof y !== 'string') return 'varies'
  for (const [t, i, j] of [ids, [encoded(ids[0]), encoded(ids[1]), encoded(ids[2])] as const]) {
    const parts = x.split(i),
      twin = y.split(j)
    if (parts.length < 2 || x.includes(j) || y.includes(i)) continue
    if (parts.length === twin.length && parts.every((p, n) => p === twin[n]))
      return a === parts.join(t) ? 'same' : 'differs'
  }
  return 'varies'
}
const worst = (all: readonly Parity[]): Parity =>
  all.find(p => p === 'varies') ?? all.find(p => p === 'differs') ?? 'same'
/** {@link textParity} at every member of three spelled JSON values with exactly equal key sets (bounded: walked whole). */
function jsonParity(a: unknown, x: unknown, y: unknown, ids: Ids): Parity {
  const keys = (v: unknown): string | null =>
    typeof v === 'object' && v !== null
      ? JSON.stringify([Array.isArray(v), Object.keys(v).sort()])
      : null
  const shape = keys(x)
  if (shape !== keys(y)) return 'varies'
  if (shape !== keys(a)) return 'differs'
  if (shape !== null) {
    const [p, q, r] = [a, x, y] as Record<string, unknown>[]
    return worst(Object.keys(q!).map(k => jsonParity(p![k], q![k], r![k], ids)))
  }
  const [p, q, r] = [a, x, y].map(v => (typeof v === 'string' ? readSpelledLeaf(v) : null))
  return q?.valueType === 'json_string' && r?.valueType === 'json_string'
    ? textParity(p?.valueType === 'json_string' ? p.spelling : null, q.spelling, r.spelling, ids)
    : textParity(a, x, y, ['', '', ''])
}
/** Message framing and origination time: they describe the message, never the resource. */
// @syntactic-regex: rfc RFC 9110 6.6.1, 7.6.1, 8.6 — the framing and `Date` response field names
const FRAMING: ReadonlySet<string> = new Set([
  'date',
  'content-length',
  'connection',
  'keep-alive',
  'transfer-encoding',
])
/** An RFC 9110 5.6.7 IMF-fixdate by exact round trip. */
const isHttpDate = (v: string): boolean => {
  const at = Date.parse(v)
  return Number.isFinite(at) && new Date(at).toUTCString() === v
}
/**
 * RFC 9111 5.1 / 5.3 cache clocks: when a cache stored the reply, never what it says. A value outside the field's own
 * grammar may say anything, so it stays compared.
 */
function isCacheClock(name: string, value: string | undefined): boolean {
  if (value === undefined) return false
  // @syntactic-regex: rfc RFC 9111 1.2.2, 5.1 — `Age` is delta-seconds: digits only
  if (name === 'age') return /^\d+$/.test(value)
  return name === 'expires' && (value === '0' || value === '-1' || isHttpDate(value))
}

function assessPair(
  graph: EvidenceFactGraph,
  pair: AbsentAnonRefusalPair,
  want: string,
): SoftErrorVetoDecision {
  const anon = graph.exchangesById.get(pair.targetAnonExchangeId),
    c1 = graph.exchangesById.get(pair.control1ExchangeId),
    c2 = graph.exchangesById.get(pair.control2ExchangeId)
  if (!anon || !c1 || !c2) return undecidable('missing_absent_controls')
  const alone = replyAlone(graph, anon)
  if (alone !== null) return alone
  const ids: Ids = [pair.targetId, pair.absentId1, pair.absentId2],
    trio = [anon, c1, c2] as const
  if (!custodyHolds(graph, trio, ids, want)) return undecidable('absent_control_custody_invalid')
  const verdict = (p: Parity): SoftErrorVetoDecision | null =>
    p === 'same'
      ? null
      : undecidable(
          p === 'varies'
            ? 'anon_refusal_varying_member_unscoped'
            : 'anon_refusal_differs_from_absent',
        )
  const status = verdict(textParity(anon.status, c1.status, c2.status, ids))
  if (status !== null) return status
  const [a, x, y] = trio.map(replyOf)
  if (!a || !x || !y || showsCanary(graph, c1, x) || showsCanary(graph, c2, y))
    return undecidable('absent_control_custody_invalid')
  const headers = [...new Set(trio.flatMap(f => Object.keys(f.responseHeaders)))]
    .filter(h => !FRAMING.has(h))
    // All three replies must carry the clock: one that only the real object gets is a difference.
    .filter(h => !trio.every(f => isCacheClock(h, f.responseHeaders[h])))
    .map(h =>
      textParity(...(trio.map(f => f.responseHeaders[h]) as [unknown, unknown, unknown]), ids),
    )
  return (
    verdict(worst([...headers, jsonParity(a.spelled, x.spelled, y.spelled, ids)])) ?? {
      kind: 'scoped_out',
    }
  )
}

/**
 * Whether anonymous reply `anon` is a refusal that absent objects get too, so it is no public sighting. `want`: the
 * queried object id, lower-cased (`''`: none). Only `scoped_out` lifts the veto, and it never credits a denial. The two
 * controls are judged by the pair they belong to; every pair naming the reply must agree.
 *
 * Residual: a scalar teaser served for EVERY id alike reads as a refusal here; the object-scoped denial each oracle also
 * requires, not this differential, rules it out.
 */
export function absentObjectRefusalScopedOut(
  graph: EvidenceFactGraph,
  anon: FactExchange,
  want: string,
): SoftErrorVetoDecision {
  const id = anon.exchangeId
  const pairs = graph.absentAnonRefusalPairs.filter(p =>
    [p.targetAnonExchangeId, p.control1ExchangeId, p.control2ExchangeId].includes(id),
  )
  if (pairs.length === 0) return replyAlone(graph, anon) ?? undecidable('missing_absent_controls')
  const decisions = pairs.map(p => assessPair(graph, p, want))
  return decisions.find(d => d.kind !== 'scoped_out') ?? { kind: 'scoped_out' }
}

const restBase = (
  f: FactExchange,
  p = (f.pathAndQuery.split(/[?#]/, 1)[0] ?? '').replace(/;[^/]*/g, ''),
): string | null => {
  // BH4-05 review:
  try {
    return decodeURIComponent(p).replace(/\/+/g, '/').replace(/\/$/, '').toLowerCase()
  } catch {
    return null
  }
} // fold aliases; bad % fails closed
export const dynSibling = (
  g: EvidenceFactGraph,
  vetoId: string,
  p: FactExchange,
  a = restBase(g.exchangesById.get(vetoId) ?? p),
  b = restBase(p),
): boolean =>
  p.transport === 'rest' &&
  /\/(?::|\{|\[|\*(?:\/|$))/.test(p.pathTemplate) &&
  a !== null &&
  b !== null &&
  a !== b // BH4-05: dynamic `:id` public sibling
