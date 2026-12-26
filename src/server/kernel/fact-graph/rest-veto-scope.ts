/**
 * REST scoping of a public-access veto (VETO polarity, pure: zero I/O, zero clock, zero randomness, zero module state).
 *
 * recall-53d3ebc908: `servedBesideRefusal` reads any member beside an untyped error as served data, because one reply
 * alone cannot tell `{ error, retry_after: 30 }` from `{ error, balance: 500 }`. The graph can: a credentialed reader's
 * answer at the same address shows which members and values the record has. {@link softErrorVetoScopedOut} compares
 * the two and never reads a member name or value by meaning. Every unreadable or ambiguous shape keeps the veto.
 */
import { dataBesideError, ENVELOPE_SLOT_FOLD, isErrorMember } from '../../protocol/operation-ir.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { bindOperationPair } from '../support/observed-operation.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { statusAdmitsOk } from '../support/typed-outcome.ts'
import { boundedIn, canonicalizeReflectionText } from './text-codecs.ts'
import type { EvidenceFactGraph, FactExchange } from './types.ts'

type Scalar = string | number | boolean
interface Disclosure {
  readonly keys: ReadonlySet<string>
  readonly leaves: readonly Scalar[]
}
const foldKey = (k: string): string =>
  k.trim().toLowerCase().replaceAll('_', '').replaceAll('-', '')
const foldText = (v: Scalar): string => String(v).trim().toLowerCase()
const is2xx = (f: FactExchange): boolean => statusAdmitsOk(f.status, 'veto')

/** Every sealed JSON reading of the response, or `null` when any part of it is unreadable. */
function readingsOf(f: FactExchange): readonly unknown[] | null {
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind !== 'read' || sealed.readings.length === 0) return null
  return sealed.readings.some(r => r === undefined) ? null : sealed.readings
}

/** Every member name and scalar of the readings (`null`: a walk ceiling hid part of one). */
function disclosureOf(readings: readonly unknown[]): Disclosure | null {
  const keys = new Set<string>(),
    leaves: Scalar[] = []
  for (const root of readings) {
    const walk = walkJsonBounded(
      root,
      leafVisitor(v => void leaves.push(v), {
        onEntry: k => {
          keys.add(foldKey(k))
          return 'descend'
        },
      }),
    )
    if (walk.kind === 'budget_exhausted') return null
  }
  return { keys, leaves }
}

/**
 * The scalars one JSON object holds beside its own error member, outside the envelope grammar, when nothing but the
 * error member is structured (`null` otherwise). A list, a `data` record, or any filled object or array (`details`
 * included) may be the record itself, so it never qualifies.
 */
function scalarsBesideError(json: unknown): readonly (readonly [string, unknown])[] | null {
  const view = dataBesideError(json)
  if (typeof json !== 'object' || json === null || Array.isArray(json)) return null
  if (typeof view !== 'object' || view === null) return null
  const structured = Object.entries(json).some(
    ([k, v]) =>
      !isErrorMember(k) && typeof v === 'object' && v !== null && Object.keys(v).length > 0,
  )
  if (structured) return null
  // The data view drops boolean flags as record-free; one outside the envelope grammar may still name a record member.
  const flags = Object.entries(json).filter(
    ([k, v]) => typeof v === 'boolean' && !ENVELOPE_SLOT_FOLD.has(k.toLowerCase()),
  )
  return [...Object.entries(view), ...flags]
}

/**
 * A scalar beside the error a refusal may call its own: a number, a flag or a web reference (`https://..`, `/..`). Any
 * other text (a teaser, a formatted amount, a date) may render a record leaf in a way no comparison lists: veto kept.
 */
const ownScalar = (v: unknown): boolean =>
  typeof v !== 'string' || v.trim() === '' || REFERENCE.test(v.trim())
// @syntactic-regex: rfc RFC 3986 4.2 — an http(s) URL or an absolute-path reference, no whitespace
const REFERENCE = /^(?:https?:\/)?\/\S*$/i

// @syntactic-regex: wire-grammar Unicode general categories — a run of letters and digits
const WORD = /[\p{L}\p{N}]+/gu
// @syntactic-regex: wire-grammar Unicode general categories — combining marks
const MARKS = /\p{M}/gu
// @syntactic-regex: rfc ISO 8601 — a calendar date, or an instant with its zone
const ZONED = /^\d{4}-\d\d-\d\d(?:t[\d:.]+(?:z|[+-]\d\d:?\d\d))?$/
// @syntactic-regex: rfc JSON number grammar (RFC 8259 6) — all but the digits, then the insignificant zeros
const [NON_DIGIT, OUTER_ZEROS] = [/\D/g, /^0+|0+$/g]

/** Decoded text without case, accents or compatibility forms (`…` reads `...`). */
const plain = (v: Scalar): string =>
  canonicalizeReflectionText(String(v)).text.normalize('NFKD').replace(MARKS, '').toLowerCase()
const isNumeric = (w: string): boolean => Number.isFinite(Number(w))
/** The words of `text`, a numeric one by value (`09` reads `9`). */
const wordsOf = (text: string): readonly string[] =>
  (text.match(WORD) ?? []).map(w => (isNumeric(w) ? String(Number(w)) : w))
/** Significant digits: `1,234.50`, `1234.5` and `123450` all read `12345`; zero reads `0`, no digit at all `''`. */
function digitsOf(text: string): string {
  const digits = text.replace(NON_DIGIT, '')
  return digits === '' ? '' : digits.replace(OUTER_ZEROS, '') || '0'
}

/** A record leaf as {@link mayShow} compares it. */
interface Kept {
  readonly leaf: Scalar
  readonly words: ReadonlySet<string>
  /** {@link digitsOf} a leaf that is one amount (`''` otherwise). */
  readonly amount: string
  /** Epoch seconds of a zoned ISO instant or date (`NaN` otherwise). */
  readonly instant: number
}
function keptOf(leaf: Scalar): Kept {
  const text = plain(leaf).trim()
  const words = wordsOf(text)
  if (ZONED.test(text)) {
    const instant = Math.floor(Date.parse(text.toUpperCase()) / 1000)
    // `2026-03-09t10:..`: the day is a word of its own.
    return { leaf, words: new Set([...words, ...wordsOf(text.slice(0, 10))]), amount: '', instant }
  }
  const amount = words.every(isNumeric) ? digitsOf(text) : ''
  return { leaf, words: new Set(words), amount, instant: Number.NaN }
}
/** The digits `shown` hold record amount `kept`: all of it, cut short, or rounded. */
function showsAmount(shown: string, kept: string): boolean {
  if (shown === '' || kept === '') return false
  if (shown.includes(kept) || kept.startsWith(shown)) return true
  if (shown === '1' && kept.startsWith('9')) return true // `999.6` carries to `1000`
  // Half a unit of the last shown digit, a tie included whichever way its binary fraction leans.
  const unit = 10 ** -shown.length
  return Math.abs(Number(`0.${shown}`) - Number(`0.${kept}`)) <= unit / 2 + Number.EPSILON
}

/** The text of `v` that can name a record: a URL without its scheme, port and top host label. */
function namingText(v: Scalar): string {
  const raw = String(v).trim()
  if (!REFERENCE.test(raw) || !URL.canParse(raw)) return plain(raw)
  const u = new URL(raw)
  const labels = u.hostname.split('.')
  const host = labels.length > 1 ? labels.slice(0, -1) : labels
  return plain([...host, u.username, u.password, u.pathname, u.search, u.hash].join(' '))
}

/**
 * The anonymous value `v` may show a record leaf: equal, a part of it, text quoting it, or sharing a word, a word cut by
 * an ellipsis, the digits of an amount or an instant with it (a shortened, escaped, regrouped, rounded or re-dated leaf
 * keeps one). Words the request itself sent are an echo.
 */
function mayShow(v: Scalar, record: readonly Kept[], requested: string): boolean {
  if (typeof v === 'boolean') return false
  const a = foldText(v)
  if (a === '') return false
  const text = namingText(v)
  const echoed = new Set(typeof v === 'number' ? [] : wordsOf(requested))
  const words = wordsOf(text).filter(w => !echoed.has(w))
  const digits = digitsOf(typeof v === 'number' ? a : words.join(' '))
  const cuts = text
    .split('...')
    .slice(0, -1)
    .flatMap(t => wordsOf(t).slice(-1))
  return record.some(kept => {
    const b = foldText(kept.leaf)
    if (typeof kept.leaf === 'boolean' || b === '') return false
    if (a === b || (typeof v === 'number' && Number(b) === v)) return true
    if (words.some(w => kept.words.has(w)) || showsAmount(digits, kept.amount)) return true
    if (typeof v === 'number') return [v, Math.floor(v / 1000)].includes(kept.instant)
    if (b.includes(a) || (boundedIn(a, b) && !boundedIn(requested, b))) return true
    return cuts.some(c => [...kept.words].some(w => w.startsWith(c)))
  })
}

/**
 * Whether anonymous reply `anon` is a refusal carrying only its own scalars (a help or login link, a retry hint), so it
 * is no public sighting for `probe`. All must hold:
 *   a. `anon` is a REST `GET` `2xx` that decodes to an untyped `error`, and in every sealed reading only scalars sit
 *      beside the error member of one JSON object, none of them named as an object id (`isIdKey`) and
 *      each a number, a flag or a web reference ({@link ownScalar});
 *   b. no member name or value of the reply holds a minted canary;
 *   c. a credentialed caller was served a record at the exact same address (origin and target);
 *   d. no such member name occurs in, and no value anywhere in the reply (error member and prose included) may show a
 *      leaf of ({@link mayShow}), the probe's reply or any record served at that address to anyone; a flag beside the
 *      error matches any equal flag of the record.
 */
export function softErrorVetoScopedOut(
  graph: EvidenceFactGraph,
  anon: FactExchange,
  probe: FactExchange,
  isIdKey: (key: string) => boolean,
): boolean {
  if (anon.transport !== 'rest' || anon.method !== 'GET' || !is2xx(anon)) return false
  if (anon.semanticOutcome !== 'error' || anon.hasTypedDenialError || anon.isMasked) return false
  const replies = readingsOf(anon)
  const said = replies && disclosureOf(replies)
  if (!replies || !said) return false
  const names = (canary: string): boolean =>
    said.leaves.some(v => foldText(v).includes(foldText(canary))) ||
    [...said.keys].some(k => k.includes(foldKey(canary)))
  if (graph.mintedCanaries.some(c => c.value !== '' && names(c.value))) return false
  const beside: (readonly [string, unknown])[] = []
  for (const reply of replies) {
    const members = scalarsBesideError(reply)
    if (members === null) return false
    beside.push(...members)
  }
  if (beside.some(([k, v]) => isIdKey(k) || !ownScalar(v))) return false

  const records = graph.exchanges.filter(
    f =>
      f.exchangeId !== anon.exchangeId &&
      f.transport === 'rest' &&
      f.method === 'GET' &&
      f.origin === anon.origin &&
      bindOperationPair(f, anon) &&
      f.pathAndQuery === anon.pathAndQuery &&
      is2xx(f) &&
      f.isSubstantive,
  )
  if (!records.some(f => f.canonicalActor !== null && f.hasAuthHeaders)) return false
  const requested = plain(`${anon.origin}${anon.pathAndQuery}`)
  return [probe, ...records].every(f => {
    const readings = readingsOf(f)
    const shown = readings && disclosureOf(readings)
    if (shown === null) return false
    const kept = shown.leaves.map(keptOf)
    return (
      !beside.some(
        ([k, v]) =>
          shown.keys.has(foldKey(k)) || (typeof v === 'boolean' && shown.leaves.includes(v)),
      ) && !said.leaves.some(v => mayShow(v, kept, requested))
    )
  })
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
