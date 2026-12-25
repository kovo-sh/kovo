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
 * The member names one JSON object holds beside its own error member, outside the envelope grammar, when nothing but the
 * error member is structured (`null` otherwise). A list, a `data` record, or any filled object or array (`details`
 * included) may be the record itself, so it never qualifies.
 */
function scalarNamesBesideError(json: unknown): readonly string[] | null {
  const view = dataBesideError(json)
  if (typeof json !== 'object' || json === null || Array.isArray(json)) return null
  if (typeof view !== 'object' || view === null) return null
  const structured = Object.entries(json).some(
    ([k, v]) =>
      !isErrorMember(k) && typeof v === 'object' && v !== null && Object.keys(v).length > 0,
  )
  if (structured) return null
  // The data view drops boolean flags as record-free; one outside the envelope grammar may still name a record member.
  const flags = Object.entries(json)
    .filter(([k, v]) => typeof v === 'boolean' && !ENVELOPE_SLOT_FOLD.has(k.toLowerCase()))
    .map(([k]) => k)
  return [...Object.keys(view), ...flags]
}

/** The anonymous value `v` may show record leaf `leaf`: equal, a part of it, or text quoting it (request echo aside). */
function mayShow(v: Scalar, leaf: Scalar, requested: string): boolean {
  if (typeof v === 'boolean' || typeof leaf === 'boolean') return false
  const a = foldText(v),
    b = foldText(leaf)
  if (a === '' || b === '') return false
  if (a === b || (typeof v === 'number' && Number(b) === v)) return true
  if (typeof v === 'number') return false
  return b.includes(a) || (boundedIn(a, b) && !boundedIn(requested, b))
}

/**
 * Whether anonymous reply `anon` is a refusal carrying only its own scalars (a help or login link, a retry hint), so it
 * is no public sighting for `probe`. All must hold:
 *   a. `anon` is a REST `GET` `2xx` that decodes to an untyped `error`, and in every sealed reading only scalars sit
 *      beside the error member of one JSON object, none of them named as an object id (`isIdKey`);
 *   b. no member name or value of the reply holds a minted canary;
 *   c. a credentialed caller was served a record at the exact same address (origin and target);
 *   d. no such member name occurs in, and no value anywhere in the reply (error member and prose included) may show a
 *      leaf of, the probe's reply or any record served at that address to anyone.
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
  const beside: string[] = []
  for (const reply of replies) {
    const members = scalarNamesBesideError(reply)
    if (members === null) return false
    beside.push(...members)
  }
  if (beside.some(isIdKey)) return false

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
  const requested = canonicalizeReflectionText(anon.pathAndQuery).text.toLowerCase()
  return [probe, ...records].every(f => {
    const readings = readingsOf(f)
    const shown = readings && disclosureOf(readings)
    return (
      shown !== null &&
      !beside.some(k => shown.keys.has(foldKey(k))) &&
      !said.leaves.some(v => shown.leaves.some(leaf => mayShow(v, leaf, requested)))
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
