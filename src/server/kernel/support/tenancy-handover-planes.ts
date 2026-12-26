/**
 * The wire planes the tenancy value-handover scan compares (`tenancy-third-party-reach.ts`): the header values
 * and JSON leaves a hop shows ({@link identityHeaders}, {@link jsonStrings}) and every request plane a later hop could carry
 * one on ({@link sentPlanes}). Pure, sync, zero-I/O kernel support: every request read goes through the caller's sealed
 * `ScopeCustody`; an unreadable plane is `null` (fail closed).
 */
import { parseWireJsonText, readSpelledLeaf } from '../../core/json/wire-json.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import { isTransportHeaderKey } from '../fact-graph/predicates.ts'
import { isTransportResponseHeaderKey } from '../fact-graph/transport-response-headers.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  addLeaves,
  allDigits,
  headerTokens,
  idValue,
  keysOf,
  type Leaves,
  percentDecode,
  requestJsonOf,
  type ScopeCustody,
} from './tenancy-grant-scope-helpers.ts'

/** An identity-shaped wire token: any run carrying a digit or `@` (short decimals included), or a long opaque run. */
export const identityToken = (v: string): boolean => idValue(v) || v.length >= 16

/** A canonical 1-3 digit id (`1`, `42`, never `042` / `1234`): enumerable in <= 1000 guesses, never an unguessable capability. */
export const shortItemId = (s: string): boolean =>
  allDigits(s) && s.length <= 3 && (s.length === 1 || !s.startsWith('0'))

/** Header values of one plane that are not transport metadata of that plane (`null`: malformed plane, fail closed). */
export function identityHeaders(
  h: Readonly<Record<string, string>>,
  plane: 'request' | 'response',
): string[] | null {
  const transport = plane === 'request' ? isTransportHeaderKey : isTransportResponseHeaderKey
  return headerTokens(Object.fromEntries(Object.entries(h).filter(([k]) => !transport(k))))
}

export interface JsonStrings {
  vals: string[]
  keys: string[]
  /** Decoded number leaves whose `String(n)` may not be their wire spelling (not a safe integer). */
  inexact: number[]
  /** Values of the wire numerals the spelled wire reading holds (each one already counted by its wire spelling). */
  wireNumbers: Set<number>
  /** A spelled leaf that reads back as no wire leaf (fail closed). */
  unread: boolean
}
/**
 * JSON leaf values (string / number) and object keys of one reading; depth already bounded by `addLeaves`. A `wire`
 * reading ({@link spelledJsonReading}) yields every leaf as it crossed the wire (`12345678901234567890123`, never the
 * double's `1.2345678901234568e+22`); a `decoded` reading's number past the safe-integer range is recorded `inexact`.
 */
export function jsonStrings(n: unknown, out: JsonStrings, reading: 'wire' | 'decoded'): void {
  if (typeof n === 'string' && reading === 'wire') {
    const leaf = readSpelledLeaf(n)
    if (leaf === null) out.unread = true
    else {
      out.vals.push(leaf.spelling)
      if (leaf.valueType === 'json_number') out.wireNumbers.add(Number(leaf.spelling))
    }
  } else if (typeof n === 'string') out.vals.push(n)
  else if (typeof n === 'number') {
    out.vals.push(String(n))
    if (!Number.isSafeInteger(n)) out.inexact.push(n)
  } else if (n !== null && typeof n === 'object')
    for (const [k, v] of Object.entries(n)) {
      if (!Array.isArray(n)) out.keys.push(k)
      jsonStrings(v, out, reading)
    }
}

/** Raw and percent-decoded, lower-cased. */
export const foldedTexts = (ts: readonly string[]): string[] =>
  ts.filter(Boolean).flatMap(t => [t.toLowerCase(), percentDecode(t).toLowerCase()])

/**
 * The request planes of `y`: its targets and everything else it sent (`null`: a plane the host cannot read). `judged`: the
 * run scan judges `y` as a grant of its own, so an unread body falls back to its visible planes.
 */
export function sentPlanes(
  y: OracleExchangeLike,
  fy: FactExchange,
  cv: ScopeCustody,
  judged: boolean,
): { readonly targets: readonly string[]; readonly rest: readonly string[] } | null {
  const req =
      requestJsonOf(y, cv) ?? (judged ? { json: fy.args, form: undefined, text: '' } : null),
    heads = identityHeaders(fy.requestHeaders, 'request')
  if (heads === null || req === null) return null
  // R3-05 review: every parsed body reading's leaves / keys and form pair too (a `\u`-escaped or duplicate-key value;
  // an unparsed over-budget body fails closed).
  const wj = parseWireJsonText(req.text),
    parsed: Leaves = { vals: new Set(), truncated: false },
    keys: string[] = []
  const bodies = [req.json, ...(wj.kind === 'unique' ? [wj.value] : [])]
  if (wj.kind === 'duplicate_key') bodies.push(wj.firstWins, wj.lastWins)
  if (wj.kind === 'invalid_or_truncated' && wj.reason === 'budget_exceeded') return null
  for (const j of bodies) if (keysOf(j, keys) === null) return null
  for (const j of bodies) addLeaves(j, parsed)
  if (parsed.truncated) return null
  return {
    targets: [y.path, fy.pathAndQuery],
    rest: [req.text, ...heads, ...parsed.vals, ...keys, ...(req.form ?? []).flat()],
  }
}
