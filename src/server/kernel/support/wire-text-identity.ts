/**
 * The text-level core of the wire-first request body identity (`wire-body-identity.ts`; QA `lossy-duplicate-key`,
 * QA d0fc1d6d8): the identity of one raw wire request text, with no sealed-view types, so pre-seal producers
 * (`fact-graph/oracle-fact-adapter.ts` `canonicalBodyText`) key bodies through the same rules without importing the
 * evidence-view seal. A repeated key or a number lexeme the decode folds is `unbound`; a lossless JSON body keys on its
 * key-sorted canonical form; a non-JSON body keys on its exact text under a leading `\u0000`.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { boundedCanonicalJson } from './bounded-json-walk.ts'
import { repeatsJsonKey } from './json-leaves.ts'

declare const wireBodyKeyBrand: unique symbol
/** A canonical body key minted only by {@link wireTextIdentity} (equal keys = one wire value). */
export type WireBodyKey = string & { readonly [wireBodyKeyBrand]: true }
export type WireBodyUnboundReason =
  | 'unobserved'
  | 'pre_parsed_lossy'
  | 'duplicate_json_key'
  | 'lossy_json_number'
  | 'walk_exhausted'
export type WireBodyIdentity =
  | { readonly kind: 'bound'; readonly key: WireBodyKey }
  | { readonly kind: 'unbound'; readonly reason: WireBodyUnboundReason }

/** The no-body key (canonical JSON never starts with a control character). */
export const NO_BODY_KEY = '\u0000' as WireBodyKey
const unbound = (reason: WireBodyUnboundReason): WireBodyIdentity => ({ kind: 'unbound', reason })
const bound = (key: string): WireBodyIdentity => ({ kind: 'bound', key: key as WireBodyKey })

const isNumberChar = (c: string): boolean =>
  (c >= '0' && c <= '9') || c === '-' || c === '+' || c === '.' || c === 'e' || c === 'E'

/**
 * True when a raw JSON text holds a number lexeme outside string literals whose decoded value does not print back as
 * the same lexeme: the decode folded it (precision, exponent, sign of zero, trailing zeros), so it is not lossless.
 */
function foldsNumberLexeme(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i]!
    if (c === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      i = j
      continue
    }
    if (!(c === '-' || (c >= '0' && c <= '9'))) continue
    let j = i + 1
    while (j < text.length && isNumberChar(text[j]!)) j += 1
    const lexeme = text.slice(i, j)
    if (String(Number(lexeme)) !== lexeme) return true
    i = j - 1
  }
  return false
}

/**
 * The lossless wire-JSON lexer reading of a raw wire text (`core/json/wire-json.ts`): the codec's last-wins value (a
 * repeated key then reads `unbound` off the raw text in {@link wireTextIdentity}), or `undefined` when the text is not
 * one complete JSON document.
 */
export function decodeWireText(text: string): unknown {
  const decoded = parseWireJsonText(text)
  if (decoded.kind === 'unique') return decoded.value
  return decoded.kind === 'duplicate_key' ? decoded.lastWins : undefined
}

/** The identity of one raw wire text whose decode is `json` (`undefined`: not JSON, keyed on the exact text). */
export function wireTextIdentity(text: string, json: unknown): WireBodyIdentity {
  if (json === undefined) return bound(`${NO_BODY_KEY}${JSON.stringify(text)}`)
  if (repeatsJsonKey(text)) return unbound('duplicate_json_key')
  if (foldsNumberLexeme(text)) return unbound('lossy_json_number')
  const canonical = boundedCanonicalJson(json)
  return canonical.kind === 'ok' ? bound(canonical.value) : unbound('walk_exhausted')
}
