/**
 * QA c60-d504e1fe8f / c60-2e65175823: the one response-body reading for kernel counter-evidence vetoes ("does this
 * response name `id`?"). A veto that read only the fact graph's decoded `responseJson` saw an HTML page, a non-JSON
 * body or a JSON body past the parse ceiling as "names nothing" and lifted; here a body the graph did not decode is read
 * through its complete sealed wire text (the shared canary byte view), and a cut, lossy or unsealed body is `unknown`.
 *
 * Polarity: a veto keeps itself up on `names` AND `unknown`; it lifts only on a proven `absent`. A positive witness
 * never credits `names` from the raw-text plane (a substring is no record binding).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { walkJsonLeavesBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'

/** Whether a response body names an id: seen, provably absent, or not decidable (fail closed for a veto). */
export type BodyNaming = 'names' | 'absent' | 'unknown'

/**
 * A response body as a veto reads it: the fact graph's decoded JSON, the complete sealed wire text the graph did not
 * decode (HTML, non-JSON, JSON past the parse ceiling), no body, or not provable (cut, lossy-without-JSON, unsealed).
 */
export type ResponseBodyPlane =
  | { readonly kind: 'json'; readonly root: unknown }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'none' }
  | { readonly kind: 'unknown' }

const NONE: ResponseBodyPlane = Object.freeze({ kind: 'none' })
const UNKNOWN: ResponseBodyPlane = Object.freeze({ kind: 'unknown' })

/** `f`'s response body plane under custody view `v` (decoded JSON first, then the sealed raw text). */
export function responseBodyPlane(v: FactCustodyView, f: FactExchange): ResponseBodyPlane {
  if (f.responseJson !== undefined) return { kind: 'json', root: f.responseJson }
  const b = v.responsePayload(f)
  switch (b.kind) {
    case 'wire':
      return b.text === '' ? NONE : { kind: 'text', text: b.text }
    case 'none':
      return NONE
    case 'lossy':
    case 'unobserved':
      return UNKNOWN
    default:
      return unreachable(b)
  }
}

/** Exact scalar leaf `id` anywhere in `root`; a walk past the registered ceiling is `unknown`. */
function jsonLeafNamesId(root: unknown, id: string): BodyNaming {
  const r = walkJsonLeavesBounded(root, l => typeof l.value !== 'boolean' && String(l.value) === id)
  return r.kind === 'exhausted' ? 'unknown' : r.value ? 'names' : 'absent'
}

/** Undecoded wire text carries `id` raw or in any encoding the canary byte view decodes (case-insensitive). */
const textNamesId = (text: string, id: string): BodyNaming =>
  text.includes(id) || carriesCanaryBytes(text, id) ? 'names' : 'absent'

/**
 * Whether `f`'s response names `id`: the decoded JSON through `jsonNames` (default: an exact scalar leaf), else the
 * complete sealed raw text, else `unknown`. A veto lifts only on `'absent'`.
 */
export function bodyNamesId(
  v: FactCustodyView,
  f: FactExchange,
  id: string,
  jsonNames: (root: unknown, id: string) => BodyNaming = jsonLeafNamesId,
): BodyNaming {
  const p = responseBodyPlane(v, f)
  switch (p.kind) {
    case 'json':
      return jsonNames(p.root, id)
    case 'text':
      return textNamesId(p.text, id)
    case 'none':
      return 'absent'
    case 'unknown':
      return 'unknown'
    default:
      return unreachable(p)
  }
}

function unreachable(x: never): never {
  throw new TypeError(`unreachable response body plane: ${JSON.stringify(x)}`)
}
