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
import { repeatsJsonKey } from '../wire-body-dispatch.ts'
import { walkJsonLeavesBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { literalWireValues } from './json-leaves.ts'

/** Whether a response body names an id: seen, provably absent, or not decidable (fail closed for a veto). */
export type BodyNaming = 'names' | 'absent' | 'unknown'

/**
 * A response body as a veto reads it: the fact graph's decoded JSON (beside its wire text, when sealed), the complete sealed wire text the graph did not
 * decode (HTML, non-JSON, JSON past the parse ceiling), no body, or not provable (cut, lossy-without-JSON, unsealed).
 */
export type ResponseBodyPlane =
  | { readonly kind: 'json'; readonly root: unknown; readonly text: string | null }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'none' }
  | { readonly kind: 'unknown' }

const NONE: ResponseBodyPlane = Object.freeze({ kind: 'none' })
const UNKNOWN: ResponseBodyPlane = Object.freeze({ kind: 'unknown' })

/**
 * `f`'s response body plane under custody view `v`: decoded JSON first, then the sealed raw text. JSON decoded from a text
 * that repeats a key dropped one of its values, so that body is read as text.
 */
export function responseBodyPlane(v: FactCustodyView, f: FactExchange): ResponseBodyPlane {
  const b = v.responsePayload(f)
  if (f.responseJson !== undefined && !(b.kind === 'wire' && repeatsJsonKey(b.text)))
    return { kind: 'json', root: f.responseJson, text: b.kind === 'wire' ? b.text : null }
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

/**
 * `id` beside a number the decode rounded onto it: the wire text spells that number exactly. Plain digits other than `id`
 * are another number. `id` as rounded by the app itself, another number form or a text with no literal reading may be it.
 */
function roundedNamesId(text: string | null, id: string): BodyNaming {
  const spelled = (text === null ? null : literalWireValues({ body: text })) ?? []
  if (spelled.includes(id)) return 'names'
  const alike = spelled.filter(v => Number(v) === Number(id))
  const isOther = (v: string): boolean =>
    v !== String(Number(id)) && [...v].every(c => c >= '0' && c <= '9')
  return alike.length > 0 && alike.every(isOther) ? 'absent' : 'unknown'
}

/**
 * Exact scalar leaf `id` anywhere in `root`; a walk past the registered ceiling is `unknown`. A number the decode may have
 * rounded (no safe integer) that `id` rounds to as well is read from the wire text ({@link roundedNamesId}).
 */
function jsonLeafNamesId(root: unknown, id: string, text: string | null): BodyNaming {
  let isRounded = false
  const r = walkJsonLeavesBounded(root, ({ value }) => {
    if (typeof value === 'number' && !Number.isSafeInteger(value) && value === Number(id))
      isRounded = true
    return typeof value !== 'boolean' && String(value) === id
  })
  if (r.kind === 'exhausted') return 'unknown'
  return r.value ? 'names' : isRounded ? roundedNamesId(text, id) : 'absent'
}

/**
 * Undecoded wire text carries `id` raw or in any encoding the canary byte view decodes (case-insensitive). JSON that only
 * repeats a key still spells every scalar whole, so there `id` is one of them, as it is a leaf of decoded JSON.
 */
function textNamesId(text: string, id: string): BodyNaming {
  const spelled = repeatsJsonKey(text) ? literalWireValues({ body: text }) : null
  const isNamed =
    spelled === null ? text.includes(id) || carriesCanaryBytes(text, id) : spelled.includes(id)
  return isNamed ? 'names' : 'absent'
}

/**
 * Whether `f`'s response names `id`: the decoded JSON through `jsonNames` (default: an exact scalar leaf), else the
 * complete sealed raw text, else `unknown`. A veto lifts only on `'absent'`.
 */
export function bodyNamesId(
  v: FactCustodyView,
  f: FactExchange,
  id: string,
  jsonNames: (root: unknown, id: string, text: string | null) => BodyNaming = jsonLeafNamesId,
): BodyNaming {
  const p = responseBodyPlane(v, f)
  switch (p.kind) {
    case 'json':
      return jsonNames(p.root, id, p.text)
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
