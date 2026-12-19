/**
 * Response facts an `adoptRecordedValue` refusal states (`layer: verify`, selection only): the masked, clipped response
 * preview every unusable-response refusal shows, and the JSON-pointer miss facts (keys at the deepest resolved prefix,
 * adoptable scalar pointers — paths only, never values). A host-minted plaintext never reaches the refusal: previews
 * show minted values as their handles and minted keys / leaves are skipped.
 */
import { ADOPT_RESPONSE_SNIPPET_MAX_CHARS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'

/**
 * The clipped (`ADOPT_RESPONSE_SNIPPET_MAX_CHARS`, clip stated) preview of a body with every host-minted plaintext
 * replaced by its handle (`maskMinted`). When the body carries a minted value the window is centred on the first
 * one, so the worker sees the markup around its own row; otherwise it is the body's head.
 */
export function maskedPreviewFacts(body: string, maskMinted: (text: string) => string): string {
  const masked = maskMinted(body)
  let firstMasked = 0
  while (firstMasked < masked.length && masked[firstMasked] === body[firstMasked]) firstMasked += 1
  const carries = masked !== body
  const start = !carries
    ? 0
    : Math.max(
        0,
        Math.min(
          firstMasked - Math.floor(ADOPT_RESPONSE_SNIPPET_MAX_CHARS / 2),
          masked.length - ADOPT_RESPONSE_SNIPPET_MAX_CHARS,
        ),
      )
  const end = Math.min(masked.length, start + ADOPT_RESPONSE_SNIPPET_MAX_CHARS)
  const preview = JSON.stringify(masked.slice(start, end))
  const clip =
    start > 0
      ? ` (chars ${start}-${end} of ${masked.length})`
      : end < masked.length
        ? ` (first ${ADOPT_RESPONSE_SNIPPET_MAX_CHARS} of ${masked.length} chars)`
        : ''
  const note = carries ? ' (host-minted values shown as their handles)' : ''
  return ` preview=${preview}${clip}${note}`
}

const isJsonObject = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** RFC 6901 array index token (`0` or a decimal without leading zeros) as its number, else `null`. */
const arrayIndexOf = (seg: string): number | null => {
  const n = Number(seg)
  return Number.isInteger(n) && n >= 0 && String(n) === seg ? n : null
}

/** RFC 6901 reference token escaping (`~` -> `~0`, `/` -> `~1`). */
const pointerToken = (key: string): string => key.replaceAll('~', '~0').replaceAll('/', '~1')

/** The container a pointer prefix names: one step of an RFC 6901 walk, `undefined` when the step misses. */
const stepInto = (cur: unknown, seg: string): unknown => {
  if (Array.isArray(cur)) {
    const i = arrayIndexOf(seg)
    return i === null ? undefined : cur[i]
  }
  return isJsonObject(cur) && Object.hasOwn(cur, seg) ? cur[seg] : undefined
}

/**
 * `; keys at <prefix>: [...]` for a multi-segment pointer: the own keys (or array length) of the deepest container
 * the pointer's prefix resolves to below the root (the root's keys are already stated). Keys carrying a host-minted
 * plaintext are omitted.
 */
function deepestPrefixFacts(
  json: unknown,
  segs: readonly string[],
  carriesMintedSecret: (text: string) => boolean,
): string {
  if (segs.length < 2) return ''
  let cur = json
  let depth = 0
  for (const seg of segs) {
    const next = stepInto(cur, seg)
    if (!Array.isArray(next) && !isJsonObject(next)) break
    cur = next
    depth += 1
  }
  if (depth === 0) return ''
  const at = `/${segs.slice(0, depth).map(pointerToken).join('/')}`
  if (Array.isArray(cur)) return `; ${at} is an array of ${cur.length}`
  const keys = Object.keys(cur as Readonly<Record<string, unknown>>).filter(
    k => !carriesMintedSecret(k),
  )
  return `; keys at ${at}: [${keys.join(', ')}]`
}

/**
 * `; adoptable scalar pointers: [...]`: a breadth-first list of the JSON pointers naming a non-empty string or finite
 * number (paths only — never values), shallowest first, so a wrapped envelope's `/data/id` or `/list/0/id` is named on
 * the first miss. Arrays are walked through element 0 (rows share one shape); nesting stops at the registered
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`; a leaf whose value or path carries a host-minted plaintext is skipped; the list is
 * clipped at `ADOPT_RESPONSE_SNIPPET_MAX_CHARS` with the clip stated.
 */
function adoptablePointerFacts(
  json: unknown,
  carriesMintedSecret: (text: string) => boolean,
): string {
  const out: string[] = []
  let used = 0
  let clipped = false
  let depthBound = false
  const queue: { readonly node: unknown; readonly path: string }[] = [{ node: json, path: '' }]
  for (let q = 0; q < queue.length && !clipped; q += 1) {
    const { node, path } = queue[q]!
    const entries: readonly (readonly [string, unknown])[] = Array.isArray(node)
      ? node.length > 0
        ? [['0', node[0]]]
        : []
      : isJsonObject(node)
        ? Object.entries(node)
        : []
    for (const [key, child] of entries) {
      if (carriesMintedSecret(key)) continue
      const pointer = `${path}/${pointerToken(key)}`
      if (Array.isArray(child) || isJsonObject(child)) {
        if (pointer.split('/').length - 1 < VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
          queue.push({ node: child, path: pointer })
        else depthBound = true
        continue
      }
      const scalar =
        typeof child === 'string'
          ? child
          : typeof child === 'number' && Number.isFinite(child)
            ? String(child)
            : ''
      if (scalar.length === 0 || carriesMintedSecret(scalar)) continue
      if (used + pointer.length > ADOPT_RESPONSE_SNIPPET_MAX_CHARS) {
        clipped = true
        break
      }
      out.push(pointer)
      used += pointer.length
    }
  }
  const notes = [
    ...(clipped ? [`clipped at ${ADOPT_RESPONSE_SNIPPET_MAX_CHARS} chars`] : []),
    ...(depthBound ? [`not walked past depth ${VERIFY_PAYLOAD_MAX_LEAF_DEPTH}`] : []),
  ]
  return `; adoptable scalar pointers: [${out.join(', ')}]${notes.length > 0 ? ` (${notes.join('; ')})` : ''}`
}

/**
 * The structural facts a JSON-pointer `adoptRecordedValue` miss appends after the root keys: the deepest resolved prefix's
 * keys ({@link deepestPrefixFacts}) and the adoptable scalar pointers ({@link adoptablePointerFacts}).
 */
export function jsonPointerMissFacts(
  json: unknown,
  segs: readonly string[],
  carriesMintedSecret: (text: string) => boolean,
): string {
  return (
    deepestPrefixFacts(json, segs, carriesMintedSecret) +
    adoptablePointerFacts(json, carriesMintedSecret)
  )
}
