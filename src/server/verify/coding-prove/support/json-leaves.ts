/**
 * Pure JSON leaf primitives shared by `CodingProveHost` OOB custody assembly and the non-AuthZ choreographies
 * (`layer: verify`): the bracketed-JSON body parser and the own-property scalar-leaf walker, bounded by the
 * registered `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` ceiling (a value past it is refused by name, never read in part).
 */
import { err, ok, type Result } from '../../../core/fx/result.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../../run-safety-budgets.ts'

export type JsonScalar = string | number | boolean
export type ScalarLeaf = readonly [readonly string[], JsonScalar]

/** A JSON value nested past `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`: it is refused whole, so no field is dropped unseen. */
export interface BodyTooDeep {
  readonly kind: 'body_too_deep'
  readonly maxDepth: number
}

/** Adds the leaves of `node` to `out`; `false` at the first place that is too deep. */
function collectLeaves(node: unknown, path: readonly string[], out: ScalarLeaf[]): boolean {
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean')
    out.push([path, node])
  else if (node !== null && typeof node === 'object') {
    const entries = Object.entries(node as Record<string, unknown>)
    if (entries.length > 0 && path.length >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) return false
    return entries.every(([k, v]) => collectLeaves(v, [...path, k], out))
  }
  return true
}

/** Own-property scalar leaves of a JSON value (arrays indexed), or that it nests too deep to be read by field. */
export function scalarLeaves(root: unknown): Result<readonly ScalarLeaf[], BodyTooDeep> {
  const leaves: ScalarLeaf[] = []
  return collectLeaves(root, [], leaves)
    ? ok(leaves)
    : err({ kind: 'body_too_deep', maxDepth: VERIFY_PAYLOAD_MAX_LEAF_DEPTH })
}

/** Every string and key of a JSON value at any depth, in no order: what it says, never where. No recursion to exhaust. */
export function jsonTexts(root: unknown): readonly string[] {
  const texts: string[] = []
  const open: unknown[] = [root]
  while (open.length > 0) {
    const node = open.pop()
    if (typeof node === 'string') texts.push(node)
    else if (node !== null && typeof node === 'object')
      for (const [key, value] of Object.entries(node)) {
        texts.push(key)
        open.push(value)
      }
  }
  return texts
}

/** Parse a bracketed (object/array) JSON body, BOM-tolerant; any other shape or a parse failure is `undefined`. */
export function tryParseJson(raw?: string): unknown {
  if (typeof raw !== 'string') return undefined
  const t = raw.replace(/^\uFEFF/, '').trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try {
    return JSON.parse(t)
  } catch {
    return undefined
  }
}
