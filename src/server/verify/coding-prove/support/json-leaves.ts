/**
 * Pure JSON leaf primitives shared by `CodingProveHost` OOB custody assembly and the non-AuthZ choreographies
 * (`layer: verify`): the bracketed-JSON body parser and the own-property scalar-leaf walker, bounded by the
 * registered `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` ceiling (fails closed past it instead of dropping fields).
 */
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../../run-safety-budgets.ts'

export type JsonScalar = string | number | boolean
export type ScalarLeaf = readonly [readonly string[], JsonScalar]

/** A JSON body nested past `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`: projection fails closed instead of dropping fields. */
export class NonAuthzLeafDepthExceededError extends Error {
  readonly failureCode = 'payload_leaf_depth_exceeded'
  readonly maxDepth: number
  constructor(maxDepth: number) {
    super(`JSON body nests deeper than the ${maxDepth}-level verify leaf ceiling`)
    this.name = 'NonAuthzLeafDepthExceededError'
    this.maxDepth = maxDepth
  }
}

/** Own-property scalar leaves of a JSON value (arrays indexed); throws past the registered depth ceiling. */
export function scalarLeaves(
  node: unknown,
  path: readonly string[] = [],
  out: ScalarLeaf[] = [],
): ScalarLeaf[] {
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean')
    out.push([path, node])
  else if (node !== null && typeof node === 'object') {
    const entries = Object.entries(node as Record<string, unknown>)
    if (entries.length > 0 && path.length >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
      throw new NonAuthzLeafDepthExceededError(VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
    for (const [k, v] of entries) scalarLeaves(v, [...path, k], out)
  }
  return out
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
