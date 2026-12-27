/**
 * The single-leaf wire fallback of an omitted settlement param (`layer: verify`, pure). A claim the script spelled is
 * always the claim, so a wrong one still refutes. An omitted one is read off the wire only when exactly one leaf can be
 * meant: none or several fail closed, and nothing ranks candidates by position or key name.
 */

export type SingleLeafClaim<T> =
  | { readonly kind: 'explicit'; readonly value: T }
  | { readonly kind: 'derived'; readonly value: T }
  | { readonly kind: 'missing' }
  | { readonly kind: 'ambiguous'; readonly count: number }

/** The script's own claim, else the sole candidate the wire offers. */
export function deriveSingleLeafClaim<T>(
  explicit: T | undefined,
  candidates: readonly T[],
): SingleLeafClaim<T> {
  if (explicit !== undefined) return { kind: 'explicit', value: explicit }
  const [sole, ...others] = candidates
  if (sole === undefined) return { kind: 'missing' }
  return others.length === 0
    ? { kind: 'derived', value: sole }
    : { kind: 'ambiguous', count: candidates.length }
}

/** One step into a JSON document: an object key, or an array index. */
type JsonStep = string | number
interface Place {
  readonly step: JsonStep
  readonly up: Place | null
}

/** A scalar leaf of a parsed JSON document; `path` spells its steps from the root (`[]`: the root is the scalar). */
export interface JsonDocumentLeaf {
  readonly value: string | number | boolean
  readonly path: () => readonly JsonStep[]
}

function stepsTo(place: Place | null): readonly JsonStep[] {
  const steps: JsonStep[] = []
  for (let at = place; at !== null; at = at.up) steps.push(at.step)
  return steps.reverse()
}

/**
 * Every scalar leaf of a parsed JSON document, in document order. The walk keeps its own stack: a parsed document is
 * finite, so nesting costs heap (never the call stack) and needs no depth ceiling.
 */
export function* jsonDocumentLeaves(root: unknown): Generator<JsonDocumentLeaf> {
  const pending: { readonly node: unknown; readonly place: Place | null }[] = [
    { node: root, place: null },
  ]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const { node, place } = next
    if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
      yield { value: node, path: () => stepsTo(place) }
    } else if (node !== null && typeof node === 'object') {
      const children: (readonly [JsonStep, unknown])[] = Array.isArray(node)
        ? [...node.entries()]
        : Object.entries(node)
      for (const [step, child] of children.reverse())
        pending.push({ node: child, place: { step, up: place } })
    }
  }
}
