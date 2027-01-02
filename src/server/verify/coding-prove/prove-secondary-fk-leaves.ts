/**
 * The body leaves an explicit `fkLeafPath` names (`layer: verify`, pure): the scan the `secondary_fk_write` planner binds
 * the owner's foreign key with. Bounded by `SECONDARY_FK_SCAN_BUDGETS`; a clipped scan says so and the caller fails closed.
 */
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { isSmallIntKey } from '../../kernel/support/shared-authz-bedrock.ts'

/** The canonical small-int FK id predicate (the kernel's `isSmallIntKey`). */
export const isSmallIntFkId = (id: string): boolean => isSmallIntKey(id)

/** A JSON scalar an `fkLeafPath` leaf may carry (a finite number or a string). */
export const isFkScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))

/** RFC 6901 array-index token (`0` or a non-zero-led decimal); `01`, `-1`, `1.5` never index an array. */
export const isArrayIndexToken = (seg: string): boolean => /^(?:0|[1-9][0-9]*)$/.test(seg)

/**
 * `root` rebuilt with every scalar at an `fkLeafPath` match (the secondary-FK settlement's `fkLeafValuesOf` semantics) replaced by `fn(leaf)`;
 * every other node is kept verbatim. `truncated` when a budget clipped (the caller fails closed).
 */
export function mapFkLeaves(
  root: unknown,
  segs: readonly string[],
  fn: (leaf: string | number) => unknown,
): { readonly root: unknown; readonly truncated: boolean } {
  const { maxDepth, maxArrayElements } = SECONDARY_FK_SCAN_BUDGETS
  let truncated = false
  // States: how many leading `segs` the path so far ends with (0 keeps a match free to start deeper).
  const step = (states: ReadonlySet<number>, next: (i: number) => number | null): Set<number> => {
    const after = new Set<number>([0])
    for (const i of states) {
      const n = next(i)
      if (n !== null) after.add(n)
    }
    return after
  }
  const walk = (node: unknown, states: ReadonlySet<number>, depth: number): unknown => {
    if (isFkScalar(node)) return states.has(segs.length) ? fn(node) : node
    if (!node || typeof node !== 'object') return node
    if (depth > maxDepth) {
      truncated = true
      return node
    }
    if (Array.isArray(node)) {
      if (node.length > maxArrayElements) truncated = true
      return node.map((x, idx) => {
        if (idx >= maxArrayElements) return x
        const viaIndex = (i: number): number | null => {
          const seg = segs[i]
          if (seg === undefined || !isArrayIndexToken(seg)) return i
          return seg === String(idx) ? i + 1 : null
        }
        return walk(x, step(states, viaIndex), depth + 1)
      })
    }
    return Object.fromEntries(
      Object.entries(node).map(([k, v]) => [
        k,
        walk(
          v,
          step(states, i => (segs[i] === k ? i + 1 : null)),
          depth + 1,
        ),
      ]),
    )
  }
  return { root: walk(root, new Set([0]), 0), truncated }
}
