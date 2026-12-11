/**
 * Deterministic budgeted JSON walk for kernel invariants (Deep Audit R2 L02 P0-2 / P1-4).
 *
 * Every visited node (object entry, array element, scalar root) counts against the registered
 * `WITNESS_RESPONSE_MAX_JSON_LEAVES` budget; nesting deeper than `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` also exhausts it.
 * There is no per-array prefix and no silent stop: a walk that could not see the whole value reports
 * `budget_exhausted`, so callers MUST NOT treat the unseen remainder as proven absent / proven benign.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

// Kernel-local mirrors of the registered host ceilings (`run-safety-budgets.ts`): the pure kernel may not import host
// modules and the `core` layer may not import the kernel. `tests/kernel-json-walker.test.ts` pins both equal to the
// registered values, so drift fails fast.
// kovo-cap: physical:JSON_WALK_NODES — mirrors registered `WITNESS_RESPONSE_MAX_JSON_LEAVES`.
export const KERNEL_JSON_WALK_MAX_NODES = 4096
// kovo-cap: physical:JSON_WALK_DEPTH — mirrors registered `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`.
export const KERNEL_JSON_WALK_MAX_DEPTH = 16

export type JsonWalkCeiling = 'nodes' | 'depth'
export type BoundedJsonWalk =
  | { readonly kind: 'complete'; readonly nodesVisited: number }
  | {
      readonly kind: 'budget_exhausted'
      readonly nodesVisited: number
      readonly ceiling: JsonWalkCeiling
    }
/** `descend` walks the entry value, `skip` prunes it, `halt` ends the walk early as `complete` (a verdict was reached). */
export type JsonEntryDecision = 'descend' | 'skip' | 'halt'
export interface BoundedJsonVisitor {
  /** Per scalar leaf with its nearest object key (`''` at a keyless root). */
  readonly onLeaf: (value: string | number | boolean, key: string) => void
  /** Per object entry, before its value is walked. */
  readonly onEntry: (key: string, value: unknown) => JsonEntryDecision
  /** `true` prunes a whole object (its entries are neither visited nor counted). */
  readonly skipObject: (obj: Record<string, unknown>) => boolean
  /** Post-order: after every entry of an unpruned object was walked (never once the walk has stopped). */
  readonly onObjectEnd: (obj: Record<string, unknown>) => void
}

const descendAll = (): JsonEntryDecision => 'descend'
const keepObject = (): boolean => false
const noObjectEnd = (): void => undefined

/** Leaf-only visitor: every entry descends, no object is pruned. */
export const leafVisitor = (
  onLeaf: BoundedJsonVisitor['onLeaf'],
  overrides: Partial<Omit<BoundedJsonVisitor, 'onLeaf'>> = {},
): BoundedJsonVisitor => ({
  onLeaf,
  onEntry: overrides.onEntry ?? descendAll,
  skipObject: overrides.skipObject ?? keepObject,
  onObjectEnd: overrides.onObjectEnd ?? noObjectEnd,
})

/** Walk `root` depth-first in insertion order within the registered node / depth budget. */
export function walkJsonBounded(root: unknown, visitor: BoundedJsonVisitor): BoundedJsonWalk {
  const st: { nodes: number; ceiling: JsonWalkCeiling | null; halted: boolean } = {
    nodes: 0,
    ceiling: null,
    halted: false,
  }
  const stopped = (): boolean => st.ceiling !== null || st.halted
  const spend = (): boolean => {
    if (st.nodes >= KERNEL_JSON_WALK_MAX_NODES) {
      st.ceiling = 'nodes'
      return false
    }
    st.nodes += 1
    return true
  }
  const visit = (node: unknown, depth: number, key: string): void => {
    if (stopped() || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
      visitor.onLeaf(node, key)
      return
    }
    if (typeof node !== 'object') return
    if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) {
      st.ceiling = 'depth'
      return
    }
    if (Array.isArray(node)) {
      for (const x of node) {
        if (stopped() || !spend()) return
        visit(x, depth + 1, key)
      }
      return
    }
    const obj = node as Record<string, unknown>
    if (visitor.skipObject(obj)) return
    for (const [k, v] of Object.entries(obj)) {
      if (stopped() || !spend()) return
      const decision = visitor.onEntry(k, v)
      if (decision === 'halt') {
        st.halted = true
        return
      }
      if (decision === 'descend') visit(v, depth + 1, k)
    }
    if (!stopped()) visitor.onObjectEnd(obj)
  }
  if (spend()) visit(root, 0, '')
  return st.ceiling
    ? { kind: 'budget_exhausted', nodesVisited: st.nodes, ceiling: st.ceiling }
    : { kind: 'complete', nodesVisited: st.nodes }
}
