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
import { isRecordIdKey } from './tenancy-record-id-keys.ts'
import { snakeKey } from './volatile-state-keys.ts'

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

/** The key names an object (`id`, `job_id`, `exportId`) and says nothing about it. */
export const isIdentifierKey = (key: string): boolean =>
  isRecordIdKey(key) || snakeKey(key).endsWith('_id')

/**
 * An empty page: `root` holds an empty collection and no filled one, and `data` (the leaves its caller counts as data)
 * is only numbers and flags under no identifier, which count or page that collection (`{ items: [], total: 0 }`).
 */
export function isEmptyPage(
  root: unknown,
  data: readonly { readonly key: string; readonly value: string | number | boolean }[],
): boolean {
  if (data.some(l => isIdentifierKey(l.key) || typeof l.value === 'string')) return false
  let [empty, filled] = [false, false]
  const onEntry = (_key: string, v: unknown): JsonEntryDecision => {
    if (Array.isArray(v) && v.length === 0) empty = true
    else if (Array.isArray(v)) filled = true
    return 'descend'
  }
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onEntry }),
  )
  return walk.kind === 'complete' && empty && !filled
}

/**
 * QA-4C9322568-FLUSH2: the one bounded-result ADT for kernel JSON reads. `exhausted` is never a value: a canonical form
 * past a ceiling never interpolates into a comparable key, and a leaf search past a ceiling never reads as "absent".
 */
export type BoundedJsonResult<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'exhausted'; readonly reason: JsonWalkCeiling }

/** A scalar leaf: `path` in `a.b[0].c` form (`''` at a scalar root), its nearest object `key`, container `depth`. */
export interface JsonLeaf {
  readonly path: string
  readonly key: string
  readonly value: string | number | boolean
  /** Containers (objects / arrays) enclosing the leaf; `0` for a scalar root. */
  readonly depth: number
  /** Some enclosing array holds more than one element (the leaf is not on a single-record spine). */
  readonly listed: boolean
}

type Budget = { nodes: number; ceiling: JsonWalkCeiling | null }
/** Same accounting as `walkJsonBounded`: one node per root / array element / object entry. */
const spendNode = (b: Budget): boolean => {
  if (b.nodes >= KERNEL_JSON_WALK_MAX_NODES) {
    b.ceiling = 'nodes'
    return false
  }
  b.nodes += 1
  return true
}
const exhaustedBy = (reason: JsonWalkCeiling): BoundedJsonResult<never> => ({
  kind: 'exhausted',
  reason,
})

/**
 * Every scalar leaf (multi-element arrays included) in insertion order, within the registered ceilings. `ok(true)` as
 * soon as `match` accepts a leaf (a seen leaf is conclusive), `ok(false)` only after a complete walk, else `exhausted`:
 * a counter-evidence veto MUST read `exhausted` as present, a positive witness as absent.
 */
export function walkJsonLeavesBounded(
  root: unknown,
  match: (leaf: JsonLeaf) => boolean,
): BoundedJsonResult<boolean> {
  const b: Budget = { nodes: 0, ceiling: null }
  let hit = false
  const visit = (n: unknown, depth: number, path: string, key: string, listed: boolean): void => {
    if (hit || b.ceiling !== null || n === null || n === undefined) return
    if (typeof n === 'string' || typeof n === 'number' || typeof n === 'boolean') {
      hit = match({ path, key, value: n, depth, listed })
      return
    }
    if (typeof n !== 'object') return
    if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) {
      b.ceiling = 'depth'
      return
    }
    if (Array.isArray(n)) {
      const many = listed || n.length > 1
      for (const [i, x] of n.entries()) {
        if (hit || b.ceiling !== null || !spendNode(b)) return
        visit(x, depth + 1, `${path}[${i}]`, key, many)
      }
      return
    }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      if (hit || b.ceiling !== null || !spendNode(b)) return
      visit(v, depth + 1, path ? `${path}.${k}` : k, k, listed)
    }
  }
  if (spendNode(b)) visit(root, 0, '', '', false)
  if (hit) return { kind: 'ok', value: true }
  return b.ceiling === null ? { kind: 'ok', value: false } : exhaustedBy(b.ceiling)
}

/** Every scalar leaf of `root`, or `exhausted` when the walk could not see the whole value. */
export function collectJsonLeavesBounded(root: unknown): BoundedJsonResult<readonly JsonLeaf[]> {
  const out: JsonLeaf[] = []
  const walk = walkJsonLeavesBounded(root, leaf => {
    out.push(leaf)
    return false
  })
  return walk.kind === 'exhausted' ? walk : { kind: 'ok', value: out }
}

/**
 * Key-sorted canonical JSON (`stableCanonicalJson` form: `undefined` reads as `null`, `undefined` entries dropped)
 * within the registered ceilings. Past a ceiling it is `exhausted`, never a string two deep values could share.
 */
export function boundedCanonicalJson(root: unknown): BoundedJsonResult<string> {
  const b: Budget = { nodes: 0, ceiling: null }
  const canon = (n: unknown, depth: number): string | null => {
    if (n === undefined || n === null) return 'null'
    if (typeof n !== 'object') return JSON.stringify(n) ?? 'null'
    if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) {
      b.ceiling = 'depth'
      return null
    }
    const parts: string[] = []
    if (Array.isArray(n)) {
      for (const x of n) {
        const c = spendNode(b) ? canon(x, depth + 1) : null
        if (c === null) return null
        parts.push(c)
      }
      return `[${parts.join(',')}]`
    }
    const entries = Object.entries(n as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))
    for (const [k, v] of entries) {
      const c = spendNode(b) ? canon(v, depth + 1) : null
      if (c === null) return null
      parts.push(`${JSON.stringify(k)}:${c}`)
    }
    return `{${parts.join(',')}}`
  }
  const out = spendNode(b) ? canon(root, 0) : null
  return out === null ? exhaustedBy(b.ceiling ?? 'nodes') : { kind: 'ok', value: out }
}

/** Equal canonical forms; an `exhausted` side is never equal (two over-deep values never collide). */
export function boundedCanonicalEqual(a: unknown, b: unknown): boolean {
  const [ca, cb] = [boundedCanonicalJson(a), boundedCanonicalJson(b)]
  return ca.kind === 'ok' && cb.kind === 'ok' && ca.value === cb.value
}
