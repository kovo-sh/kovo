/**
 * Exact ES-module module-init effect-order equivalence for `Kernel-move:` (C63-SPLIT-ACCEL-4).
 *
 * A pure move may relocate module-init effects (top-level statements, effectful initializers, class
 * static init, side-effect imports) from a file `F` into NEW files `T1..Tk` that only `F` (or other
 * `T`s owned by `F`) request — the 1-to-many re-export shim split. Instead of comparing effects
 * per file, this module replays ECMA-262 module evaluation (InnerModuleEvaluation: depth-first over
 * `ModuleRequests` in source order, visited-on-entry, body after requests) and compares event traces:
 *
 *   trace(F) = for each request of F in order: recurse into an unvisited owned new file, otherwise
 *              emit the request's event on the first request of that module identity; then emit F's
 *              body effects in statement order.
 *
 * Events are the normalized, location-independent unit keys of effects, side-effect imports, and an
 * opaque `eval:<module>` marker for every request of a touched module that carries effects on either
 * side (its init position is observable). Value imports of untouched modules stay unmodeled, exactly
 * as in the per-file rule (their init order was never a Kernel-move premise).
 *
 * PASS iff, for every base-side domain file, the base trace equals the head trace 1-for-1. FAIL
 * CLOSED when effect-bearing new files are reachable from zero entries (orphan: effects would never
 * run in order) or more than one entry (shared: evaluation order depends on which entry runs
 * first), when an effect-bearing group has an import cycle (including back-edges to `F`), or when it
 * contains top-level `await` (async evaluation reorders module bodies).
 */
import ts from 'typescript-v6'

export interface EffectOrderRequest {
  /** Location-independent module identity (`mod:<canonical>` / `ext:<spec>`). */
  readonly id: string
  /** Touched domain file present on this side that the request resolves to, else null. */
  readonly file: string | null
  /** Event emitted on the first request of `id` when not recursed into, else null. */
  readonly event: string | null
}

export interface EffectOrderModule {
  /** Runtime module requests in source (`ModuleRequests`) order. */
  readonly requests: readonly EffectOrderRequest[]
  /** Body effect keys in statement order (side-effect imports are request events instead). */
  readonly effects: readonly string[]
  readonly hasTopLevelAwait: boolean
}

export interface EffectOrderInput {
  /** Touched domain files present on each side. */
  readonly base: ReadonlyMap<string, EffectOrderModule>
  readonly head: ReadonlyMap<string, EffectOrderModule>
}

export interface EffectOrderViolation {
  readonly file: string
  readonly detail: string
}

/** True when `sf` has an `await` / `for await` evaluated at module top level (TLA => async module). */
export function hasTopLevelAwait(sf: ts.SourceFile): boolean {
  const visit = (node: ts.Node): boolean => {
    if (ts.isFunctionLike(node) || ts.isClassStaticBlockDeclaration(node)) return false
    if (ts.isAwaitExpression(node)) return true
    if (ts.isForOfStatement(node) && node.awaitModifier !== undefined) return true
    if (
      ts.isVariableDeclarationList(node) &&
      (node.flags & ts.NodeFlags.AwaitUsing) === ts.NodeFlags.AwaitUsing
    )
      return true
    return ts.forEachChild(node, visit) === true
  }
  return sf.statements.some(visit)
}

/** New files reachable from `root` through requests that resolve to new files only. */
function ownedNewFiles(
  side: ReadonlyMap<string, EffectOrderModule>,
  root: string,
  newFiles: ReadonlySet<string>,
): Set<string> {
  const members = new Set<string>()
  const stack = [root]
  while (stack.length > 0) {
    const cur = side.get(stack.pop()!)
    for (const r of cur?.requests ?? []) {
      if (r.file === null || !newFiles.has(r.file) || members.has(r.file)) continue
      members.add(r.file)
      stack.push(r.file)
    }
  }
  return members
}

/** ECMA-262 evaluation trace of `root` with `members` evaluated inline and everything else opaque. */
function evaluationTrace(
  side: ReadonlyMap<string, EffectOrderModule>,
  root: string,
  members: ReadonlySet<string>,
): string[] {
  const out: string[] = []
  const visited = new Set<string>([root])
  const requested = new Set<string>()
  const evaluate = (file: string): void => {
    const mod = side.get(file)
    if (!mod) return
    for (const r of mod.requests) {
      if (r.file !== null && members.has(r.file)) {
        if (!visited.has(r.file)) {
          visited.add(r.file)
          evaluate(r.file)
        }
        continue
      }
      if (requested.has(r.id)) continue
      requested.add(r.id)
      if (r.event !== null) out.push(r.event)
    }
    out.push(...mod.effects)
  }
  evaluate(root)
  return out
}

function hasCycle(
  side: ReadonlyMap<string, EffectOrderModule>,
  nodes: ReadonlySet<string>,
): boolean {
  const state = new Map<string, 'open' | 'done'>()
  const dfs = (file: string): boolean => {
    state.set(file, 'open')
    for (const r of side.get(file)?.requests ?? []) {
      if (r.file === null || !nodes.has(r.file)) continue
      const s = state.get(r.file)
      if (s === 'open') return true
      if (s === undefined && dfs(r.file)) return true
    }
    state.set(file, 'done')
    return false
  }
  return [...nodes].some(n => !state.has(n) && dfs(n))
}

function firstDivergence(before: readonly string[], after: readonly string[]): number {
  let i = 0
  while (i < before.length && i < after.length && before[i] === after[i]) i++
  return i
}

/** Compare base vs head module-init evaluation traces (see module doc); empty result = equivalent. */
export function checkModuleInitEffectOrder(input: EffectOrderInput): EffectOrderViolation[] {
  const violations: EffectOrderViolation[] = []
  const newFiles = new Set([...input.head.keys()].filter(f => !input.base.has(f)))
  const owners = new Map<string, string[]>()
  for (const entry of [...input.base.keys()].sort()) {
    const before = evaluationTrace(input.base, entry, new Set())
    const members = input.head.has(entry)
      ? ownedNewFiles(input.head, entry, newFiles)
      : new Set<string>()
    for (const m of members) owners.set(m, [...(owners.get(m) ?? []), entry])
    const after = input.head.has(entry) ? evaluationTrace(input.head, entry, members) : []
    const split = members.size > 0 ? ` across ${entry} + ${[...members].sort().join(', ')}` : ''
    if (before.length !== after.length || before.some((k, i) => k !== after[i])) {
      violations.push({
        file: entry,
        detail: `module-init effects of ${entry} changed ES evaluation order${split} (${before.length} -> ${after.length} event(s), first divergence at #${firstDivergence(before, after)}); init order is behavior and cannot ride a Kernel-move`,
      })
      continue
    }
    if (before.length === 0 || members.size === 0) continue
    const group = new Set([entry, ...members])
    if (hasCycle(input.head, group)) {
      violations.push({
        file: entry,
        detail: `effect-bearing split of ${entry} has an import cycle${split}; cyclic evaluation order is not a provable Kernel-move (fail-closed)`,
      })
    }
    if (
      input.base.get(entry)!.hasTopLevelAwait ||
      [...group].some(f => input.head.get(f)!.hasTopLevelAwait)
    ) {
      violations.push({
        file: entry,
        detail: `effect-bearing split of ${entry} uses top-level await${split}; async module evaluation order is not a provable Kernel-move (fail-closed)`,
      })
    }
  }
  for (const file of [...newFiles].sort()) {
    const fileOwners = owners.get(file) ?? []
    if (fileOwners.length === 1) continue
    const events = evaluationTrace(input.head, file, ownedNewFiles(input.head, file, newFiles))
    if (events.length === 0) continue
    violations.push({
      file,
      detail:
        fileOwners.length === 0
          ? `new file ${file} carries ${events.length} module-init event(s) but no pre-existing touched file evaluates it; moved effects must stay in their source file's evaluation order`
          : `new file ${file} carries ${events.length} module-init event(s) and is requested by ${fileOwners.join(', ')}; shared effect-bearing files make evaluation order entry-dependent (fail-closed)`,
    })
  }
  return violations
}
