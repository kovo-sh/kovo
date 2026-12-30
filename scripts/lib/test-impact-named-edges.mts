/**
 * Edges the test-impact graph found but does not follow, because their literal names a file or folder without reading it
 * (consumers: `buildImportGraph`, `computeImpactedTests`, `kernelTestVerdicts`). Two rules drop one:
 *   - `named` / `namedDirRefs`: the literal is only a lookup-table key or a compared bare `'../'` (the syntax-tree proof
 *     of `test-impact-literal-use.mts`);
 *   - `ruleDirRefs`: the literal is a folder in a rule module, i.e. a module some gate static check loads by folder
 *     (`check-repo-invariants.mts`: every `scripts/static-invariants/*.mts`). The folder is the rule's own scope, and
 *     that same rule walks it in the real tree in every merge check. A registry script itself keeps its folder edges:
 *     some run on one shell branch only, or look at the diff alone (`--base`).
 * They are kept beside the graph, never forgotten: `withNamedEdges` puts every one back for the readers that must see
 * them all (a kernel diff's selection, the kernel closure, the kernel-test verdicts).
 */
import { posix } from 'node:path'
import type { ImportGraph } from './test-impact-graph.ts'

type Refs = Map<string, Set<string>>

export function addRef(into: Refs, key: string, value: string): void {
  const set = into.get(key)
  if (set) set.add(value)
  else into.set(key, new Set([value]))
}

/**
 * Moves the folder refs of rule modules out of `runtimeDirRefs` and returns them. `checks`: the scripts the gate's
 * static-check registry names; `loadedDirs`: file → the folders its non-literal `import()` sites load.
 */
export function takeRuleDirRefs(
  runtimeDirRefs: Refs,
  checks: Iterable<string>,
  loadedDirs: ReadonlyMap<string, readonly string[]>,
): Refs {
  const ruleDirs = new Set([...checks].flatMap(c => loadedDirs.get(c) ?? []))
  const taken: Refs = new Map()
  if (ruleDirs.size === 0) return taken
  for (const [dir, referrers] of runtimeDirRefs) {
    for (const r of [...referrers])
      if (ruleDirs.has(posix.dirname(r))) {
        referrers.delete(r)
        addRef(taken, dir, r)
      }
    if (referrers.size === 0) runtimeDirRefs.delete(dir)
  }
  return taken
}

/** `graph` with every dropped edge followed again (a fresh graph; `graph` is shared by other selections). */
export function withNamedEdges(graph: ImportGraph): ImportGraph {
  const forward = new Map(graph.forward)
  for (const [from, targets] of graph.named) {
    const edges = new Map(graph.forward.get(from))
    for (const t of targets) if (!edges.has(t)) edges.set(t, 'path')
    forward.set(from, edges)
  }
  const copy = (refs: ReadonlyMap<string, ReadonlySet<string>>): Refs =>
    new Map([...refs].map(([dir, referrers]) => [dir, new Set(referrers)]))
  const dirRefs = copy(graph.dirRefs)
  const runtimeDirRefs = copy(graph.runtimeDirRefs)
  for (const refs of [graph.namedDirRefs, graph.ruleDirRefs])
    for (const [dir, referrers] of refs)
      for (const r of referrers) addRef(r.startsWith('tests/') ? dirRefs : runtimeDirRefs, dir, r)
  return { ...graph, forward, dirRefs, runtimeDirRefs }
}
