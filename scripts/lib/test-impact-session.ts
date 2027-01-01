/**
 * One tree's test-impact session: the import-graph memo and the repo-guard scan, shared by every selection over the
 * same unchanged tree. Split out of test-impact.ts.
 *
 * Below the in-process memo sits the tree-SHA keyed disk tier (`test-impact-graph-cache.mts`): over a clean checkout
 * (and a clean selector checkout) the graph and repo-guard scan are read back across processes.
 */
import { buildImportGraph, type ImportGraph } from './test-impact-graph.ts'
import { treeGraphCache } from './test-impact-graph-cache.mts'
import { SELECTOR_ROOT } from './test-impact-routes.mts'

type RepoGuardLister = typeof import('./test-impact-repo-guards.mts').repoGuardTests
export type RepoGuardScan = ReturnType<RepoGuardLister>
type RepoGuardEdges = RepoGuardScan['edges']

/** Memoises the folded `buildImportGraph` per exact argument set, and the repo-guard scan per tree root. */
export interface ImportGraphSession {
  readonly graph: (
    root: string,
    roots: readonly string[],
    ghosts: ReadonlySet<string>,
    guardEdges?: RepoGuardEdges,
  ) => ImportGraph
  /** `repoGuardTests(root)`, scanned once per session. */
  readonly guards: (root: string) => RepoGuardScan
}

/**
 * A memo scoped to its holder; the tree must not change while it is held (graphs are never mutated by readers).
 * `scanGuards`: test-impact.ts's lazy load of `repoGuardTests`. Callers use test-impact.ts `importGraphSession()`.
 */
export function createImportGraphSession(
  scanGuards: (root: string) => RepoGuardScan,
): ImportGraphSession {
  const memo = new Map<string, ImportGraph>()
  const disk = treeGraphCache(process.env, SELECTOR_ROOT)
  const scans = new Map<string, RepoGuardScan>()
  /** Every input a file's forward edges depend on except the tree itself (the disk tier keys that by tree SHA). */
  const treeArgs = (
    ghosts: ReadonlySet<string>,
    guardEdges: RepoGuardEdges | undefined,
  ): unknown => {
    // Cache hits and misses can change guard scan order without changing the edges.
    const sortedGuardEdges = [...(guardEdges ?? [])].sort(([a], [b]) => a.localeCompare(b))
    return [[...ghosts].sort(), sortedGuardEdges]
  }
  const graph: ImportGraphSession['graph'] = (root, roots, ghosts, guardEdges) => {
    const args = [treeArgs(ghosts, guardEdges), roots]
    const key = JSON.stringify([root, args])
    let built = memo.get(key)
    if (!built) {
      built = disk.graph(root, args, () => buildImportGraph(root, roots, ghosts, true, guardEdges))
      memo.set(key, built)
    }
    return built
  }
  return {
    graph,
    guards: root => {
      let scan = scans.get(root)
      if (!scan) scans.set(root, (scan = disk.guards(root, () => scanGuards(root))))
      return scan
    },
  }
}
