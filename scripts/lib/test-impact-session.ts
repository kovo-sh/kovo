/**
 * One tree's test-impact session: the import-graph memo and the repo-guard scan, shared by every selection over the
 * same unchanged tree (pre-enqueue: the impacted selection and the matched-guard floor of one plan compute them
 * once). Split out of test-impact.ts.
 *
 * `forwardFrom` serves a memoised graph that already covers the requested roots: `buildImportGraph` derives each
 * file's forward edges from that file alone (given the same tree root, `concreteOnly`, ghosts and guard edges) and
 * follows the same traversal rule from every root, so a graph built over a superset of roots holds exactly the
 * forward entries a fresh build over the subset would, for every file reachable from it. Only `forward` is served
 * that way: the graph-wide fields (opaque, dirRefs, telemetry counts) are not root-independent.
 */
import { buildImportGraph, type ImportGraph } from './test-impact-graph.ts'

type RepoGuardLister = typeof import('./test-impact-repo-guards.mts').repoGuardTests
export type RepoGuardScan = ReturnType<RepoGuardLister>
type RepoGuardEdges = RepoGuardScan['edges']

/** Memoises the folded `buildImportGraph` per exact argument set, and the repo-guard scan per tree root. */
export interface ImportGraphSession {
  readonly graph: (
    root: string,
    roots: readonly string[],
    concreteOnly: boolean,
    ghosts: ReadonlySet<string>,
    guardEdges?: RepoGuardEdges,
  ) => ImportGraph
  /** Forward edges for walks from `roots`: a memoised graph covering every root, else a fresh (memoised) build. */
  readonly forwardFrom: (
    root: string,
    roots: readonly string[],
    concreteOnly: boolean,
    ghosts: ReadonlySet<string>,
    guardEdges: RepoGuardEdges,
  ) => ImportGraph['forward']
  /** `repoGuardTests(root)`, scanned once per session. */
  readonly guards: (root: string) => RepoGuardScan
  /** test-impact.ts `gateMachineryFiles()` (a whole-closure graph walk of the selector's own checkout), once per session. */
  readonly machinery: () => ReadonlySet<string>
}

/**
 * A memo scoped to its holder; the tree must not change while it is held (graphs are never mutated by readers).
 * `scanGuards`: test-impact.ts's call-site load of `repoGuardTests` (kept in that gate-machinery root so the lazily
 * loaded scanner stays gate machinery); `scanMachinery`: test-impact.ts `gateMachineryFiles` (injected: this module
 * cannot import test-impact.ts). Callers use test-impact.ts `importGraphSession()`.
 */
export function createImportGraphSession(
  scanGuards: (root: string) => RepoGuardScan,
  scanMachinery: () => ReadonlySet<string>,
): ImportGraphSession {
  const memo = new Map<string, ImportGraph>()
  /** Graphs per (tree root, concreteOnly, ghosts, guard edges): the inputs every file's forward edges depend on. */
  const families = new Map<string, ImportGraph[]>()
  const scans = new Map<string, RepoGuardScan>()
  let machinery: ReadonlySet<string> | undefined
  const familyKey = (
    root: string,
    concreteOnly: boolean,
    ghosts: ReadonlySet<string>,
    guardEdges: RepoGuardEdges | undefined,
  ): string => {
    // Cache hits and misses can change guard scan order without changing the edges.
    const sortedGuardEdges = [...(guardEdges ?? [])].sort(([a], [b]) => a.localeCompare(b))
    return JSON.stringify([root, concreteOnly, [...ghosts].sort(), sortedGuardEdges])
  }
  const graph: ImportGraphSession['graph'] = (root, roots, concreteOnly, ghosts, guardEdges) => {
    const family = familyKey(root, concreteOnly, ghosts, guardEdges)
    const key = JSON.stringify([family, roots])
    let built = memo.get(key)
    if (!built) {
      built = buildImportGraph(root, roots, concreteOnly, ghosts, true, guardEdges)
      memo.set(key, built)
      families.set(family, [...(families.get(family) ?? []), built])
    }
    return built
  }
  return {
    graph,
    forwardFrom: (root, roots, concreteOnly, ghosts, guardEdges) => {
      const family = families.get(familyKey(root, concreteOnly, ghosts, guardEdges)) ?? []
      const cover = family.find(g => roots.every(r => g.forward.has(r)))
      return (cover ?? graph(root, roots, concreteOnly, ghosts, guardEdges)).forward
    },
    guards: root => {
      let scan = scans.get(root)
      if (!scan) scans.set(root, (scan = scanGuards(root)))
      return scan
    },
    machinery: () => (machinery ??= scanMachinery()),
  }
}
