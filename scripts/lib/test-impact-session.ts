/**
 * One tree's test-impact session: its links (`test-impact-links.mts`) and its repo-guard scan, shared by every selection
 * over the same unchanged tree.
 *
 * Below the in-process memo sits the tree-SHA keyed disk tier (`test-impact-graph-cache.mts`): over a clean checkout
 * (and a clean selector checkout) the graph and repo-guard scan are read back across processes.
 */
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { buildImportGraph, isCodeFile } from './test-impact-graph.ts'
import { treeGraphCache } from './test-impact-graph-cache.mts'
import { changeLinks, type ChangeLinks } from './test-impact-links.mts'
import { SELECTOR_ROOT } from './test-impact-routes.mts'
import { shellRuns } from './test-impact-shell-entries.ts'

type RepoGuardLister = typeof import('./test-impact-repo-guards.mts').repoGuardTests
export type RepoGuardScan = ReturnType<RepoGuardLister>

export interface ImportGraphSession {
  /**
   * The links of the tree at `root`, of everything that `roots` (the fast tests and the kernel's files) and the programs of
   * its shell scripts use. `changed`: of these, a file that no longer exists keeps the links to what still names it.
   */
  readonly links: (
    root: string,
    roots: readonly string[],
    changed: readonly string[],
  ) => ChangeLinks
  /** `repoGuardTests(root)`, scanned once per session. */
  readonly guards: (root: string) => RepoGuardScan
}

/**
 * A memo scoped to its holder; the tree must not change while it is held (links are never mutated by readers).
 * `scanGuards`: test-impact.ts's lazy load of `repoGuardTests`. Callers use test-impact.ts `importGraphSession()`.
 */
export function createImportGraphSession(
  scanGuards: (root: string) => RepoGuardScan,
): ImportGraphSession {
  const memo = new Map<string, ChangeLinks>()
  const disk = treeGraphCache(process.env, SELECTOR_ROOT)
  const scans = new Map<string, RepoGuardScan>()
  const guards: ImportGraphSession['guards'] = root => {
    let scan = scans.get(root)
    if (!scan) scans.set(root, (scan = disk.guards(root, () => scanGuards(root))))
    return scan
  }
  const links: ImportGraphSession['links'] = (root, roots, changed) => {
    const gone = changed.filter(f => !existsSync(resolve(root, f))).sort()
    const key = JSON.stringify([root, gone, roots])
    let built = memo.get(key)
    if (!built) {
      const ghosts = new Set(gone)
      const runs = shellRuns(root, gone)
      const programs = [...runs.keys()].filter(f => isCodeFile(f) && !ghosts.has(f)).sort()
      const from = [...new Set([...roots, ...programs])]
      const bounded = guards(root).edges
      // Cache hits and misses can change guard scan order without changing the edges.
      const args = [gone, [...bounded].sort(([a], [b]) => a.localeCompare(b)), from]
      const graph = disk.graph(root, args, () =>
        buildImportGraph(root, from, ghosts, true, bounded),
      )
      built = changeLinks(root, graph, runs)
      memo.set(key, built)
    }
    return built
  }
  return { links, guards }
}
