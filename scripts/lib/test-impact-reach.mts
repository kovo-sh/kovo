/**
 * Which fast tests a change can reach at any distance. The picker (`test-impact.ts`) runs the near ones only; this answers
 * "can this change have broken that test?" for the search for the change that broke a merge batch (`test-reach-op.mts`) and
 * for a recorded failure of another branch (`pre-enqueue-test-scope.mts`).
 *
 * Every edge of the graph counts: imports, named paths, listed folders, shell and npm entries. `full`: the reach is
 * unknown, so every test counts as reached.
 */
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { listFastTests } from './fast-test-inventory.mts'
import { buildReverseEdges, isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { reverseReach } from './test-impact-opaque.mts'
import { dataFileRoute, everyTestCause } from './test-impact-routes.mts'
import type { ImportGraphSession } from './test-impact-session.ts'
import { shellEntries, shellEntrySeeds } from './test-impact-shell-entries.ts'

export type TestReachResult =
  | { readonly mode: 'scoped'; readonly reason: string; readonly closureTests: string[] }
  | { readonly mode: 'full'; readonly reason: string; readonly closureTests: [] }

/** Documents: nothing but a test that names one can observe it. */
const DOCUMENT_RE = /^(?:(?:docs|plans|\.agents|\.opencode)\/.+|[^/]+\.md)$/

/**
 * Readers of a `scripts/` data JSON: files naming it by path, plus, for a `<name>.d/` drop-in, files naming its
 * drop-in directory or its sibling `<name>.json` ledger (whose loader merges every drop-in). A flat `scripts/*.json`
 * never takes the `scripts/` directory's walkers (every gate script).
 */
export function dataReaders(
  graph: ImportGraph,
  reverse: ReadonlyMap<string, readonly string[]>,
  f: string,
): string[] {
  const dir = f.slice(0, f.lastIndexOf('/'))
  const out = new Set(reverse.get(f) ?? [])
  if (dir.endsWith('.d')) {
    for (const r of reverse.get(`${dir.slice(0, -2)}.json`) ?? []) out.add(r)
    for (const refs of [graph.preciseDirRefs, graph.dirRefs, graph.runtimeDirRefs])
      for (const r of refs.get(dir) ?? []) out.add(r)
  }
  return [...out]
}

/** The fast tests of the checkout `root` that `changed` (repo-relative paths) can reach. Never throws. */
export function reachedTests(
  root: string,
  changed: readonly string[],
  graphs: ImportGraphSession,
): TestReachResult {
  const full = (reason: string): TestReachResult => ({ mode: 'full', reason, closureTests: [] })
  const everyTest = everyTestCause(changed)
  if (everyTest !== undefined) return full(everyTest)
  try {
    const { universe } = listFastTests(root)
    const tests = new Set(universe)
    const ghosts = new Set(changed.filter(f => !existsSync(resolve(root, f))))
    const graph = graphs.graph(root, universe, ghosts, graphs.guards(root).edges)
    const edges = buildReverseEdges(graph)
    const entries = shellEntries(root)
    const seeds = new Set<string>(changed)
    for (const f of changed) {
      const route = dataFileRoute(f)
      const observers =
        route?.mode === 'referrers'
          ? dataReaders(graph, edges.reverse, f)
          : [graph.preciseDirRefs, graph.dirRefs, graph.runtimeDirRefs].flatMap(refs =>
              [...refs].flatMap(([dir, readers]) => (f.startsWith(`${dir}/`) ? [...readers] : [])),
            )
      observers.push(...shellEntrySeeds(entries, f))
      if (route !== undefined && route.mode !== 'referrers') observers.push(...route.tests)
      const known =
        isCodeFile(f) || DOCUMENT_RE.test(f) || observers.length > 0 || edges.reverse.has(f)
      if (!known) return full(`nothing names or reads ${f}`)
      for (const o of observers) seeds.add(o)
    }
    const reached = reverseReach({ ...edges, changed: seeds, tests, narrow: undefined }, seeds)
    const closureTests = universe.filter(t => reached.has(t))
    return {
      mode: 'scoped',
      reason: `reaches ${closureTests.length}/${universe.length} fast tests`,
      closureTests,
    }
  } catch (err) {
    return full(`graph builder error: ${err instanceof Error ? err.message : String(err)}`)
  }
}
