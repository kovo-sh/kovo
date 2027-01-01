/**
 * Which fast tests a change can reach at any distance. The picker (`test-impact.ts`) runs the near ones only; this answers
 * "can this change have broken that test?" for the search for the change that broke a merge batch (`test-reach-op.mts`) and
 * for a recorded failure of another branch (`pre-enqueue-test-scope.mts`).
 *
 * It knows every link the picker knows (the result holds what the picker runs for this change, beside the small set it runs
 * for any) and, at any distance, imports, named paths, listed folders, shell and npm entries. Where a link cannot be seen, the answer is yes: a test that
 * reads files no edge bounds (a repo rule test) or whose import cannot be resolved counts as reached by every change, and
 * `full` (every test counts as reached) is the answer for a file whose readers are unknown.
 */
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { listFastTests } from './fast-test-inventory.mts'
import { GRAPH_CODE_ROOTS, NESTED_BUILD_INPUT_RE } from './test-impact-data-routes.mts'
import { isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { stepEdges } from './test-impact-near.mts'
import { opaqueSelection, reverseReach, type ReachScope } from './test-impact-opaque.mts'
import { dataFileRoute, KERNEL_MANIFEST } from './test-impact-routes.mts'
import type { ImportGraphSession } from './test-impact-session.ts'
import { shellEntries, shellEntrySeeds } from './test-impact-shell-entries.ts'
import { computeImpactedTests } from './test-impact.ts'

export type TestReachResult =
  | { readonly mode: 'scoped'; readonly reason: string; readonly closureTests: string[] }
  | { readonly mode: 'full'; readonly reason: string; readonly closureTests: [] }

/** Documents: nothing but a test that names one can observe it. */
const DOCUMENT_RE = /^(?:(?:docs|plans|\.agents|\.opencode)\/.+|[^/]+\.md)$/

/** Code the graph can hold. Of other code (a config file at the root) only what names it is known. */
const inCodeRoot = (f: string): boolean =>
  isCodeFile(f) && GRAPH_CODE_ROOTS.some(dir => f.startsWith(`${dir}/`))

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
  const pick = computeImpactedTests(root, changed, { env: {}, graphs })
  if (pick.mode === 'full') return full(pick.reason)
  try {
    const { universe } = listFastTests(root)
    const ghosts = new Set(changed.filter(f => !existsSync(resolve(root, f))))
    const guards = graphs.guards(root)
    const graph = graphs.graph(root, universe, ghosts, guards.edges)
    const edges = stepEdges(root, graph, changed)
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
        inCodeRoot(f) || DOCUMENT_RE.test(f) || observers.length > 0 || edges.reverse.has(f)
      // npm, Docker and the compiler find their files by place, so nobody has to name one.
      const byPlace = NESTED_BUILD_INPUT_RE.test(f) && !f.endsWith('.sh')
      if (!known || byPlace) return full(`what reads ${f} is unknown`)
      for (const o of observers) seeds.add(o)
    }
    // What reads the kernel's files through their manifest has no edge to the files.
    if (pick.kernelTouched) seeds.add(KERNEL_MANIFEST)
    const scope: ReachScope = {
      ...edges,
      changed: seeds,
      tests: new Set(universe),
      narrow: undefined,
    }
    const reached = new Set([
      ...reverseReach(scope, seeds),
      ...pick.closureTests,
      ...(pick.kernelTouched ? pick.selectedTests : []),
      ...guards.tests,
      ...opaqueSelection(scope, graph).tests,
    ])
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
