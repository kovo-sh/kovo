/**
 * Which fast tests a change can reach at any distance. The picker (`test-impact.ts`) runs the near ones only; this answers
 * "can this change have broken that test?" for the search for the change that broke a merge batch (`test-reach-op.mts`) and
 * for a recorded failure of another branch (`pre-enqueue-test-scope.mts`).
 *
 * It walks the picker's own links (`test-impact-links.mts`) and the possible ones, at any distance. Where a link cannot be
 * seen, the answer is yes: a test that reads files no link bounds (a repo rule test) or whose import cannot be resolved
 * counts as reached by every change, and `full` (every test counts as reached) is the answer for a file whose readers are
 * unknown.
 */
import { listFastTests } from './fast-test-inventory.mts'
import { GRAPH_CODE_ROOTS, NESTED_BUILD_INPUT_RE } from './test-impact-data-routes.mts'
import { isCodeFile } from './test-impact-graph.ts'
import { walkLinks } from './test-impact-links.mts'
import { dataFileRoute, KERNEL_MANIFEST } from './test-impact-routes.mts'
import type { ImportGraphSession } from './test-impact-session.ts'
import { computeImpactedTests, linksFor } from './test-impact.ts'

export type TestReachResult =
  | { readonly mode: 'scoped'; readonly reason: string; readonly closureTests: string[] }
  | { readonly mode: 'full'; readonly reason: string; readonly closureTests: [] }

/** Documents: nothing but a test that names one can observe it. */
const DOCUMENT_RE = /^(?:(?:docs|plans|\.agents|\.opencode)\/.+|[^/]+\.md)$/

/** Code the graph can hold. Of other code (a config file at the root) only what names it is known. */
const inCodeRoot = (f: string): boolean =>
  isCodeFile(f) && GRAPH_CODE_ROOTS.some(dir => f.startsWith(`${dir}/`))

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
    const { graph, possible } = linksFor(root, changed, graphs)
    // What no link shows: a test that a data route names, what reads the kernel's files through their manifest, and a file
    // with an import that cannot be resolved.
    const noticed = [...graph.opaque, ...(pick.kernelTouched ? [KERNEL_MANIFEST] : [])]
    for (const f of changed) {
      const route = dataFileRoute(f)
      const routed = route === undefined || route.mode === 'referrers' ? [] : route.tests
      noticed.push(...routed)
      const known =
        inCodeRoot(f) || DOCUMENT_RE.test(f) || routed.length > 0 || possible(f, true).length > 0
      // npm, Docker and the compiler find their files by place, so nobody has to name one.
      const byPlace = NESTED_BUILD_INPUT_RE.test(f) && !f.endsWith('.sh')
      if (!known || byPlace) return full(`what reads ${f} is unknown`)
    }
    const reached = new Set([
      ...walkLinks(possible, changed, undefined, noticed).keys(),
      ...(pick.kernelTouched ? pick.selectedTests : []),
      ...graphs.guards(root).tests,
    ])
    const { universe } = listFastTests(root)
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
