/**
 * Matched guard suites of the pre-enqueue floor: the cheap deterministic guard / ratchet tests a branch is likely to
 * trip at the merge gate, derived from the test-impact graph (no test name lists).
 *
 * Guard universe: the repo-wide guards `test-impact-repo-guards.mts` derives (always-on repository walkers, plus tests
 * whose exact reads / spawned scripts reach a repository file beyond `tests/`, or that walk any directory, `tests/` and
 * its fixture trees included: their derived edges join the graph) plus every guard suite `test-impact.ts` routes a
 * checked-in data file (baseline) to. An observer edge is a dependency.
 * A guard is matched when:
 *   - branch side: the branch touches one of its subject files (a non-`tests/` file the guard, or a `tests/` helper it
 *     reaches, imports or names by path), a file below a directory the scan says it walks (its precise `directory`
 *     edges, by containment), or its baseline (`dataFileRoute`), or the guard / its `tests/` helpers; a guard whose
 *     reach no edge bounds (`unboundedReach`: an unresolved walk root, or an opaque program such as `git ls-files`
 *     spawned over the repo) may observe any path, so any branch change matches it;
 *   - main side: the guard itself (its file, a `tests/` helper it reaches) or its baseline (a routed data-file subject,
 *     `dataFileRoute`) changed on main since the branch's fork point: a ratchet tightened after the branch forked runs
 *     against the branch's files only here.
 * A guard already in `selected` is never re-matched, so the import graph is only walked from guards the selection
 * missed (none in a FULL selection, the route-only guards in a scoped one, every guard when tests are opted out).
 * The repo-guard scan and the import graph come from the plan's shared `graphs` session: the impacted selection's
 * concrete graph already covers every fast test, so a scoped plan scans and builds them once.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import {
  dataFileRoute,
  listFastTests,
  type ImportGraph,
  type ImportGraphSession,
} from './test-impact.ts'

/** Files a diff changed: the branch's own (fork point..tip) and main's since that fork point (fork point..main). */
export interface ForkDiff {
  readonly changed: readonly string[]
  readonly mainChanged: readonly string[]
}

export interface MatchedGuards {
  /** Sorted matched guard suites (none of them in `selected`). */
  readonly tests: string[]
  /** Selection label (`''` when none matched). */
  readonly why: string
}

/** Guard suites a checked-in data file routes to (none for unrouted, referrer-traced, or FULL-routed files). */
const routedGuards = (files: readonly string[]): string[] =>
  files.flatMap(f => {
    const route = dataFileRoute(f)
    return route?.mode === 'scoped' || route?.mode === 'kernel-metadata' ? [...route.tests] : []
  })

/** `guard` plus every `tests/` module it imports (its helpers), and the non-`tests/` files those name (its subjects). */
function guardFootprint(
  forward: ImportGraph['forward'],
  guard: string,
): { own: Set<string>; subjects: Set<string> } {
  const own = new Set([guard])
  const subjects = new Set<string>()
  const stack = [guard]
  while (stack.length > 0) {
    for (const [target, kind] of forward.get(stack.pop()!) ?? []) {
      if (!target.startsWith('tests/')) subjects.add(target)
      // A `tests/` path named as data (another suite's fixture string) is no helper of this guard.
      else if (kind === 'import' && !own.has(target)) {
        own.add(target)
        stack.push(target)
      }
    }
  }
  return { own, subjects }
}

/** The guard suites under `root` that `diff` matches and `selected` lacks (see module doc). */
export function matchedGuardTests(
  root: string,
  diff: ForkDiff,
  selected: ReadonlySet<string>,
  graphs: ImportGraphSession,
): MatchedGuards {
  if (diff.changed.length + diff.mainChanged.length === 0) return { tests: [], why: '' }
  const universe = new Set(listFastTests(root).universe)
  const open = (t: string) => universe.has(t) && !selected.has(t)
  const scan = graphs.guards(root)
  // An edge guard reads (or spawns) a repository file beyond `tests/`, or walks a directory anywhere (`tests/` and
  // its fixture trees included: containment below decides); an exact `tests/` fixture read reaches no subject.
  const edgeGuards = [...scan.edges]
    .filter(([, edges]) =>
      edges.some(([target, kind]) => kind === 'directory' || !target.startsWith('tests/')),
    )
    .map(([test]) => test)
  const candidates = [...new Set([...scan.tests, ...edgeGuards])].filter(open).sort()
  const branch = new Set(routedGuards(diff.changed).filter(open))
  const main = new Set(routedGuards(diff.mainChanged).filter(open))
  if (candidates.length > 0) {
    // A branch-deleted subject is a ghost node: a guard still naming it keeps its edge.
    const ghosts = new Set(diff.changed.filter(f => !existsSync(join(root, f))))
    const forward = graphs.forwardFrom(root, candidates, true, ghosts, scan.edges)
    const changed = new Set(diff.changed)
    const mainChanged = new Set(diff.mainChanged)
    const unresolved = new Set(diff.changed.length > 0 ? scan.unboundedReach : [])
    // Containment over the scan's precise walk roots (never the coarse `graph.dirRefs` literals).
    const walksChanged = (guard: string): boolean =>
      (scan.edges.get(guard) ?? []).some(
        ([dir, kind]) => kind === 'directory' && diff.changed.some(f => f.startsWith(`${dir}/`)),
      )
    for (const guard of candidates) {
      const { own, subjects } = guardFootprint(forward, guard)
      if (
        unresolved.has(guard) ||
        walksChanged(guard) ||
        [...own, ...subjects].some(f => changed.has(f))
      )
        branch.add(guard)
      const baselineOnMain = [...subjects].some(
        f => mainChanged.has(f) && dataFileRoute(f) !== undefined,
      )
      if ([...own].some(f => mainChanged.has(f)) || baselineOnMain) main.add(guard)
    }
  }
  const tests = [...new Set([...branch, ...main])].sort()
  const why = tests.length
    ? `matched-guard: ${tests.length} suite(s) (${branch.size} branch subject/baseline, ${main.size} changed on main)`
    : ''
  return { tests, why }
}
