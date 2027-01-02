/**
 * The one set of links between the files of a tree: who can notice that a file changed. The picker (`test-impact.ts`)
 * walks it for `NEAR_IMPORT_STEPS` steps, the search for the change that broke a test (`test-impact-reach.mts`) without a
 * limit. One step leads from a file to
 *   - what imports it, also by a name put together at run time below a known folder;
 *   - the shell scripts that run or source it;
 *   - what names its exact path. Code that names a file and does not import it starts or reads it, itself or through a
 *     helper it hands the path to, so the name counts. A name that is only compared counts for the changed file itself;
 *   - the tests that name it, a program, without its path (`test-impact-named-programs.mts`);
 *   - the tests for which the repo rule scan (`test-impact-repo-guards.mts`) bounded a path to it;
 *   - and, from the changed file itself, the tests that name a folder above it, or that list one by that scan. A file nobody
 *     can import (shell, YAML, JSON, a Dockerfile, text, a deleted file), or that no import or path leads to
 *     (`ImportGraph.byPath`), may be found through its folder alone, so there any code counts.
 * For the search some more links are `possible`, too weak to run a test before landing: a folder named in any other code,
 * and the npm commands.
 */
import { dataFileRoute } from './test-impact-data-routes.mts'
import { buildReverseEdges, isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { NPM_ENTRY } from './test-impact-shell-entries.ts'

/**
 * How many steps from a change a test still runs before landing. Of 225 real failures that stopped a landing, 134 were at
 * most this near, at 11 % of the test work (median); one step more finds 165 at 20 %. It decides when a test runs, not what
 * is tested: GitHub runs every test on `main` minutes later.
 */
export const NEAR_IMPORT_STEPS = 3

/** Who is one step from `file`. `changed`: the file itself changed, not only something it uses. */
type LinksOf = (file: string, changed: boolean) => readonly string[]

export interface ChangeLinks {
  readonly graph: ImportGraph
  /** What the picker follows. */
  readonly sure: LinksOf
  /** `sure`, and the links that only the search for the guilty change follows. */
  readonly possible: LinksOf
}

/** The links between the files of `graph`. `runs`: the `shellRuns` of the same tree. */
export function changeLinks(
  graph: ImportGraph,
  runs: ReadonlyMap<string, readonly string[]>,
): ChangeLinks {
  const { reverse, reverseIndirect } = buildReverseEdges(graph)
  const byNpm = (file: string): boolean => walkLinks(f => runs.get(f) ?? [], [file]).has(NPM_ENTRY)
  const linksOf =
    (possible: boolean): LinksOf =>
    (file, changed) => {
      const onlyNamed = !isCodeFile(file) || !graph.byPath.has(file)
      const out = [
        ...(runs.get(file) ?? []).filter(by => by !== NPM_ENTRY),
        ...((changed ? reverse : reverseIndirect).get(file) ?? []),
      ]
      if (!changed) return out
      const counts = (by: string): boolean => onlyNamed || possible || by.startsWith('tests/')
      const topCounts = dataFileRoute(file)?.mode !== 'referrers'
      for (let i = file.lastIndexOf('/'); i > 0; i = file.lastIndexOf('/', i - 1)) {
        const dir = file.slice(0, i)
        for (const refs of [graph.dirRefs, graph.preciseDirRefs, graph.runtimeDirRefs])
          if (topCounts || dir.includes('/') || refs === graph.preciseDirRefs)
            out.push(...[...(refs.get(dir) ?? [])].filter(counts))
      }
      if (onlyNamed) out.push(...dataReaders(graph, reverse, file))
      if (possible && byNpm(file)) out.push(NPM_ENTRY)
      return out
    }
  return { graph, sure: linksOf(false), possible: linksOf(true) }
}

/**
 * Readers of a data file: files naming it by path, plus, for a `<name>.d/` drop-in, files naming its drop-in directory or
 * its sibling `<name>.json` ledger (whose loader merges every drop-in).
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

/**
 * Every file at most `steps` links from `changed`, with its distance (0: changed). `noticed`: files that notice this change
 * for a reason no link shows, one step away.
 */
export function walkLinks(
  of: LinksOf,
  changed: readonly string[],
  steps = Number.POSITIVE_INFINITY,
  noticed: Iterable<string> = [],
): ReadonlyMap<string, number> {
  const found = new Map(changed.map(f => [f, 0]))
  let frontier: readonly string[] = changed
  for (let step = 1; step <= steps && frontier.length > 0; step++) {
    const next: string[] = []
    const reach = (file: string): void => {
      if (found.has(file)) return
      found.set(file, step)
      next.push(file)
    }
    for (const file of frontier) for (const by of of(file, step === 1)) reach(by)
    if (step === 1) for (const file of noticed) reach(file)
    frontier = next
  }
  return found
}
