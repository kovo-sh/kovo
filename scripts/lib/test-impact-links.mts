/**
 * The one set of links between the files of a tree: who can notice that a file changed. The picker (`test-impact.ts`)
 * walks it for `NEAR_IMPORT_STEPS` steps, the search for the change that broke a test (`test-impact-reach.mts`) without a
 * limit. One step leads from a file to
 *   - what imports it, also by a name put together at run time below a known folder, and code that finds it beside itself
 *     (`new URL('./x.mjs', import.meta.url)`);
 *   - the shell scripts that run or source it;
 *   - what names its path: test code, and code that starts programs. Whether it starts the file it names, or only reads or
 *     mentions it, cannot be told for certain, so every such name counts. A file nobody can import (shell, YAML, JSON, a
 *     Dockerfile, text, a deleted file) has only its name, so there any code counts;
 *   - the tests for which the repo rule scan (`test-impact-repo-guards.mts`) bounded a path to it. That scan is why such a
 *     test does not always run, so each of its paths is a link here;
 *   - and, from the changed file itself, what names a folder above it.
 * For the search some more links are `possible`, too weak to run a test before landing: a name in any other code, a bare
 * top-level folder (`'scripts'` is mostly a part of a path), and the npm commands.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { dataFileRoute } from './test-impact-data-routes.mts'
import { buildReverseEdges, isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { TEST_FILE_RE } from './test-impact-kernel-edit.mts'
import { NPM_ENTRY } from './test-impact-shell-entries.ts'

/**
 * How many import steps from a change a test still runs before landing. Of 225 real failures that stopped a landing, 116
 * were at most this near, at 8 % of the test work. It decides when a test runs, not what is tested: GitHub runs every
 * test on `main` minutes later.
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

/** Code that can start a program it names. */
const STARTS_PROGRAMS_RE = /['"](?:node:)?(?:child_process|worker_threads)['"]/

/** The links of the tree at `root`. `runs`: its `shellRuns`. */
export function changeLinks(
  root: string,
  graph: ImportGraph,
  runs: ReadonlyMap<string, readonly string[]>,
): ChangeLinks {
  const { reverse, reverseIndirect, reverseImport } = buildReverseEdges(graph)
  const starters = new Map<string, boolean>()
  const startsPrograms = (file: string): boolean => {
    let starts = starters.get(file)
    if (starts === undefined) {
      starts = STARTS_PROGRAMS_RE.test(readFileSync(resolve(root, file), 'utf8'))
      starters.set(file, starts)
    }
    return starts
  }
  const byNpm = (file: string): boolean => walkLinks(f => runs.get(f) ?? [], [file]).has(NPM_ENTRY)
  const linksOf =
    (possible: boolean): LinksOf =>
    (file, changed) => {
      const onlyNamed = !isCodeFile(file) || !graph.forward.has(file)
      // The text of a test that only uses the change is the same, so other code that names the test sees no difference.
      const anyName = onlyNamed || (possible && (changed || !TEST_FILE_RE.test(file)))
      const counts = (by: string): boolean => anyName || by.startsWith('tests/')
      const out = [
        ...(reverseImport.get(file) ?? []),
        ...(runs.get(file) ?? []).filter(by => by !== NPM_ENTRY),
        ...((changed ? reverse : reverseIndirect).get(file) ?? []).filter(
          by => counts(by) || startsPrograms(by),
        ),
      ]
      if (!changed) return out
      const topCounts = possible && dataFileRoute(file)?.mode !== 'referrers'
      for (let i = file.lastIndexOf('/'); i > 0; i = file.lastIndexOf('/', i - 1)) {
        const dir = file.slice(0, i)
        out.push(...(graph.preciseDirRefs.get(dir) ?? []))
        if (topCounts || dir.includes('/'))
          for (const refs of [graph.dirRefs, graph.runtimeDirRefs])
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
