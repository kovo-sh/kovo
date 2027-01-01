/**
 * The files near a change, by import steps over the graph of `test-impact-graph.ts` (consumer: `test-impact.ts`).
 *
 * One step leads from a file to the files that import it. A path that a file merely names is no link, except where the
 * name is the only link there can be:
 *   - a file nobody can import (shell, YAML, JSON, a Dockerfile, Python, text), and a changed file the graph has no node
 *     for (deleted, or imported by no test): one step leads to the files that name it, list a folder holding it, or, as
 *     a shell script, run it;
 *   - a changed file under `scripts/` or `.github/`: one step leads to the tests that name it, for instance to start it.
 */
import { buildReverseEdges, isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { shellEntries, shellEntriesRunning, type ShellEntry } from './test-impact-shell-entries.ts'

/**
 * How many import steps from a change a test still runs before landing. Of 225 real failures that stopped a landing, 116
 * were at most this near, at 8 % of the test work. It decides when a test runs, not what is tested: GitHub runs every
 * test on `main` minutes later.
 */
export const NEAR_IMPORT_STEPS = 3

const TOOLING_RE = /^(?:scripts|\.github)\//

/**
 * The files that list a folder holding `file`. A bare top-level name (`'scripts'`) is mostly a part of a path, not a
 * listing, so only a nested folder counts.
 */
function folderReaders(graph: ImportGraph, file: string): string[] {
  const out: string[] = []
  for (let i = file.lastIndexOf('/'); i > file.indexOf('/'); i = file.lastIndexOf('/', i - 1))
    for (const refs of [graph.preciseDirRefs, graph.dirRefs, graph.runtimeDirRefs])
      out.push(...(refs.get(file.slice(0, i)) ?? []))
  return out
}

/** Every file at most `NEAR_IMPORT_STEPS` from `changed`, with its distance (0: changed). `tests`: the fast tests. */
export function nearFiles(
  root: string,
  graph: ImportGraph,
  changed: readonly string[],
  tests: ReadonlySet<string>,
): ReadonlyMap<string, number> {
  const { reverse, reverseImport } = buildReverseEdges(graph)
  let shell: ShellEntry[] | undefined
  const observers = (file: string, step: number): readonly string[] => {
    const naming = reverse.get(file) ?? []
    if (!isCodeFile(file) || !graph.forward.has(file))
      return [
        ...naming,
        ...folderReaders(graph, file),
        ...shellEntriesRunning((shell ??= shellEntries(root)), file).filter(e => e.endsWith('.sh')),
      ]
    const importing = reverseImport.get(file) ?? []
    return step === 1 && TOOLING_RE.test(file)
      ? [...importing, ...naming.filter(f => tests.has(f))]
      : importing
  }
  const steps = new Map(changed.map(f => [f, 0]))
  let frontier = [...changed]
  for (let step = 1; step <= NEAR_IMPORT_STEPS; step++) {
    const next: string[] = []
    for (const file of frontier)
      for (const observer of observers(file, step))
        if (!steps.has(observer)) {
          steps.set(observer, step)
          next.push(observer)
        }
    frontier = next
  }
  return steps
}
