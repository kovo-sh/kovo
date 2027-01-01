/**
 * The files near a change, in steps over the graph of `test-impact-graph.ts` (consumers: `test-impact.ts`, and
 * `test-impact-reach.mts` for the links alone).
 *
 * One step leads from a file to the files that import it, and from a program to what starts it: the shell scripts that run
 * it, and the test code (`tests/`) that names its path. Nothing in the graph tells for certain whether a test starts the
 * file it names, or only reads or mentions it, so every such name counts, wherever the file lives and whatever else names
 * it. A name in other code is no link.
 *
 * A file nobody can import (shell, YAML, JSON, a Dockerfile, Python, text), and a changed file the graph has no node for
 * (deleted, or imported by no test), has only its name: one step leads to every file that names it, and from a changed one
 * also to the files that list a folder holding it.
 */
import { buildReverseEdges, isCodeFile, type ImportGraph } from './test-impact-graph.ts'
import { shellScriptsRunning } from './test-impact-shell-entries.ts'

/**
 * How many import steps from a change a test still runs before landing. Of 225 real failures that stopped a landing, 116
 * were at most this near, at 8 % of the test work. It decides when a test runs, not what is tested: GitHub runs every
 * test on `main` minutes later.
 */
export const NEAR_IMPORT_STEPS = 3

/** `buildReverseEdges`, where a shell script is one step from each file it runs. */
export function stepEdges(
  root: string,
  graph: ImportGraph,
  changed: readonly string[],
): ReturnType<typeof buildReverseEdges> {
  const edges = buildReverseEdges(graph)
  const files = new Set([...graph.forward.keys(), ...edges.reverse.keys(), ...changed])
  for (const [file, scripts] of shellScriptsRunning(root, files))
    for (const map of [edges.reverse, edges.reverseIndirect])
      map.set(file, [...(map.get(file) ?? []), ...scripts])
  return edges
}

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

/** Every file at most `NEAR_IMPORT_STEPS` from `changed`, with its distance (0: changed). */
export function nearFiles(
  root: string,
  graph: ImportGraph,
  changed: readonly string[],
): ReadonlyMap<string, number> {
  const { reverse, reverseImport } = stepEdges(root, graph, changed)
  const observers = (file: string, step: number): readonly string[] => {
    const linked = reverse.get(file) ?? []
    if (!isCodeFile(file) || !graph.forward.has(file))
      return step === 1 ? [...linked, ...folderReaders(graph, file)] : linked
    const starting = linked.filter(f => f.startsWith('tests/') || f.endsWith('.sh'))
    return [...(reverseImport.get(file) ?? []), ...starting]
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
