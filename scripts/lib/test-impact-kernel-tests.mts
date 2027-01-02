/**
 * Which fast test files observe the confirmation kernel (consumer: `kernel-branch-flake-retry.mts`). Derived from the
 * selector's own import graph (`test-impact.ts`) and the kernel manifest, never from test names. A test is `kernel` when
 *   - its execution closure (the test, the code files it names by path: the programs it spawns, and their transitive
 *     `import` closure) contains a file under `KERNEL_DIRS` (`src/server/kernel/**`, `src/server/proof-kernel/**`);
 *   - the test or a program it spawns reads kernel data by path: the kernel manifest, kernel source, or the kernel
 *     corpus (`tests/parity/**`: parity, corpus and fuzzer suites), or walks a kernel tree or a directory inside one
 *     (the `check-kernel-*` static hygiene checkers walk `src/server/kernel/` or read the manifest). Walking an
 *     ANCESTOR directory (`src/`, `tests/`, the repo root) is no kernel read: every repo walker would class kernel;
 *   - the test carries the `@kernel` tag (`scripts/test-tiers.ts` header tags);
 *   - or the closure holds an opaque file (an unresolvable dynamic import: the reach is unknown).
 * Unknown is kernel: a file outside the fast-test universe, or a graph that fails to build, classes every test `kernel`.
 * Path reads count only at the test and its spawned programs: library code deeper in the closure (gate tooling naming
 * the manifest) is reached by import, and only a kernel-dir import makes that reach a kernel test.
 */
import {
  KERNEL_DIRS,
  KERNEL_MANIFEST,
  buildImportGraph,
  isCodeFile,
  listFastTests,
} from './test-impact.ts'
import type { ImportGraph } from './test-impact.ts'
import { withNamedEdges } from './test-impact-named-edges.mts'
import { readTestFileTags } from '../test-tiers.ts'

/** The kernel corpus: parity cases, pin signatures, TP scenarios (the hard-fenced `tests/parity/**` tree). */
const KERNEL_CORPUS_DIR = 'tests/parity'

export type KernelTestVerdict =
  | { readonly kind: 'kernel'; readonly why: string }
  | { readonly kind: 'non-kernel' }

const NON_KERNEL: KernelTestVerdict = Object.freeze({ kind: 'non-kernel' })
const kernel = (why: string): KernelTestVerdict => ({ kind: 'kernel', why })

const KERNEL_TREES = [...KERNEL_DIRS, KERNEL_CORPUS_DIR].map(d => `${d}/`)
const underKernelDir = (f: string): boolean => KERNEL_DIRS.some(d => f.startsWith(`${d}/`))
const isKernelData = (f: string): boolean =>
  f === KERNEL_MANIFEST || KERNEL_TREES.some(d => f.startsWith(d))
/** A directory reference reads kernel data when it is a kernel tree or inside one (never an ancestor of one). */
const dirInKernel = (dir: string): boolean => KERNEL_TREES.some(t => `${dir}/`.startsWith(t))

function dirReadsByFile(graph: ImportGraph): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const refs of [graph.dirRefs, graph.preciseDirRefs, graph.runtimeDirRefs])
    for (const [dir, readers] of refs)
      for (const r of readers) out.set(r, [...(out.get(r) ?? []), dir])
  return out
}

function verdictOf(
  root: string,
  graph: ImportGraph,
  dirReads: Map<string, string[]>,
  test: string,
): KernelTestVerdict {
  if (readTestFileTags(test, root).kernel) return kernel(`${test} is @kernel-tagged`)
  const forward = (f: string) => [...(graph.forward.get(f) ?? [])]
  const spawned = forward(test)
    .filter(([f, kind]) => kind === 'path' && isCodeFile(f))
    .map(([f]) => f)
  const readers = [test, ...spawned]
  for (const r of readers) {
    const read = forward(r).find(([f, kind]) => kind === 'path' && isKernelData(f))
    if (read) return kernel(`${r} reads ${read[0]}`)
    const walk = (dirReads.get(r) ?? []).find(dirInKernel)
    if (walk !== undefined) return kernel(`${r} walks ${walk}/`)
  }
  const seen = new Set(readers)
  const stack = [...readers]
  while (stack.length > 0) {
    const f = stack.pop() as string
    if (underKernelDir(f)) return kernel(`imports ${f}`)
    if (graph.opaque.has(f)) return kernel(`opaque dependency ${f}`)
    for (const [t, kind] of forward(f)) {
      if (kind !== 'import' || seen.has(t)) continue
      seen.add(t)
      stack.push(t)
    }
  }
  return NON_KERNEL
}

/** `test` -> its verdict for each of `tests` (repo-relative POSIX paths) in the tree at `root` (see module doc). */
export function kernelTestVerdicts(
  root: string,
  tests: readonly string[],
): ReadonlyMap<string, KernelTestVerdict> {
  const out = new Map<string, KernelTestVerdict>()
  const universe = new Set(listFastTests(root).universe)
  const known = tests.filter(t => universe.has(t))
  for (const t of tests)
    if (!universe.has(t)) out.set(t, kernel('not a fast test file (unknown reach)'))
  if (known.length === 0) return out
  let graph: ImportGraph
  try {
    graph = withNamedEdges(buildImportGraph(root, known, false, new Set(), true))
  } catch (err) {
    const why = `import graph failed: ${String((err as Error)?.message ?? err).split('\n')[0]}`
    for (const t of known) out.set(t, kernel(why))
    return out
  }
  const dirReads = dirReadsByFile(graph)
  for (const t of known) out.set(t, verdictOf(root, graph, dirReads, t))
  return out
}
