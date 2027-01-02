/**
 * Runtime import cycles of the unwired-export ratchet (`scripts/check-unwired.ts`): enumeration over `src/**` and
 * canonicalization through the move ledger.
 */
import { resolveCanonicalPath, type LiveShimPooling, type PathMoveLedger } from './path-aliases.ts'
import { TEST_FILE_RE } from './unwired-model.ts'
import type { ParsedFileInfo } from './unwired-parse-cache.ts'

export function cycleNodes(cycle: string): string[] {
  const nodes = cycle.split(' -> ')
  return nodes.length > 1 ? nodes.slice(0, -1) : nodes
}

/**
 * Canonicalize a `a -> b -> a` cycle through the move ledger: every node maps to its canonical path,
 * consecutive duplicates (a collapsed pure shim -> its target) merge, and the cycle is re-rotated to
 * start at its lexicographically smallest node. Identity with an empty ledger.
 */
export function canonicalizeCycle(
  cycle: string,
  ledger: PathMoveLedger,
  pooling?: LiveShimPooling,
): string {
  if (ledger.moves.length === 0) return cycle
  // A validated live-shim group (`liveShimUntil`) collapses onto its `from`, i.e. the pre-split monolith node.
  const toNode = (n: string) => pooling?.canonicalOf.get(n) ?? resolveCanonicalPath(n, ledger)
  const mapped = cycleNodes(cycle).map(toNode)
  const collapsed = mapped.filter(
    (n, i) => mapped.length === 1 || n !== mapped[(i + mapped.length - 1) % mapped.length],
  )
  const nodes = collapsed.length > 0 ? collapsed : [mapped[0]!]
  let minIdx = 0
  for (let i = 1; i < nodes.length; i += 1) if (nodes[i]! < nodes[minIdx]!) minIdx = i
  const rotated = [...nodes.slice(minIdx), ...nodes.slice(0, minIdx)]
  return [...rotated, rotated[0]!].join(' -> ')
}

/**
 * Find all elementary runtime import cycles in `src/**` (canonicalized by rotating each cycle
 * to its lexicographically smallest file path).
 */
export function findRuntimeImportCycles(files: Map<string, ParsedFileInfo>): string[] {
  const srcNodes = [...files.keys()]
    .filter(k => k.startsWith('src/') && !TEST_FILE_RE.test(k))
    .sort()
  const srcSet = new Set(srcNodes)

  // Tarjan's SCC to isolate cyclic components cleanly.
  let counter = 0
  const index = new Map<string, number>()
  const lowlink = new Map<string, number>()
  const stack: string[] = []
  const onStack = new Set<string>()
  const sccs: string[][] = []

  const strongconnect = (v: string) => {
    index.set(v, counter)
    lowlink.set(v, counter)
    counter += 1
    stack.push(v)
    onStack.add(v)
    const deps = [...(files.get(v)?.runtimeDeps ?? [])].filter(d => srcSet.has(d)).sort()
    for (const w of deps) {
      if (!index.has(w)) {
        strongconnect(w)
        lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!))
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v)!, index.get(w)!))
      }
    }
    if (lowlink.get(v) === index.get(v)) {
      const comp: string[] = []
      while (true) {
        const w = stack.pop()!
        onStack.delete(w)
        comp.push(w)
        if (w === v) break
      }
      if (comp.length > 1) {
        sccs.push(comp.sort())
      } else if (comp.length === 1 && files.get(comp[0]!)?.runtimeDeps.has(comp[0]!)) {
        sccs.push(comp)
      }
    }
  }
  for (const node of srcNodes) {
    if (!index.has(node)) strongconnect(node)
  }

  // Enumerate canonical elementary cycles inside each SCC.
  const canonicalCycles = new Set<string>()
  for (const comp of sccs) {
    const compSet = new Set(comp)
    for (const start of comp) {
      const path: string[] = [start]
      const visited = new Set<string>([start])
      const dfs = (curr: string) => {
        if (canonicalCycles.size > 200) return
        const deps = [...(files.get(curr)?.runtimeDeps ?? [])]
          .filter(d => compSet.has(d) && d >= start)
          .sort()
        for (const next of deps) {
          if (next === start) {
            canonicalCycles.add([...path, start].join(' -> '))
          } else if (!visited.has(next)) {
            visited.add(next)
            path.push(next)
            dfs(next)
            path.pop()
            visited.delete(next)
          }
        }
      }
      dfs(start)
    }
  }
  return [...canonicalCycles].sort()
}
