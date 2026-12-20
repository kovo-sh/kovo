/**
 * The repo-guard analyser's code identity: the version key of the per-host derivation cache
 * (`test-impact-repo-guards.mts`) and of the graph cache's `guards` slot (`test-impact-graph-cache.mts`).
 *
 * It covers exactly the code that decides a scan's result, never the selector around it:
 *   - `ENTRY_FILES`, hashed alone: the scan module itself (its other imports run the CLI, write the cache, size the
 *     worker fan-out, or list the universe, which the caches revalidate against the tree), and the import graph
 *     module, of which the scan calls only the leaf `isCodeFile` (the rest of its closure is the whole graph builder);
 *   - `LEAF_ROOTS` with their relative-import closure: the guard-logic leaves (the specifier folder, the syntax / fs
 *     rules, the scan assembly, the fault-isolated derivation), so a helper a leaf starts importing joins the key.
 * Hashing the scan module's full relative-import closure instead pulled in `test-impact.ts` and with it every
 * selector, dispatch and timing module: unrelated landings churned the key and cold-missed the guards slot.
 */
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript-v6'

const LIB = 'scripts/lib'
/** Hashed alone (their other imports never decide a derivation; see the module doc). */
const ENTRY_FILES = ['test-impact-repo-guards.mts', 'test-impact-graph.ts'] as const
/** Hashed with their relative-import closure. */
const LEAF_ROOTS = [
  'test-impact-repo-guards-scan.mts',
  'test-impact-url-fold.mts',
  'test-impact-guard-syntax.mts',
  'test-impact-guard-rules.mts',
  'test-impact-repo-guards-derive.mts',
] as const

export type GuardAnalyzerId =
  | { readonly kind: 'id'; readonly id: string }
  | { readonly kind: 'bypass'; readonly reason: string }

const sha = (text: string): string => createHash('sha256').update(text).digest('hex')

/**
 * The analyser identity of the checkout at `root` (its `scripts/lib/` guard modules plus the parser version); a
 * `bypass` when a covered module is not a file (fail closed: the caller recomputes).
 */
export function guardAnalyzerId(root: string): GuardAnalyzerId {
  const parts = new Map<string, string>()
  const read = (rel: string): string | null => {
    const abs = join(root, rel)
    if (!existsSync(abs) || !statSync(abs).isFile()) return null
    const text = readFileSync(abs, 'utf8')
    parts.set(rel, sha(text))
    return text
  }
  for (const name of ENTRY_FILES) {
    const rel = posix.join(LIB, name)
    if (read(rel) === null)
      return { kind: 'bypass', reason: `analyser module ${rel} is not a file` }
  }
  const closure = new Set<string>(LEAF_ROOTS.map(name => posix.join(LIB, name)))
  for (const rel of closure) {
    if (parts.has(rel)) continue
    const text = read(rel)
    if (text === null) return { kind: 'bypass', reason: `analyser module ${rel} is not a file` }
    for (const { fileName: spec } of ts.preProcessFile(text, true, true).importedFiles) {
      if (!spec.startsWith('./') && !spec.startsWith('../')) continue
      closure.add(posix.normalize(posix.join(posix.dirname(rel), spec)))
    }
  }
  const files = [...parts.keys()].sort()
  const id = sha(JSON.stringify([`typescript ${ts.version}`, ...files.map(f => [f, parts.get(f)])]))
  return { kind: 'id', id }
}
