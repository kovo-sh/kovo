/**
 * Which kernel edits of a commit range change behaviour, and which of those a branch imports: the parser half of
 * kernel-review-staleness.mts, read from git objects only. Run through pool-op.mts at the dispatcher's own code, never the
 * judged branch's copy. The formatter pin is read from this repository's `main` (kernel-format-equivalence.ts): a pool
 * node whose `main` pins another version proves nothing equivalent, which is the full review.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { loadCodeTreeAtRef, partitionEmitEquivalentKernelFiles } from './kernel-emit-equivalence.ts'
import { partitionFormatEquivalentKernelFiles } from './kernel-format-equivalence.ts'
import { poolOpMain } from './pool-op-main.mts'

export type KernelBehaviourQuestion =
  /** The `files` whose `base..head` edit changes behaviour. */
  | {
      readonly kind: 'behavioural'
      readonly base: string
      readonly head: string
      readonly files: readonly string[]
    }
  /** The kernel files main changed behaviourally in `from..to` that `roots` are or import at `head`. */
  | {
      readonly kind: 'stale'
      readonly from: string
      readonly to: string
      readonly head: string
      readonly onMain: readonly string[]
      readonly roots: readonly string[]
    }
export type KernelBehaviourAnswer =
  | { readonly kind: 'files'; readonly files: readonly string[] }
  | { readonly kind: 'unreadable'; readonly reason: string }

const RESOLVE_SUFFIXES = ['', '.ts', '.mts', '.tsx', '/index.ts', '/index.mts'] as const

/** `roots` plus every file of `tree` they import, directly or not (relative specifiers; `.js` names its `.ts` source). */
function importClosure(
  roots: readonly string[],
  tree: ReadonlyMap<string, string>,
): ReadonlySet<string> {
  const seen = new Set<string>(roots)
  const queue = [...roots]
  for (let file = queue.pop(); file !== undefined; file = queue.pop()) {
    const text = tree.get(file)
    if (text === undefined) continue // deleted at the head: it imports nothing there
    for (const { fileName } of ts.preProcessFile(text, true, true).importedFiles) {
      if (!fileName.startsWith('.')) continue
      const at = posix.join(posix.dirname(file), fileName)
      const names = [at, at.replace(/js$/, 'ts')].flatMap(p => RESOLVE_SUFFIXES.map(s => p + s))
      const target = names.find(p => tree.has(p))
      if (target === undefined || seen.has(target)) continue
      seen.add(target)
      queue.push(target)
    }
  }
  return seen
}

/** The `files` whose `baseRef..headRef` edit changes behaviour: neither format- nor emit-equivalent (doubt = behavioural). */
function behaviouralFiles(
  range: { readonly rootDir: string; readonly baseRef: string; readonly headRef: string },
  files: readonly string[],
): readonly string[] {
  if (files.length === 0) return []
  const { behavioral } = partitionFormatEquivalentKernelFiles({ ...range, kernelFiles: files })
  return partitionEmitEquivalentKernelFiles({ ...range, kernelFiles: behavioral }).behavioral
}

export function kernelBehaviour(root: string, q: KernelBehaviourQuestion): KernelBehaviourAnswer {
  if (q.kind === 'behavioural') {
    const range = { rootDir: root, baseRef: q.base, headRef: q.head }
    return { kind: 'files', files: behaviouralFiles(range, q.files) }
  }
  const tree = loadCodeTreeAtRef(root, q.head)
  if (!tree.ok) return { kind: 'unreadable', reason: tree.reason }
  const imported = importClosure(q.roots, tree.value)
  const range = { rootDir: root, baseRef: q.from, headRef: q.to }
  const files = behaviouralFiles(
    range,
    q.onMain.filter(f => imported.has(f)),
  )
  return { kind: 'files', files }
}

poolOpMain(import.meta.url, kernelBehaviour)
