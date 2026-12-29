/**
 * When a passed R3-05 review goes stale (KERNEL-REVIEW-FIRST a): main has since taken a BEHAVIOURAL edit to a kernel file
 * that the branch's own kernel files are or import, directly or transitively. The reviewer judged the change against the
 * old text of that file, so the edit is reviewed again (as a delta, kernel-reviewer-sessions.mts). Format-only and
 * emit-equivalent edits on main keep the review; so does an edit no import path of the change reaches.
 *
 * Imports are read from git objects at the branch head, never the working tree. Any git failure is `unreadable`: the
 * caller treats the review as stale.
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { posix } from 'node:path'
import ts from 'typescript-v6'
import { loadCodeTreeAtRef, partitionEmitEquivalentKernelFiles } from './kernel-emit-equivalence.ts'
import { partitionFormatEquivalentKernelFiles } from './kernel-format-equivalence.ts'
import { KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'

export type StaleImports =
  | {
      readonly kind: 'read'
      /** `from..to`: main's own history since the review. */
      readonly from: string
      readonly to: string
      /** Kernel files main changed behaviourally there that the branch's change is or imports ([] = still fresh). */
      readonly files: readonly string[]
    }
  | { readonly kind: 'unreadable'; readonly reason: string }

export interface StalenessQuery {
  readonly repoRoot: string
  readonly base: string
  /** The commit of main the review judged the change against. */
  readonly reviewedMain: string
  readonly head: string
  readonly kernel: ReadonlySet<string>
}

const RESOLVE_SUFFIXES = ['', '.ts', '.mts', '.tsx', '/index.ts', '/index.mts'] as const

/** `roots` plus every file of `tree` they import, directly or not (relative specifiers; `.js` names its `.ts` source). */
export function importClosure(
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
export function behaviouralKernelFiles(
  range: { readonly rootDir: string; readonly baseRef: string; readonly headRef: string },
  files: readonly string[],
): readonly string[] {
  if (files.length === 0) return []
  const { behavioral } = partitionFormatEquivalentKernelFiles({ ...range, kernelFiles: files })
  return partitionEmitEquivalentKernelFiles({ ...range, kernelFiles: behavioral }).behavioral
}

export function staleKernelImports(q: StalenessQuery): StaleImports {
  const git = (...args: string[]): string | null => {
    const r = nodeSpawnSync('git', ['-C', q.repoRoot, ...args], {
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    })
    return r.status === 0 ? r.stdout : null
  }
  const unreadable = (reason: string): StaleImports => ({ kind: 'unreadable', reason })
  const to = git('rev-parse', '--verify', `${q.base}^{commit}`)?.trim()
  if (!to) return unreadable(`cannot resolve ${q.base}`)
  const from = q.reviewedMain
  const read = (files: readonly string[]): StaleImports => ({ kind: 'read', from, to, files })
  /** Kernel code files changed in a range; the generated manifest is nobody's import. */
  const kernelChanged = (range: string): string[] | null => {
    const out = git('diff', '--name-only', '--no-renames', '-z', range)
    if (out === null) return null
    const paths = out.split('\0').filter(p => p && p !== KERNEL_MANIFEST_REL)
    return kernelLaneFilesTouched(paths, q.kernel)
  }
  const onMain = kernelChanged(`${from}..${to}`)
  if (!onMain) return unreadable(`cannot diff ${from.slice(0, 12)}..${q.base}`)
  if (onMain.length === 0) return read([])
  const roots = kernelChanged(`${to}...${q.head}`)
  if (!roots) return unreadable(`cannot diff ${q.base}...${q.head}`)
  const tree = loadCodeTreeAtRef(q.repoRoot, q.head)
  if (!tree.ok) return unreadable(tree.reason)
  const imported = importClosure(roots, tree.value)
  const range = { rootDir: q.repoRoot, baseRef: from, headRef: to }
  return read(
    behaviouralKernelFiles(
      range,
      onMain.filter(f => imported.has(f)),
    ),
  )
}
