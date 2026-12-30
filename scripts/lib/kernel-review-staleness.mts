/**
 * When a passed R3-05 review goes stale (KERNEL-REVIEW-FIRST a): main has since taken a BEHAVIOURAL edit to a kernel file
 * that the branch's own kernel files are or import, directly or transitively. The reviewer judged the change against the
 * old text of that file, so the edit is reviewed again (as a delta, kernel-reviewer-sessions.mts). Format-only and
 * emit-equivalent edits on main keep the review; so does an edit no import path of the change reaches.
 *
 * Imports are read from git objects at the branch head, never the working tree. Any git failure is `unreadable`: the
 * caller treats the review as stale. Git alone settles most calls (no kernel file changed on main); only the rest asks the
 * parser (kernel-behaviour-op.mts), in one operation.
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import type { KernelBehaviourAnswer, KernelBehaviourQuestion } from './kernel-behaviour-op.mts'
import { KernelCheckUnplacedError } from './kernel-check-offload.mts'
import { KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { type PoolOpPorts, runPoolOp } from './pool-op.mts'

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

const require = createRequire(import.meta.url)

const answerOf = (v: unknown): KernelBehaviourAnswer | null => {
  const r = (v ?? {}) as { kind?: unknown; files?: unknown; reason?: unknown }
  if (r.kind === 'unreadable' && typeof r.reason === 'string')
    return { kind: 'unreadable', reason: r.reason }
  if (r.kind !== 'files' || !Array.isArray(r.files)) return null
  return r.files.every(f => typeof f === 'string') ? { kind: 'files', files: r.files } : null
}

/**
 * The parser's answer, on a pool node when this host has no packages. No answer throws KernelCheckUnplacedError: the
 * review chain settles it as the infrastructure fault `kernel-check-unplaced`, never as a pass or a stale review.
 */
function askBehaviour(
  repo: string,
  q: KernelBehaviourQuestion,
  refs: readonly string[],
  ports: PoolOpPorts,
): KernelBehaviourAnswer {
  const r = runPoolOp<KernelBehaviourAnswer>(
    {
      label: `kernel-${q.kind}`,
      script: 'scripts/lib/kernel-behaviour-op.mts',
      input: q,
      repo,
      tree: 'none',
      refs,
      waitForCapacity: true,
      timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
      here: () =>
        (
          require('./kernel-behaviour-op.mts') as typeof import('./kernel-behaviour-op.mts')
        ).kernelBehaviour(repo, q),
      decode: answerOf,
    },
    ports,
  )
  if (r.kind === 'no_verdict') throw new KernelCheckUnplacedError(r.reason)
  return r.value
}

/**
 * The `files` whose `base..head` edit (two commits of `repoRoot`) changes behaviour: neither format- nor emit-equivalent
 * (doubt = behavioural).
 */
export function behaviouralKernelFiles(
  range: { readonly repoRoot: string; readonly base: string; readonly head: string },
  files: readonly string[],
  ports: PoolOpPorts,
): readonly string[] {
  if (files.length === 0) return []
  const { repoRoot, base, head } = range
  const answer = askBehaviour(
    repoRoot,
    { kind: 'behavioural', base, head, files },
    [base, head],
    ports,
  )
  return answer.kind === 'files' ? answer.files : files
}

export function staleKernelImports(q: StalenessQuery, ports: PoolOpPorts): StaleImports {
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
  if (roots.length === 0) return read([]) // the branch changes no kernel file that could import one
  const head = git('rev-parse', '--verify', `${q.head}^{commit}`)?.trim()
  if (!head) return unreadable(`cannot resolve ${q.head}`)
  const answer = askBehaviour(
    q.repoRoot,
    { kind: 'stale', from, to, head, onMain, roots },
    [from, to, head],
    ports,
  )
  return answer.kind === 'files' ? read(answer.files) : unreadable(answer.reason)
}
