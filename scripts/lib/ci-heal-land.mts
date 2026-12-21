/**
 * ci-auto-heal landing-conflict sync: merge-stream rejected a heal branch with CONFLICT because the base moved while
 * the heal worker ran. Merge the base into the heal branch with git plumbing (`merge-tree --write-tree`: no worktree,
 * rerere off) and move the branch ref by compare-and-swap, so the caller retries the landing once inside the same
 * attempt. A conflict between the heal's own change and the base is reported, never resolved here.
 */

import { existsSync, readFileSync } from 'node:fs'
import { childVerdict, type ChildExit, type InfraVerdict } from './merge-infra-verdict.mts'

/** `childExit` is required: a killed / timed-out git (status null, `code` defaulted) must never read as an answer. */
interface ExecResult {
  code: number
  stdout: string
  stderr?: string
  childExit: ChildExit
}
type Exec = (cmd: string, args: string[], opts?: { cwd: string }) => ExecResult

export type HealBranchSync =
  | { readonly kind: 'merged'; readonly from: string; readonly to: string; readonly base: string }
  | { readonly kind: 'base_already_merged'; readonly head: string; readonly base: string }
  | {
      readonly kind: 'conflict'
      readonly head: string
      readonly base: string
      readonly detail: string
    }
  | { readonly kind: 'failed'; readonly step: string; readonly detail: string }

const tail = (r: ExecResult) =>
  String(r.stderr || r.stdout || `exit ${r.code}`)
    .trim()
    .split('\n')
    .at(-1)!
    .slice(0, 200)

/**
 * Merge `base` (local `refs/heads/<base>`, merge-stream's own base) into `refs/heads/<branch>`. Every git step goes
 * through childVerdict: a spawn failure, kill or timeout is `failed` (never `conflict` / `base_already_merged`), and
 * only an exit code the step names (`parse`) is an answer.
 */
export function mergeBaseIntoHealBranch({
  exec,
  root,
  base,
  branch,
}: {
  exec: Exec
  root: string
  base: string
  branch: string
}): HealBranchSync {
  const git = <T,>(
    step: string,
    args: string[],
    parse: (code: number, r: ExecResult) => T | null,
  ): InfraVerdict<T> => {
    const r = exec('git', ['-C', root, '-c', 'rerere.enabled=false', ...args], { cwd: root })
    return childVerdict(r.childExit, `git ${step}: ${tail(r)}`, code => parse(code, r))
  }
  const failed = (step: string, v: { readonly fault: string; readonly detail: string }) =>
    ({ kind: 'failed', step, detail: `${v.fault}: ${v.detail}`.slice(0, 300) }) as const
  const sha = (code: number, r: ExecResult) => (code === 0 ? r.stdout.trim() : null)
  const ref = `refs/heads/${branch}`
  const headV = git('rev-parse-branch', ['rev-parse', '--verify', `${ref}^{commit}`], sha)
  if (headV.kind === 'inconclusive') return failed('rev-parse-branch', headV)
  const baseV = git('rev-parse-base', ['rev-parse', '--verify', `refs/heads/${base}^{commit}`], sha)
  if (baseV.kind === 'inconclusive') return failed('rev-parse-base', baseV)
  const head = headV.value
  const baseSha = baseV.value
  const ancestor = git('merge-base', ['merge-base', '--is-ancestor', baseSha, head], code =>
    code === 0 ? 'merged' : code === 1 ? 'behind' : null,
  )
  if (ancestor.kind === 'inconclusive') return failed('merge-base', ancestor)
  if (ancestor.value === 'merged') return { kind: 'base_already_merged', head, base: baseSha }
  const tree = git(
    'merge-tree',
    ['merge-tree', '--write-tree', '--name-only', '--no-messages', head, baseSha],
    (code, r) => {
      const lines = r.stdout.split('\n')
      if (code === 0) return { clean: true, tree: lines[0]!.trim(), files: '' } as const
      if (code === 1)
        return { clean: false, tree: '', files: lines.slice(1).filter(Boolean).join(' ') } as const
      return null
    },
  )
  if (tree.kind === 'inconclusive') return failed('merge-tree', tree)
  if (!tree.value.clean)
    return {
      kind: 'conflict',
      head,
      base: baseSha,
      detail: tree.value.files.slice(0, 200) || 'conflict',
    }
  const message = `Merge ${base} into ${branch} (ci-auto-heal landing-conflict retry)`
  const commit = git(
    'commit-tree',
    ['commit-tree', tree.value.tree, '-p', head, '-p', baseSha, '-m', message],
    sha,
  )
  if (commit.kind === 'inconclusive') return failed('commit-tree', commit)
  const to = commit.value
  // CAS: a branch moved meanwhile is never clobbered.
  const moved = git('update-ref', ['update-ref', '-m', message, ref, to, head], code =>
    code === 0 ? to : null,
  )
  if (moved.kind === 'inconclusive') return failed('update-ref', moved)
  return { kind: 'merged', from: head, to, base: baseSha }
}

/** A merge-stream rejection that names a verdict-flip guard failure (the heal escalates instead of retrying). */
export const VERDICT_FLIP_RE =
  /FAILED:\s*verdict[- ]flip|check-verdict-flip\b[^\n]*:\s*FAIL\b|verdict[- ]flip guard FAILED|(?:missing|without an?)\s+"?Verdict-flip\b[^\n]*trailer/

/** Bounded tail scan of merge-stream's own log for a verdict-flip rejection (never surfaced). */
export function logMentionsVerdictFlip(logPath: unknown): boolean {
  if (typeof logPath !== 'string' || !logPath || !existsSync(logPath)) return false
  try {
    const text = readFileSync(logPath, 'utf8')
    return VERDICT_FLIP_RE.test(text.slice(-256 * 1024))
  } catch {
    return false
  }
}
