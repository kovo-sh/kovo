/**
 * Git facts the merge train reads off a branch head: its lane facts (`branchLaneFacts`), whether a premerge Opus
 * review note covers it (`verifyPremergeReview`, fail closed), and whether landings push (`trainPush`).
 */
import { KERNEL_MANIFEST_REL, isTrainSpecialPath as isKernelPath } from './kernel-lane.mts'
import { parseKernelManifest } from './kovo-dispatch-kernel-review-lane.mts'
import { landingNeedsDocker } from './docker-landing-lane.mts'
import { trainGit } from './merge-infra-git.mts'
import { claimedP0sOf } from './merge-train-claimed-p0s.mts'
import * as lane from './merge-train-priority.mts'
import { SHA_RE, log } from './merge-train-queue-store.mts'
import { parseKvLines } from './merge-train-red-lock.mts'

export const PREMERGE_NOTES_REF = 'refs/notes/premerge-opus-review'
const PLACEHOLDER_REVIEWERS: ReadonlySet<string> = new Set([
  '',
  'self',
  'tbd',
  'none',
  'claude',
  'opus',
  'unknown',
])

/** Trimmed stdout of one read-only git run; a faulted run (no exit status of its own) reads as not `ok`, like a non-zero exit. */
export function gitOut(
  repo: string,
  args: readonly string[],
): { readonly ok: boolean; readonly out: string } {
  const run = trainGit(repo, args, process.env)
  if (run.kind === 'fault') return { ok: false, out: '' }
  return { ok: run.code === 0, out: run.stdout.trim() }
}

export const mainHead = (repo: string): string =>
  gitOut(repo, ['rev-parse', '--verify', '--quiet', 'refs/heads/main^{commit}']).out
function changedPaths(repo: string, range: string): string[] | null {
  const diff = gitOut(repo, ['diff', '--name-only', '--no-renames', '-z', range])
  return diff.ok ? diff.out.split('\0').filter(Boolean) : null
}

/**
 * Lane facts from the real `base...head` diff: `nonKernel` (fast lane), `trainTooling` (a non-kernel diff wholly
 * inside the merge-train tooling set: a requested `critical` is admitted, `lane.admitTicketLane`), `needsDocker` (its
 * landing runs a live-Docker suite: merge-stream.sh `run_docker_fidelity` decides; null: git could not say) and
 * `claimedP0s` (the `Fixes-post-merge:` / `Closes-post-review:` ids of the `base..head` commits: an open one rides critical).
 * Every enqueuer of a real head computes them here (the DAG landing, the queue CLI, merge-train-requeue-moved-head.mts).
 */
export function branchLaneFacts(
  repo: string,
  base: string,
  head: string,
): {
  readonly nonKernel: boolean
  readonly trainTooling: boolean
  readonly needsDocker: boolean | null
  readonly claimedP0s: readonly string[]
} {
  const changed = changedPaths(repo, `${base}...${head}`)
  const nonKernel = isNonKernelBranch(repo, base, head, changed)
  return {
    nonKernel,
    trainTooling: nonKernel && lane.isTrainToolingDiff(changed),
    needsDocker: branchNeedsDocker(repo, base, head),
    claimedP0s: claimedP0sOf(repo, base, head),
  }
}

/** The branch's own diff (from its merge base, never what main gained since) decides. */
function branchNeedsDocker(repo: string, base: string, head: string): boolean | null {
  const from = gitOut(repo, ['merge-base', base, head]).out
  const v = landingNeedsDocker(repo, from, head, process.env)
  if (v.kind === 'conclusive') return v.value === 'needs_docker'
  log(`could not tell whether ${head.slice(0, 8)} needs Docker: ${v.detail}`)
  return null
}

function isNonKernelBranch(
  repo: string,
  base: string,
  head: string,
  changed: readonly string[] | null,
): changed is readonly string[] {
  if (!changed || changed.some(isKernelPath)) return false
  const branchBase = gitOut(repo, ['merge-base', base, head]).out
  try {
    return [base, branchBase, head].every(ref => {
      const manifest = gitOut(repo, ['show', `${ref}:${KERNEL_MANIFEST_REL}`])
      if (!manifest.ok) return false
      const files = parseKernelManifest(manifest.out)
      return !changed.some(path => files.has(path))
    })
  } catch (err) {
    log(`could not classify ${head.slice(0, 8)} as non-kernel: ${(err as Error).message}`)
    return false
  }
}

export function formatPremergeReviewNote({
  verdict = 'PASS',
  tree,
  base,
  reviewer,
}: {
  readonly verdict?: string
  readonly tree: string
  readonly base: string
  readonly reviewer: string
}): string {
  return `premerge-opus-review/v1\nverdict=${verdict}\ntree=${tree}\nbase=${base}\nreviewer=${reviewer}\n`
}

/**
 * May merge-batch skip the per-branch Opus seam review for `branchSha` merged onto `baseSha`? Fail-closed:
 * only a concrete PASS note whose `tree=` is exactly `branchSha^{tree}` and whose `base=` is exactly
 * `baseSha` (and, when the queue ticket names one, whose commit equals `opusReviewSha`) qualifies.
 */
export function verifyPremergeReview({
  repo,
  branchSha,
  baseSha,
  opusReviewSha = null,
}: {
  readonly repo: string
  readonly branchSha: string
  readonly baseSha: string
  readonly opusReviewSha?: string | null
}): { readonly ok: boolean; readonly reason: string } {
  if (!SHA_RE.test(String(branchSha || '')) || !SHA_RE.test(String(baseSha || '')))
    return { ok: false, reason: 'non-sha input' }
  if (opusReviewSha && opusReviewSha !== branchSha)
    return { ok: false, reason: `ticket reviewed ${opusReviewSha.slice(0, 8)}, head moved` }
  const note = gitOut(repo, ['notes', `--ref=${PREMERGE_NOTES_REF}`, 'show', branchSha])
  if (!note.ok || !note.out) return { ok: false, reason: 'no premerge review note' }
  const n = parseKvLines(note.out)
  if (n.verdict !== 'PASS') return { ok: false, reason: `note verdict ${n.verdict || 'missing'}` }
  const reviewer = String(n.reviewer || '').toLowerCase()
  if (PLACEHOLDER_REVIEWERS.has(reviewer) || /[<>\s]/.test(reviewer))
    return { ok: false, reason: 'placeholder reviewer id' }
  const tree = gitOut(repo, ['rev-parse', '--verify', '--quiet', `${branchSha}^{tree}`]).out
  if (!SHA_RE.test(tree) || n.tree !== tree)
    return { ok: false, reason: 'note tree SHA does not match branch tree' }
  if (n.base !== baseSha) return { ok: false, reason: 'note base SHA does not match merge base' }
  return { ok: true, reason: `premerge review ${n.reviewer}` }
}

/** Train landings push <base> to origin by default: explicit `--push`/`--no-push` wins, else push unless
 *  KOVO_MERGE_NO_PUSH=1 or the repo has no `origin` remote (hermetic local repos stay push-free). */
export function trainPush(
  opts: { readonly push?: boolean | null; readonly repo?: string },
  env: Record<string, string | undefined> = process.env,
): boolean {
  if (typeof opts.push === 'boolean') return opts.push
  if (!opts.repo || env.KOVO_MERGE_NO_PUSH === '1') return false
  return gitOut(opts.repo, ['remote', 'get-url', 'origin']).ok
}
