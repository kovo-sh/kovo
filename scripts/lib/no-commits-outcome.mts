/**
 * Typed outcome of an exit-0 implement job whose branch carries no own content (empty-implement-branch.mts). Replaces
 * the opaque `no-commits` collapse: job-done classifies the empty branch into ONE `NoCommitsOutcome` and surfaces its
 * kind in the result `detail` (`already-on-main`, `blocked-lease: …`, `blocked-missing-prereq: …`,
 * `non-repro-fp-guard: …`, `empty-unexpected: …`).
 *
 * Only `already_on_main` settles clean (exit 0: the DAG unlocks `dependsOn` dependents, the merge train is skipped
 * because the tree is already on the integration branch), and only on git facts the host checks itself, never on the
 * worker's bare claim:
 *   - `merge_resolved_to_main`: the branch has first-parent own commits AND a first-parent merge that absorbed the
 *     integration branch, and its tip tree equals the tree at its merge-base with that branch (a merge repair that
 *     resolved cleanly to the integration branch's tree);
 *   - `cited_ancestor_and_deliverable`: the worker's `ALREADY_ON_MAIN: <sha>` names a commit that is an ancestor of
 *     the job's dispatch base;
 * and in both cases the brief's `## Deliverable Check` manifest (cutover-manifest-check.mts), when declared, passes
 * on that tree. An unreadable brief, an invalid manifest, a failed check, or a git error is `empty_unexpected`
 * (exit 1, fail closed). The other stop markers only name WHY the worker stopped; they stay failures.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import {
  evaluateDeliverableCheck,
  formatDeliverableFailure,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import { integrationBranch, type ImplementBranchJob } from './empty-implement-branch.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { assertNever } from './merge-infra-verdict.mts'
import { LEASE_WIDEN_PREFIX, parseLeaseWidenRequest } from './post-merge-review-p0.mts'

export const ALREADY_ON_MAIN_PREFIX = 'ALREADY_ON_MAIN:'
export const BLOCKED_MISSING_PREREQ_PREFIX = 'BLOCKED_MISSING_PREREQ:'
export const NON_REPRO_PREFIX = 'NON_REPRO:'
/** The result `detail` of a host-verified already-on-main settlement (exit 0; the parent skips the merge train). */
export const ALREADY_ON_MAIN_DETAIL = 'already-on-main'
/** Slug of the `blocked_lease` result `detail` (`blocked-lease: <paths>`); the lease-widen retry keys on it. */
export const BLOCKED_LEASE_SLUG = 'blocked-lease'

/** True when a job-done `detail` is the `blocked_lease` outcome produced by `noCommitsResult`. */
export function isBlockedLeaseDetail(detail: string | null): boolean {
  return detail !== null && detail.startsWith(`${BLOCKED_LEASE_SLUG}: `)
}

export type AlreadyOnMainProof =
  | { readonly verifiedBy: 'merge_resolved_to_main'; readonly tip: string }
  | { readonly verifiedBy: 'cited_ancestor_and_deliverable'; readonly citedSha: string }

export type NoCommitsOutcome =
  | ({ readonly kind: 'already_on_main' } & AlreadyOnMainProof)
  | { readonly kind: 'blocked_lease'; readonly requestedPaths: readonly string[] }
  | { readonly kind: 'blocked_missing_prereq'; readonly missing: readonly string[] }
  | { readonly kind: 'non_repro_or_fp_guard'; readonly summary: string }
  | { readonly kind: 'empty_unexpected'; readonly reason: string }

type Git = (cwd: string, args: string[]) => { readonly code: number; readonly stdout: string }

/** The job-ctx fields the classifier reads; `promptFile` is the brief that may declare a `## Deliverable Check`. */
export interface NoCommitsJob extends ImplementBranchJob {
  readonly promptFile: string | null
}

export interface NoCommitsDeps {
  readonly repoRoot: string
  readonly git: Git
  readonly env: Record<string, string | undefined>
}

/** The job-done `{ exit, detail }` for an outcome: exit 0 only for host-verified `already_on_main`. */
export function noCommitsResult(o: NoCommitsOutcome): { exit: 0 | 1; detail: string } {
  const fail = (slug: string, why: string) => ({ exit: 1 as const, detail: `${slug}: ${why}` })
  switch (o.kind) {
    case 'already_on_main':
      return { exit: 0, detail: ALREADY_ON_MAIN_DETAIL }
    case 'blocked_lease':
      return fail(BLOCKED_LEASE_SLUG, o.requestedPaths.join(','))
    case 'blocked_missing_prereq':
      return fail('blocked-missing-prereq', o.missing.join(','))
    case 'non_repro_or_fp_guard':
      return fail('non-repro-fp-guard', o.summary)
    case 'empty_unexpected':
      return fail('empty-unexpected', o.reason)
    default:
      return assertNever(o)
  }
}

/** One structured `NO_COMMITS_OUTCOME` dispatch-log line. */
export function formatNoCommitsLine(stream: string, o: NoCommitsOutcome): string {
  const r = noCommitsResult(o)
  const proof =
    o.kind !== 'already_on_main'
      ? ''
      : o.verifiedBy === 'merge_resolved_to_main'
        ? ` verified_by=${o.verifiedBy} tip=${o.tip}`
        : ` verified_by=${o.verifiedBy} cited=${o.citedSha}`
  return `[kovo-dispatch] NO_COMMITS_OUTCOME job=${stream} kind=${o.kind} exit=${r.exit}${proof} detail="${r.detail}"`
}

/** Values of every `<prefix> value` line of the worker's final result (bullets and backticks tolerated). */
function markerValues(text: string, prefix: string): string[] {
  const out: string[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw
      .trim()
      .replace(/^[-*]\s+/, '')
      .replace(/^`+/, '')
    if (!line.startsWith(prefix)) continue
    const value = line.slice(prefix.length).replace(/`+$/, '').trim()
    if (value && !out.includes(value)) out.push(value)
  }
  return out
}

/**
 * Classify an empty implement branch. `resultText` is the worker's untruncated final result (RESULT marker), or null.
 * Host-verified `already_on_main` first (merge-resolved, then a cited ancestor); a claim that fails verification is
 * `empty_unexpected`, never a softer stop reason.
 */
export async function classifyNoCommits(
  job: NoCommitsJob,
  resultText: string | null,
  deps: NoCommitsDeps,
): Promise<NoCommitsOutcome> {
  const text = resultText ?? ''
  const merged = mergeResolvedTip(job, deps)
  if (merged.kind === 'resolved') {
    const check = await deliverableHolds(job, merged.tip, deps)
    if (!check.ok) return { kind: 'empty_unexpected', reason: `merge-resolved ${check.why}` }
    return { kind: 'already_on_main', verifiedBy: 'merge_resolved_to_main', tip: merged.tip }
  }
  const cited = markerValues(text, ALREADY_ON_MAIN_PREFIX)
  if (cited.length) return verifyCitedAncestor(job, cited, deps)
  const lease = parseLeaseWidenRequest(text)
  if (lease.kind === 'requested') return { kind: 'blocked_lease', requestedPaths: lease.paths }
  const missing = markerValues(text, BLOCKED_MISSING_PREREQ_PREFIX)
  if (missing.length) return { kind: 'blocked_missing_prereq', missing }
  const nonRepro = markerValues(text, NON_REPRO_PREFIX)
  if (nonRepro.length) return { kind: 'non_repro_or_fp_guard', summary: nonRepro.join('; ') }
  return {
    kind: 'empty_unexpected',
    reason: `${merged.why}; no stop marker in the final result`,
  }
}

type MergeResolved =
  | { readonly kind: 'resolved'; readonly tip: string }
  | { readonly kind: 'not_resolved'; readonly why: string }

/** Git facts of a merge repair whose tip tree is the integration branch's tree at their merge-base. */
function mergeResolvedTip(job: NoCommitsJob, { repoRoot, git }: NoCommitsDeps): MergeResolved {
  const no = (why: string): MergeResolved => ({ kind: 'not_resolved', why })
  if (!job.baseSha) return no('base-unknown')
  const tipR = git(repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${job.branch}^{commit}`,
  ])
  const tip = tipR.code === 0 ? tipR.stdout.trim() : ''
  if (!tip) return no('branch-missing')
  const count = (args: string[]) => {
    const r = git(repoRoot, [
      'rev-list',
      '--count',
      '--first-parent',
      ...args,
      `${job.baseSha}..${tip}`,
    ])
    return r.code === 0 && /^\d+$/.test(r.stdout.trim()) ? Number(r.stdout.trim()) : null
  }
  const own = count(['--no-merges'])
  const merges = count(['--merges'])
  if (own === null || merges === null) return no('rev-list-failed')
  if (own === 0) return no('no-own-commits')
  if (merges === 0) return no('no-merge-repair')
  const mb = git(repoRoot, ['merge-base', integrationBranch(job), tip])
  if (mb.code !== 0 || !mb.stdout.trim()) return no('merge-base-failed')
  if (git(repoRoot, ['diff', '--quiet', mb.stdout.trim(), tip]).code !== 0)
    return no('tip-tree-differs')
  return { kind: 'resolved', tip }
}

async function verifyCitedAncestor(
  job: NoCommitsJob,
  cited: readonly string[],
  deps: NoCommitsDeps,
): Promise<NoCommitsOutcome> {
  const bad = (reason: string): NoCommitsOutcome => ({ kind: 'empty_unexpected', reason })
  if (cited.length !== 1) return bad(`ambiguous ${ALREADY_ON_MAIN_PREFIX} (${cited.join(',')})`)
  if (!job.baseSha) return bad('already-on-main claim: dispatch base unknown')
  const claim = cited[0]!
  if (!/^[0-9a-f]{7,64}$/i.test(claim))
    return bad(`already-on-main claim: not a commit sha (${claim})`)
  const { repoRoot, git } = deps
  const r = git(repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    '--end-of-options',
    `${claim}^{commit}`,
  ])
  const sha = r.code === 0 ? r.stdout.trim() : ''
  if (!sha) return bad(`already-on-main claim: unknown commit ${claim}`)
  if (git(repoRoot, ['merge-base', '--is-ancestor', sha, job.baseSha]).code !== 0)
    return bad(`already-on-main claim: ${claim} is not an ancestor of base ${job.baseSha}`)
  const check = await deliverableHolds(job, job.baseSha, deps)
  if (!check.ok) return bad(`already-on-main claim ${claim}: ${check.why}`)
  return { kind: 'already_on_main', verifiedBy: 'cited_ancestor_and_deliverable', citedSha: sha }
}

type Check = { readonly ok: true } | { readonly ok: false; readonly why: string }

/** The brief's declared `## Deliverable Check` holds on `sha` (absent = holds; unreadable / invalid = fails). */
async function deliverableHolds(
  job: NoCommitsJob,
  sha: string,
  deps: NoCommitsDeps,
): Promise<Check> {
  if (!job.promptFile) return { ok: false, why: 'brief unknown (deliverable check unverifiable)' }
  let brief: string
  try {
    brief = readFileSync(job.promptFile, 'utf8')
  } catch (err) {
    return { ok: false, why: `brief unreadable: ${(err as NodeJS.ErrnoException)?.code ?? err}` }
  }
  const parsed = parseDeliverableCheck(brief)
  switch (parsed.kind) {
    case 'absent':
      return { ok: true }
    case 'invalid':
      return { ok: false, why: `deliverable manifest invalid: ${parsed.errors.join('; ')}` }
    case 'present':
      break
    default:
      return assertNever(parsed)
  }
  const { repoRoot, git, env } = deps
  const scratch = mkdtempSync(join(resolveKovoTmpDir(env), 'no-commits-deliverable-'))
  const wt = join(scratch, 'wt')
  try {
    const add = git(repoRoot, ['worktree', 'add', '--quiet', '--detach', wt, sha])
    if (add.code !== 0) return { ok: false, why: `deliverable checkout of ${sha} failed` }
    const failures = await evaluateDeliverableCheck(parsed.manifest, wt)
    if (failures.length === 0) return { ok: true }
    return {
      ok: false,
      why: `deliverable check failed: ${failures.map(formatDeliverableFailure).join('; ')}`,
    }
  } finally {
    git(repoRoot, ['worktree', 'remove', '--force', wt])
    rmSync(scratch, { recursive: true, force: true })
  }
}

/** The worker-facing stop-marker contract (appended to every implement worker's pre-exit checklist). */
export function formatStopMarkerChecklist(): string {
  return [
    '- Stopping with zero commits: end your final message with ONE machine-readable stop line, or the job fails as',
    '  `empty-unexpected`. The host verifies every claim with git and never trusts it bare:',
    `  - \`${ALREADY_ON_MAIN_PREFIX} <commit-sha>\` — the work is already on main; the sha must be an ancestor of`,
    '    your dispatch base and any `## Deliverable Check` in your brief must pass there, else the job fails closed.',
    `  - \`${BLOCKED_MISSING_PREREQ_PREFIX} <path-or-symbol>\` — a prerequisite this brief needs does not exist yet.`,
    `  - \`${LEASE_WIDEN_PREFIX} <repo-relative path>\` — one line per file you need beyond your lease.`,
    `  - \`${NON_REPRO_PREFIX} <one-line summary>\` — the defect does not reproduce, or a fix would add a false positive.`,
  ].join('\n')
}
