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
 *   - `cited_ancestor_and_deliverable`: the worker's `ALREADY_ON_MAIN: <sha>` names a commit made after the job's
 *     dispatch base (never the base or its history) that is an ancestor of the integration branch. A CI heal job
 *     (`alreadyFixedAfterSha`) counts from the failed run's head instead: main may hold the fix before the heal's base;
 * and in both cases the same evidence: the landed commits (the branch's own commits, or the cited one) touch the
 * job's lease, and the brief's `## Deliverable Check` manifest (cutover-manifest-check.mts) passes on that tree. A
 * lease-less job or a brief without a manifest is `unverified` (exit 1): tree equality or a bare claim never settles.
 * A CI heal has no lease (any file may hold the fix), so the host proves the cited commit IS the fix: the manifest
 * fails on its first parent (which must hold the failed head) and passes on that commit and the integration branch.
 * On a host whose registry parks `local`, a manifest with `exit_commands` never runs here: each of those runs goes to a
 * pool worker through the host deliverable gate's own runner (host-deliverable-gate.mts `runPinnedDeliverableCheck`). A
 * run that was never placed, timed out or was killed (status null) proves neither green nor red.
 * An unreadable brief, an invalid manifest, a failed check, or a git error is `empty_unexpected`
 * (exit 1, fail closed). The other stop markers only name WHY the worker stopped; they stay failures.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  type DeliverableManifest,
  EXIT_COMMAND_NOT_RULED,
  manifestToWire,
  parseDeliverableCheck,
} from './cutover-manifest-check.mts'
import type { JobDoneHeavyRunner } from './job-done-offload.mts'
import type { RunResult } from './post-job-remote-offload.mts'
import { integrationBranch, type ImplementBranchJob } from './empty-implement-branch.mts'
import {
  formatWorktreeAddFailure,
  withScratchWorktree,
  type WorktreeAddFailure,
} from './with-scratch-worktree.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { LEASE_WIDEN_PREFIX, parseLeaseWidenRequest } from './post-merge-review-p0.mts'

export const ALREADY_ON_MAIN_PREFIX = 'ALREADY_ON_MAIN:'
export const BLOCKED_MISSING_PREREQ_PREFIX = 'BLOCKED_MISSING_PREREQ:'
export const NON_REPRO_PREFIX = 'NON_REPRO:'
/** The result `detail` of a host-verified already-on-main settlement (exit 0; the parent skips the merge train). */
export const ALREADY_ON_MAIN_DETAIL = 'already-on-main'
/** Slug of the `blocked_lease` result `detail` (`blocked-lease: <paths>`). */
export const BLOCKED_LEASE_SLUG = 'blocked-lease'

export type AlreadyOnMainProof =
  | { readonly verifiedBy: 'merge_resolved_to_main'; readonly tip: string }
  | { readonly verifiedBy: 'cited_ancestor_and_deliverable'; readonly citedSha: string }

export type NoCommitsOutcome =
  | ({ readonly kind: 'already_on_main' } & AlreadyOnMainProof)
  | { readonly kind: 'blocked_lease'; readonly requestedPaths: readonly string[] }
  | { readonly kind: 'blocked_missing_prereq'; readonly missing: readonly string[] }
  | { readonly kind: 'non_repro_or_fp_guard'; readonly summary: string }
  | { readonly kind: 'empty_unexpected'; readonly reason: string }
  /** An already-on-main settlement the host could not prove (no lease, no `## Deliverable Check`): exit 1. */
  | { readonly kind: 'unverified'; readonly reason: string }

type Git = (cwd: string, args: string[]) => { readonly code: number; readonly stdout: string }

/** The job-ctx fields the classifier reads; `promptFile` is the brief that may declare a `## Deliverable Check`. */
export interface NoCommitsJob extends ImplementBranchJob {
  readonly promptFile: string | null
  /** The stream's DAG lease globs (null = lease-less dispatch: an already-on-main claim stays unverified). */
  readonly lease: readonly string[] | null
  /**
   * CI heal jobs only: the failed run's head sha. A cited commit must have landed after it (instead of after `baseSha`);
   * null = every other job. A sha that does not resolve, or is not on the integration branch, fails closed.
   */
  readonly alreadyFixedAfterSha: string | null
}

export interface NoCommitsDeps {
  readonly repoRoot: string
  readonly git: Git
  readonly env: Record<string, string | undefined>
  /** Lease glob matcher (kovo-dispatch-greening.mjs `fileInLease`). */
  readonly inLease: (file: string, lease: readonly string[]) => boolean
  readonly say: (line: string) => void
  /** The heavy placement port (production: `jobDoneHeavyRunner()`). */
  readonly runHeavy: JobDoneHeavyRunner
}

/** Result `detail` slug of every failing outcome kind (`<slug>: <why>`): the one table producer and decoder share. */
const FAIL_SLUG = {
  blocked_lease: BLOCKED_LEASE_SLUG,
  blocked_missing_prereq: 'blocked-missing-prereq',
  non_repro_or_fp_guard: 'non-repro-fp-guard',
  empty_unexpected: 'empty-unexpected',
  unverified: 'unverified-already-on-main',
} as const satisfies Record<Exclude<NoCommitsOutcome['kind'], 'already_on_main'>, string>

const CITED_BEFORE_BASE_PREFIX = 'already-on-main claim: '
const CITED_BEFORE_BASE_SEPARATOR = ' is not a commit made after base '
const COMMIT_SHA = /^[0-9a-f]{7,64}$/i

/** Decode the dispatch detail that records a citation rejected for predating the dispatch base. */
export function citedBeforeBase(detail: string): { claim: string; base: string } | null {
  const prefix = `${FAIL_SLUG.empty_unexpected}: ${CITED_BEFORE_BASE_PREFIX}`
  if (!detail.startsWith(prefix)) return null
  const [claim = '', base = '', ...extra] = detail
    .slice(prefix.length)
    .split(CITED_BEFORE_BASE_SEPARATOR)
  return extra.length === 0 && COMMIT_SHA.test(claim) && COMMIT_SHA.test(base)
    ? { claim, base }
    : null
}

/** The job-done `{ exit, detail }` for an outcome: exit 0 only for host-verified `already_on_main`. */
export function noCommitsResult(o: NoCommitsOutcome): { exit: 0 | 1; detail: string } {
  const fail = (kind: keyof typeof FAIL_SLUG, why: string) => ({
    exit: 1 as const,
    detail: `${FAIL_SLUG[kind]}: ${why}`,
  })
  switch (o.kind) {
    case 'already_on_main':
      return { exit: 0, detail: ALREADY_ON_MAIN_DETAIL }
    case 'blocked_lease':
      return fail(o.kind, o.requestedPaths.join(','))
    case 'blocked_missing_prereq':
      return fail(o.kind, o.missing.join(','))
    case 'non_repro_or_fp_guard':
      return fail(o.kind, o.summary)
    case 'empty_unexpected':
    case 'unverified':
      return fail(o.kind, o.reason)
    default:
      return assertNever(o)
  }
}

/**
 * Decode a settled row's job-done `detail` (the serialized `noCommitsResult`) back to its typed outcome kind; null for a
 * detail no NoCommitsOutcome produced. Consumers switch on the kind, never on the detail string.
 */
export function noCommitsKindOfDetail(detail: string | null): NoCommitsOutcome['kind'] | null {
  if (detail === null) return null
  if (detail === ALREADY_ON_MAIN_DETAIL) return 'already_on_main'
  for (const [kind, slug] of Object.entries(FAIL_SLUG) as [keyof typeof FAIL_SLUG, string][])
    if (detail.startsWith(`${slug}: `)) return kind
  return null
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

/** The `formatNoCommitsLine` line in a dispatcher's stderr that settled `stream` already-on-main, or null. */
export function alreadyOnMainLine(stderr: string, stream: string): string | null {
  const head = `[kovo-dispatch] NO_COMMITS_OUTCOME job=${stream} kind=already_on_main exit=0 `
  return stderr.split(/\r?\n/).find(l => l.startsWith(head)) ?? null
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
    // Tree equality alone never settles a branch with own commits: the same evidence as a cited sha.
    const evidence = await alreadyOnMainEvidence(job, merged.tip, merged.ownFiles, deps)
    switch (evidence.kind) {
      case 'holds':
        return { kind: 'already_on_main', verifiedBy: 'merge_resolved_to_main', tip: merged.tip }
      case 'unverified':
        return { kind: 'unverified', reason: `merge-resolved ${evidence.why}` }
      case 'fails':
        return { kind: 'empty_unexpected', reason: `merge-resolved ${evidence.why}` }
      default:
        return assertNever(evidence)
    }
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
  | { readonly kind: 'resolved'; readonly tip: string; readonly ownFiles: readonly string[] }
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
  const ownLog = git(repoRoot, [
    'log',
    '--first-parent',
    '--no-merges',
    '--name-only',
    '--format=',
    `${job.baseSha}..${tip}`,
  ])
  if (ownLog.code !== 0) return no('own-commit-files-failed')
  return { kind: 'resolved', tip, ownFiles: [...new Set(lines(ownLog.stdout))] }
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
  if (!COMMIT_SHA.test(claim)) return bad(`already-on-main claim: not a commit sha (${claim})`)
  const { repoRoot, git } = deps
  const sha = resolveCommit(git, repoRoot, claim)
  if (!sha) return bad(`already-on-main claim: unknown commit ${claim}`)
  const into = integrationBranch(job)
  const tip = resolveCommit(git, repoRoot, into)
  if (!tip) return bad(`already-on-main claim: integration branch ${into} unresolvable`)
  if (git(repoRoot, ['merge-base', '--is-ancestor', sha, tip]).code !== 0)
    return bad(`already-on-main claim: ${claim} is not an ancestor of ${into}`)
  if (job.alreadyFixedAfterSha === null) {
    // The base and everything before it was on main when the job was dispatched: citing it proves nothing.
    if (git(repoRoot, ['merge-base', '--is-ancestor', sha, job.baseSha]).code === 0)
      return bad(`${CITED_BEFORE_BASE_PREFIX}${claim}${CITED_BEFORE_BASE_SEPARATOR}${job.baseSha}`)
  } else {
    // A CI heal: the failed head and everything before it is red (or older than the red), so it proves nothing either.
    const failed = resolveCommit(git, repoRoot, job.alreadyFixedAfterSha)
    if (!failed)
      return bad(`already-on-main claim: failed run head ${job.alreadyFixedAfterSha} unresolvable`)
    if (git(repoRoot, ['merge-base', '--is-ancestor', failed, tip]).code !== 0)
      return bad(`already-on-main claim: failed run head ${failed} is not an ancestor of ${into}`)
    // Only git's explicit "not an ancestor" (exit 1) passes; a git error is no proof.
    if (git(repoRoot, ['merge-base', '--is-ancestor', sha, failed]).code !== 1)
      return bad(`already-on-main claim: ${claim} is not a commit made after failed head ${failed}`)
    // redToGreenEvidence runs the tests on the first parent: on a side branch forked before the failed head they can
    // fail only because their code is not there yet, so that parent must hold the failed head.
    if (
      !job.lease?.length &&
      git(repoRoot, ['merge-base', '--is-ancestor', failed, `${sha}^1`]).code !== 0
    )
      return bad(
        `already-on-main claim: the first parent of ${claim} does not contain failed head ${failed} ` +
          '(cite the merge commit that landed it)',
      )
  }
  const files = git(repoRoot, ['diff', '--name-only', `${sha}^1`, sha])
  if (files.code !== 0) return bad(`already-on-main claim: diff of ${claim} failed`)
  const evidence =
    job.alreadyFixedAfterSha !== null && !job.lease?.length
      ? await redToGreenEvidence(job, sha, tip, deps)
      : await alreadyOnMainEvidence(job, tip, lines(files.stdout), deps)
  switch (evidence.kind) {
    case 'holds':
      return {
        kind: 'already_on_main',
        verifiedBy: 'cited_ancestor_and_deliverable',
        citedSha: sha,
      }
    case 'unverified':
      return { kind: 'unverified', reason: `already-on-main claim ${claim}: ${evidence.why}` }
    case 'fails':
      return bad(`already-on-main claim ${claim}: ${evidence.why}`)
    default:
      return assertNever(evidence)
  }
}

const lines = (text: string): string[] =>
  text
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean)

function resolveCommit(git: Git, repoRoot: string, rev: string): string {
  const r = git(repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    '--end-of-options',
    `${rev}^{commit}`,
  ])
  return r.code === 0 ? r.stdout.trim() : ''
}

/** Host evidence for an already-on-main settlement: proven, disproven, or not provable (never ok by default). */
type Evidence =
  | { readonly kind: 'holds' }
  /** `checked`: every failed rule was observed failing (else the host could not run or read some check). */
  | { readonly kind: 'fails'; readonly why: string; readonly checked?: true }
  | { readonly kind: 'unverified'; readonly why: string }

/**
 * The same evidence for both settlements: the landed commits touched the job's lease, AND the brief declares a
 * `## Deliverable Check` that passes on `sha`. A lease-less job or a brief without a manifest is `unverified`.
 */
async function alreadyOnMainEvidence(
  job: NoCommitsJob,
  sha: string,
  touched: readonly string[],
  deps: NoCommitsDeps,
): Promise<Evidence> {
  if (!job.lease || job.lease.length === 0)
    return { kind: 'unverified', why: 'job has no lease (lease touch unverifiable)' }
  const lease = job.lease
  if (!touched.some(f => deps.inLease(f, lease)))
    return { kind: 'fails', why: `landed commits touch no leased file (${lease.join(',')})` }
  return deliverableHolds(job, sha, deps)
}

/**
 * The evidence of a lease-less CI heal: the brief's `## Deliverable Check` (the failed run's tests) passes on `tip` and
 * on the cited `sha`, and is ruled FAIL on the first parent of `sha` (which holds the failed head: the caller checked),
 * so that commit turned it green. A test that never failed there (a flake, a GitHub-only failure, an unrelated commit)
 * settles nothing, and neither does a parent run that faulted.
 */
async function redToGreenEvidence(
  job: NoCommitsJob,
  sha: string,
  tip: string,
  deps: NoCommitsDeps,
): Promise<Evidence> {
  const parent = resolveCommit(deps.git, deps.repoRoot, `${sha}^1`)
  if (!parent) return { kind: 'fails', why: `first parent of ${sha} unresolvable` }
  const green = await deliverableHolds(job, tip, deps)
  if (green.kind !== 'holds') return green
  const before = await deliverableHolds(job, parent, deps)
  if (before.kind === 'holds')
    return {
      kind: 'fails',
      why: `deliverable check already passes before it (${parent}): not the fix`,
    }
  if (before.kind !== 'fails' || !before.checked) return before
  return sha === tip ? green : deliverableHolds(job, sha, deps)
}

/** The brief's declared `## Deliverable Check` holds on `sha` (absent = unverified; unreadable / invalid = fails). */
async function deliverableHolds(
  job: NoCommitsJob,
  sha: string,
  deps: NoCommitsDeps,
): Promise<Evidence> {
  if (!job.promptFile)
    return { kind: 'fails', why: 'brief unknown (deliverable check unverifiable)' }
  let brief: string
  try {
    brief = readFileSync(job.promptFile, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code ?? err
    return { kind: 'fails', why: `brief unreadable: ${code}` }
  }
  const parsed = parseDeliverableCheck(brief)
  switch (parsed.kind) {
    case 'absent':
      return { kind: 'unverified', why: 'brief declares no ## Deliverable Check' }
    case 'invalid':
      return { kind: 'fails', why: `deliverable manifest invalid: ${parsed.errors.join('; ')}` }
    case 'present':
      break
    default:
      return assertNever(parsed)
  }
  const { manifest } = parsed
  let run: RunResult | WorktreeAddFailure
  // Whether the checker that ran marks an exit command that never ran to its own exit (EXIT_COMMAND_NOT_RULED).
  let marksUnruled = true
  // Loaded here, never at the top: its placement graph (run-batch.mjs, top-level await) imports this module back.
  const hostGate = await import('./host-deliverable-gate.mts')
  if (hostGate.deliverableLeavesHost(deps.env)) {
    const base = hostGate.pinnedCheckerBase(deps.repoRoot, sha, deps.git)
    if (!base)
      return { kind: 'fails', why: `no merge-base of main and ${sha}: no base checker to pin` }
    // The node runs the checker of `base`; one older than the marker reports a killed test like a failed one.
    const marker = ['grep', '-q', '-F', '-e', EXIT_COMMAND_NOT_RULED, base, '--', CHECKER_RULES]
    marksUnruled = deps.git(deps.repoRoot, marker).code === 0
    run = hostGate.runPinnedDeliverableCheck({ sha, base, stream: job.branch, manifest }, deps)
  } else run = checkHere(manifest, sha, deps)
  if ('failed' in run)
    return {
      kind: 'fails',
      why: `deliverable checkout of ${sha} failed: ${formatWorktreeAddFailure(run)}`,
    }
  if (run.status === 0) return { kind: 'holds' }
  const failed = lines(run.stderr)
    .filter(l => /\bDELIVERABLE_[A-Z_]+\b/.test(l))
    .map(l => l.replace(/^\[check-cutover-manifest\]\s*/, ''))
  const why = failed.length
    ? failed.join('; ')
    : `exit=${run.status ?? 'none'} ${lines(run.stderr).slice(-6).join(' | ')}`.trim()
  const failure = { kind: 'fails', why: `deliverable check failed: ${why}` } as const
  const ruled = failed.length > 0 && !failed.some(l => l.includes(EXIT_COMMAND_NOT_RULED))
  if (run.status !== 1 || !ruled) return failure
  return marksUnruled
    ? { ...failure, checked: true }
    : {
        ...failure,
        why: `${failure.why} (its checker predates ${EXIT_COMMAND_NOT_RULED}: no proof of red)`,
      }
}

/**
 * The dispatcher's own checker CLI on a scratch checkout of `sha` with the installed dependencies linked (exit_commands
 * may run node / tsx). withScratchWorktree is synchronous: the check runs as one child process.
 */
function checkHere(
  manifest: DeliverableManifest,
  sha: string,
  { repoRoot, git, env }: NoCommitsDeps,
): RunResult | WorktreeAddFailure {
  const b64 = Buffer.from(JSON.stringify(manifestToWire(manifest)), 'utf8').toString('base64')
  const scratch = { repoRoot, sha, env, git, prefix: 'no-commits-deliverable-' }
  return withScratchWorktree(scratch, (wt, runEnv): RunResult => {
    const { NODE_TEST_CONTEXT: _parent, ...childEnv } = runEnv
    const args = [DELIVERABLE_CHECKER, '--manifest-b64', b64, '--repo', wt]
    const r = spawnSync(process.execPath, args, {
      cwd: wt,
      env: childEnv,
      encoding: 'utf8',
      maxBuffer: CHECKER_MAX_BUFFER_BYTES,
    })
    const fault = r.error?.message ?? (r.signal ? `killed by ${r.signal}` : '')
    return {
      status: r.error ? null : r.status,
      stdout: String(r.stdout ?? ''),
      stderr: [r.stderr, fault].filter(Boolean).join('\n'),
    }
  })
}

/** The checker module that writes EXIT_COMMAND_NOT_RULED. */
const CHECKER_RULES = 'scripts/lib/cutover-manifest-check.mts'
const DELIVERABLE_CHECKER = fileURLToPath(new URL('../check-cutover-manifest.mts', import.meta.url))
/** spawnSync capture ceiling of the checker child (overflow = spawn error = fails closed). */
const CHECKER_MAX_BUFFER_BYTES = 64 << 20

/** The worker-facing stop-marker contract (appended to every implement worker's pre-exit checklist). */
export function formatStopMarkerChecklist(): string {
  return [
    '- Stopping with zero commits: end your final message with ONE machine-readable stop line, or the job fails as',
    '  `empty-unexpected`. The host verifies every claim with git and never trusts it bare:',
    `  - \`${ALREADY_ON_MAIN_PREFIX} <commit-sha>\` — the work landed on main after your dispatch base; the sha must`,
    "    touch your lease and your brief's `## Deliverable Check` must pass on main, else the job fails closed.",
    `  - \`${BLOCKED_MISSING_PREREQ_PREFIX} <path-or-symbol>\` — a prerequisite this brief needs does not exist yet.`,
    `  - \`${LEASE_WIDEN_PREFIX} <repo-relative path>\` — one line per file you need beyond your lease.`,
    `  - \`${NON_REPRO_PREFIX} <one-line summary>\` — the defect does not reproduce, or a fix would add a false positive.`,
  ].join('\n')
}
