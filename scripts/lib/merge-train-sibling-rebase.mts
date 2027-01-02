/**
 * Train-side sibling rebase (operator decision TRAIN-SPEED: d). When one branch of a batch lands, a sibling the
 * batch settled CONFLICT_DEFERRED ("conflicts with an earlier batch branch") would otherwise be re-queued until
 * the MAX_ATTEMPTS re-queue budget runs out. Wraps the consumer's settlement (merge-batch.mjs
 * `runQueuedBatch` queue adapter), outside any worktree a worker owns, for every CONFLICT_DEFERRED row whose
 * ticket is still the claimed head:
 *
 *   - `git merge-tree --write-tree <main> <sibling>` (rerere never applies; merge drivers do):
 *     clean -> `git commit-tree -p <main> -p <sibling>` (the exact tree the batch preflight composes);
 *     only GENERATED_JSON_REGISTRY files conflict -> the shared generated-JSON resolver
 *     (merge-train-manifest-conflict.mts, a detached worktree under the kovo tmp dir, never /tmp) — never for a
 *     kernel-lane branch (`src/server/kernel/**`, manifest files, the manifest itself): those only get a clean merge
 *     and otherwise keep the queue's own verdict, unless the resolver judges the files cannot be regenerated: that is
 *     a conflict with main like any other (one such branch was claimed five times in 78 minutes before its repair);
 *     any other conflict -> settle the ticket failed CONFLICT_DEFERRED at once (`markFailed`), so the orphan sweep
 *     dispatches its repair now instead of after the re-queue budget. Only a resolution that ran and named a verdict
 *     (a `violation`, merge-infra-verdict fault table) is that conflict; one that named none (unplaced offload, spawn error, timeout, kill, worktree setup:
 *     `infra_fault`) settles through the queue's infra-fault path instead (the row becomes an `outcome: 'infra_fault'`
 *     row for merge-infra-verdict `settleRow`: re-queued with the attempt refunded, bounded by RETRY_BUDGET). Every
 *     git step runs through merge-infra-git.mts: an exit git does not document as that command's verdict (or a
 *     kill / spawn failure) is that same `infra_fault`, never a conflict or a kept queue verdict.
 *   - The rebase is decided BEFORE the consumer's own settlement publishes anything, while the ticket is still the
 *     consumer's unsettled `in_flight` claim (never a reader-visible verdict). A rebased head is published under the
 *     queue lock — the ticket must still be (branch, sha) and `in_flight`, then `git update-ref refs/heads/<branch>
 *     <new> <old>` compare-and-swaps the ref — and a fast-fail is settled `failed` the same way, so the settlement
 *     that follows skips both (stale) and a `failed` a reader (DAG ticket waiter, orphan sweep) can observe is final:
 *     an already settled ticket is never resurrected. A third-party ref move aborts safely with nothing changed; so
 *     does a branch checked out in some worktree (a dispatcher's own, usually), which bars only the ref move: its real
 *     conflict is settled `failed` like any other, or the ticket would conflict again in every later batch. The ticket keeps its priority and FIFO position, its attempts
 *     reset, review attestations bound to the old head drop, and it records `trainRebase { from, to, onto }` so
 *     ticket waiters (merge-train-dag-wait.mts) follow the new head. Like every re-queue it writes one `requeues` row
 *     (cause `conflict`: the batch's CONFLICT_DEFERRED verdict) and clears `refusedHead` (merge-train-first-enqueue.mts).
 *   - A sibling that merges onto `<main>` but cannot be moved (checked out), or already contains it, conflicted only with
 *     a batch mate: re-queued as it is and never charged. If the mate lands, its next conflict is one with main.
 *
 * Log lines (stderr):
 * `TRAIN_SIBLING_REBASE branch=<b> outcome=<rebased|failed|infra_fault|batch_mate|kept> from=<sha> [to=<sha>] reason=..`.
 */
import { partitionKernelMembers } from './merge-batch-kernel-isolation.mts'
import { identityEnv } from './merge-batch-landing.mts'
import {
  mainConflictMessage,
  SIBLING_REBASE_TAG,
  unresolvedConflictMessage,
} from './merge-conflict-message.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { type FaultOutcome, faultOutcome } from './merge-infra-verdict.mts'
import { carryFirstEnqueue } from './merge-train-first-enqueue.mts'
import { MERGE_STATUS } from './merge-status.mts'
import {
  isGeneratedJsonOnlyConflict,
  resolveManifestConflictDetached,
} from './merge-train-manifest-conflict.mts'
import type { BatchRow, QueueClaim, Settled } from './merge-train-speculative.mts'

type Env = Record<string, string | undefined>

/** The queue primitives the consumer settles with (merge-train-queue.mjs), handed in by merge-batch.mjs. */
export interface SiblingRebaseQueue {
  readonly withQueue: <T>(file: string, mutate: (q: { entries: QueueEntry[] }) => T) => T
  readonly markFailed: (
    branch: string,
    sha: string,
    opts: { file: string; status: string; reason: string; mainSha: string },
  ) => boolean
}

/** The only ticket state a sibling rebase may replace: the consumer's own claim, before its settlement publishes. */
const UNSETTLED_CLAIM_STATE = 'in_flight'

interface QueueEntry {
  branch: string
  sha: string
  state: string
  status: string | null
  trainRebase?: { from: string[]; to: string; onto: string; at: string } | null
  [field: string]: unknown
}

type InfraOutcome = Extract<FaultOutcome, { readonly kind: 'infra_fault' }>

type Rebase =
  | { readonly kind: 'rebased'; readonly to: string; readonly how: string }
  | { readonly kind: 'failed'; readonly reason: string }
  | { readonly kind: 'infra_fault'; readonly outcome: InfraOutcome; readonly reason: string }
  /** Its conflict was with a batch mate alone: re-queued as it is, no attempt spent (CONFLICT_BATCH_MATE). */
  | { readonly kind: 'batch_mate'; readonly reason: string }
  | { readonly kind: 'kept'; readonly reason: string }

const short = (sha: string) => sha.slice(0, 12)

/** One git run -> its exit when it is one of `codes` (git's documented verdicts for it), else its infra fault. */
const git = (repo: string, args: readonly string[], env: Env, codes: readonly number[]) =>
  gitVerdict(trainGit(repo, args, env), `git ${args[0] ?? ''}`, codes)

/** A git step that named no verdict: retried through the queue's infra-fault path, never the conflict verdict. */
const noVerdict = (outcome: InfraOutcome): Rebase => ({
  kind: 'infra_fault',
  outcome,
  reason: `git named no verdict: ${outcome.detail}`,
})

/** True unless the branch provably touches no kernel-lane path (unreadable manifest / diff = kernel). */
const isKernelBranch = (repo: string, mainSha: string, sha: string) =>
  partitionKernelMembers({ repo, baseSha: mainSha, tip: mainSha, members: [{ sha }] }).kernel
    .length > 0

/** Worktree path that has `branch` checked out, else ''; the infra fault when the listing named no verdict. */
function checkedOutAt(repo: string, branch: string, env: Env): string | InfraOutcome {
  const r = git(repo, ['worktree', 'list', '--porcelain'], env, [0])
  if (r.kind !== 'verdict') return r
  let path = ''
  for (const line of r.stdout.trim().split('\n')) {
    if (line.startsWith('worktree ')) path = line.slice('worktree '.length)
    else if (line === `branch refs/heads/${branch}`) return path
  }
  return ''
}

/**
 * Compose the sibling onto `mainSha`: a clean or registry-resolved merge commit, else the conflict verdict. A `holder`
 * (the worktree that has the branch checked out) only bars moving the ref: a real conflict is still that verdict.
 */
function composeOnMain(
  repo: string,
  claim: QueueClaim,
  mainSha: string,
  holder: string,
  env: Env,
): Rebase {
  const held = `branch checked out at ${holder}`
  const message = `Merge ${claim.branch} onto main ${short(mainSha)} (merge-train sibling rebase)`
  // merge-tree --write-tree: 0 clean, 1 conflicts; any other end is an infra fault, never the conflict verdict.
  const mt = git(
    repo,
    ['merge-tree', '--write-tree', '--name-only', '--no-messages', mainSha, claim.sha],
    env,
    [0, 1],
  )
  if (mt.kind !== 'verdict') return noVerdict(mt)
  const [tree = '', ...rest] = mt.stdout.trim().split('\n')
  if (mt.code === 0) {
    if (holder) return { kind: 'batch_mate', reason: `merges onto main ${short(mainSha)}; ${held}` }
    const commit = ['commit-tree', tree, '-p', mainSha, '-p', claim.sha, '-m', message]
    const c = git(repo, commit, env, [0])
    return c.kind === 'verdict'
      ? { kind: 'rebased', to: c.stdout.trim(), how: 'clean' }
      : noVerdict(c)
  }
  if (!/^[0-9a-f]{40,64}$/.test(tree))
    return { kind: 'kept', reason: `merge-tree printed no tree: ${mt.stderr.trim() || 'exit 1'}` }
  const files = [...new Set(rest.filter(Boolean))]
  const conflict = mainConflictMessage(short(mainSha), files)
  if (!isGeneratedJsonOnlyConflict(files)) return { kind: 'failed', reason: conflict }
  // Either bars publishing the resolution, never judging it: files that cannot be regenerated conflict in every batch.
  const barred = holder
    ? held
    : isKernelBranch(repo, mainSha, claim.sha)
      ? `kernel-lane branch: no regen resolution (${conflict})`
      : ''
  const r = resolveManifestConflictDetached({
    repo,
    head: mainSha,
    branch: { name: claim.branch, sha: claim.sha },
    message,
    env,
  })
  if (r.ok && barred) return { kind: 'kept', reason: barred }
  if (r.ok) return { kind: 'rebased', to: r.sha, how: `regen:${files.join(',')}` }
  // Through the fault table: only a violation (or a content-class fault) is the conflict verdict.
  const o = r.outcome.kind === 'violation' ? r.outcome : faultOutcome(r.outcome.fault, r.reason)
  switch (o.kind) {
    case 'violation':
      return {
        kind: 'failed',
        reason: unresolvedConflictMessage(conflict, 'failed', r.reason),
      }
    case 'infra_fault':
      return {
        kind: 'infra_fault',
        outcome: o,
        reason: unresolvedConflictMessage(conflict, 'named no verdict', r.reason),
      }
    default: {
      const never: never = o
      return { kind: 'kept', reason: `unknown resolution outcome ${JSON.stringify(never)}` }
    }
  }
}

/**
 * Under the queue lock: the ticket must still be (branch, oldSha) and the consumer's unsettled claim, then the branch
 * ref CAS old -> new; only a successful CAS re-queues the ticket at the new head. Returns '' or the abort reason.
 */
function publishRebase(
  queue: SiblingRebaseQueue,
  repo: string,
  file: string,
  claim: QueueClaim,
  to: string,
  mainSha: string,
  env: Env,
): string {
  return queue.withQueue(file, q => {
    const e = q.entries.find(x => x.branch === claim.branch)
    if (!e || e.sha !== claim.sha || e.state !== UNSETTLED_CLAIM_STATE)
      return `ticket moved (sha=${e ? short(e.sha) : 'none'} state=${e?.state ?? 'none'})`
    const cas = git(
      repo,
      [
        'update-ref',
        '-m',
        'merge-train sibling rebase',
        `refs/heads/${claim.branch}`,
        to,
        claim.sha,
      ],
      env,
      [0],
    )
    // update-ref documents exit 0 only: any other end aborts with nothing published (the ref may have moved).
    if (cas.kind !== 'verdict') return `ref CAS failed (moved by a third party?): ${cas.detail}`
    const at = new Date().toISOString()
    const prior = e.trainRebase?.to === e.sha ? e.trainRebase.from : []
    // First-enqueue-to-land: this re-queue is the batch's CONFLICT_DEFERRED verdict on the claimed head, never a
    // pre-enqueue refusal noted while it was in flight (merge-train-first-enqueue.mts).
    const verdict = { ...e, status: MERGE_STATUS.CONFLICT_DEFERRED, refusedHead: null }
    const req = { sha: to, at, flake: false, repair: false, checkAskedAt: null } // the rebase runs no check
    const first = carryFirstEnqueue(verdict, req)
    Object.assign(e, {
      ...first,
      refusedHead: null,
      sha: to,
      state: 'queued',
      attempts: 0,
      infraFaults: 0, // the old head's faults are not the new head's (RETRY_BUDGET is per head)
      status: null,
      reason: `merge-train rebased ${short(claim.sha)} onto main ${short(mainSha)}`,
      logPath: null,
      failure: null,
      failedMainSha: null,
      claimedBy: null,
      claimedAt: null,
      // Attestations bound to the old head drop; the new head is re-gated (and re-reviewed) normally.
      preflightVerified: false,
      opusReviewSha: null,
      skipPreflightReview: e.skipPreflightReview === true && !isKernelBranch(repo, mainSha, to),
      trainRebase: { from: [...prior, claim.sha], to, onto: mainSha, at },
      updatedAt: at,
    })
    return ''
  })
}

/** The merge-batch wire fields of an infra-fault row (merge-infra-verdict `settleRow` reads outcome / fault / sha). */
const infraRow = (r: Extract<Rebase, { kind: 'infra_fault' }>, sha: string) => ({
  status: MERGE_STATUS.CONFLICT_DEFERRED,
  outcome: r.outcome.kind,
  fault: r.outcome.fault,
  sha,
  note: r.reason,
})

/** The uncharged row of a sibling whose conflict was with a batch mate alone. */
const mateRow = (reason: string) => ({
  status: MERGE_STATUS.CONFLICT_BATCH_MATE,
  note: `conflicts only with a branch of its batch: ${reason}`,
})

function rebaseOne(
  claim: QueueClaim,
  opts: { queue: SiblingRebaseQueue; repo: string; file: string; mainSha: string; env: Env },
): Rebase {
  const { repo, mainSha, env } = opts
  // rev-parse --verify --quiet: 0 the tip, 1 no such branch; any other end is an infra fault.
  const tipRun = git(
    repo,
    ['rev-parse', '--verify', '--quiet', `refs/heads/${claim.branch}^{commit}`],
    env,
    [0, 1],
  )
  if (tipRun.kind !== 'verdict') return noVerdict(tipRun)
  const tip = tipRun.code === 0 ? tipRun.stdout.trim() : ''
  if (tip !== claim.sha)
    return { kind: 'kept', reason: `branch ref moved to ${tip ? short(tip) : 'none'}` }
  const holder = checkedOutAt(repo, claim.branch, env)
  if (typeof holder !== 'string') return noVerdict(holder)
  const contained = git(repo, ['merge-base', '--is-ancestor', mainSha, claim.sha], env, [0, 1])
  if (contained.kind !== 'verdict') return noVerdict(contained)
  if (contained.code === 0)
    return { kind: 'batch_mate', reason: `already contains main ${short(mainSha)}` }
  const composed = composeOnMain(repo, claim, mainSha, holder, env)
  if (composed.kind !== 'rebased') return composed
  const abort = publishRebase(opts.queue, repo, opts.file, claim, composed.to, mainSha, env)
  return abort ? { kind: 'kept', reason: abort } : composed
}

/**
 * Rebase every CONFLICT_DEFERRED sibling of a batch pass onto `mainSha` (see the module comment), THEN run the
 * consumer's own settlement (`settle`, merge-train-settlement.mts applyBatchResults) over `results` with each infra-faulted
 * sibling's row rewritten to an `infra_fault` row, and return its buckets with each rebased / fast-failed branch moved
 * to its real bucket (the settlement found it already published: stale).
 */
export function rebaseConflictSiblings(
  claims: readonly QueueClaim[],
  results: readonly BatchRow[],
  settle: (results: readonly BatchRow[]) => Settled,
  opts: {
    readonly queue: SiblingRebaseQueue
    readonly repo: string
    readonly file: string
    readonly mainSha: string
    readonly log: (line: string) => void
  },
): Settled {
  const deferred = new Set(
    results.filter(r => r.status === MERGE_STATUS.CONFLICT_DEFERRED).map(r => r.branch),
  )
  const candidates = claims.filter(c => deferred.has(c.branch))
  if (!candidates.length || !/^[0-9a-f]{40,64}$/.test(opts.mainSha)) return settle(results)
  const env: Env = { ...process.env, ...identityEnv(opts.repo, process.env) }
  const published = new Map<string, 'requeued' | 'failed'>()
  const rewritten = new Map<string, BatchRow>()
  for (const c of candidates) {
    let r: Rebase
    try {
      r = rebaseOne(c, { ...opts, env })
    } catch (err) {
      r = {
        kind: 'kept',
        reason: `error: ${String((err as Error)?.message ?? err).split('\n')[0]}`,
      }
    }
    if (r.kind === 'failed') {
      const ok = opts.queue.markFailed(c.branch, c.sha, {
        file: opts.file,
        status: MERGE_STATUS.CONFLICT_DEFERRED,
        reason: r.reason,
        mainSha: opts.mainSha,
      })
      if (ok) published.set(c.branch, 'failed')
    } else if (r.kind === 'rebased') published.set(c.branch, 'requeued')
    else if (r.kind === 'infra_fault') {
      // The queue's own infra-fault settlement (settleRow): charged to this head, re-queued without an attempt.
      const row = results.find(x => x.branch === c.branch)
      rewritten.set(c.branch, { ...row, branch: c.branch, ...infraRow(r, c.sha) })
    } else if (r.kind === 'batch_mate') {
      const row = results.find(x => x.branch === c.branch)
      rewritten.set(c.branch, { ...row, branch: c.branch, ...mateRow(r.reason) })
    }
    const to = r.kind === 'rebased' ? ` to=${r.to}` : ''
    const why = r.kind === 'rebased' ? r.how : r.reason
    opts.log(
      `${SIBLING_REBASE_TAG} branch=${c.branch} outcome=${r.kind} from=${c.sha}${to} reason=${why}`,
    )
  }
  const settled = settle(rewritten.size ? results.map(x => rewritten.get(x.branch) ?? x) : results)
  if (!published.size) return settled
  const keep = (list: readonly string[]) => list.filter(b => !published.has(b))
  const into = (bucket: 'requeued' | 'failed') =>
    [...published].filter(([, to]) => to === bucket).map(([b]) => b)
  return {
    ...settled,
    requeued: [...keep(settled.requeued), ...into('requeued')],
    failed: [...keep(settled.failed), ...into('failed')],
    stale: keep(settled.stale),
  }
}
