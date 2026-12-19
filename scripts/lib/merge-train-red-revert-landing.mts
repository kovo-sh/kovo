/**
 * Red-revert landing (merge-train-red-revert.mts step 2, split out of the 800-line module): lands the built
 * `agents/revert-<culprit8>` branch through the gate and settles what actually happened to the base.
 *
 *   - The gate verdict goes through the shared terminality classifier (merge-train-terminal-state.mts); a transient
 *     verdict (merge lock busy, base moved) is re-run within the merge-lock wait budget (QA 5f6f7f95e), and a red lock
 *     blocking it is another writer's (this attempt's own lock id is waived): fail closed, never wait behind it.
 *   - A verdict row merge-batch reported (`verdict: 'reported'`) is trusted: MERGED is landed, anything else is not.
 *   - QA bug hunt 55351bc6b: a child that left no verdict row (`verdict: 'unreported'`: killed after it pushed, OOM,
 *     crashed, `INVALID_SUMMARY rc=143`) says nothing about the base, so the base is read instead. The revert commit
 *     is a fresh commit only this attempt built, so it being an ancestor of a base ref proves the landing. Refs read:
 *     the local `<base>` always (with --push merge-batch moves it only after origin accepted the landing), plus
 *     origin's `<base>` (fetched into `refs/remotes/origin/<base>` under `LANDING_GIT_TIMEOUT_MS`) when the gate
 *     publishes there. Contained -> landed (the validated lock id is cleared as merge-batch's post-landing step would
 *     have); every ref read and none contains it -> not landed; otherwise `landing_unknown` (fail closed as unknown,
 *     never as "failed"; the revert ref is kept for the operator).
 */
import { spawnSync } from 'node:child_process'
import { clearRedLockById, readRedLock } from './main-red-lock-ownership.mts'
import { LANDING_GIT_TIMEOUT_MS } from './merge-batch-publish.mts'
import { assertNever } from './merge-infra-verdict.mts'
import {
  type MergeOutcomeState,
  type SettledMerge,
  type TransientWait,
  classifyMergeOutcome,
  settleMerge,
} from './merge-train-terminal-state.mts'

/** The revert branch's merge-batch outcome (`note`: merge-batch's reason, e.g. a foreign lock). */
export interface LandingRow {
  /** `reported`: merge-batch's own row for the branch; `unreported`: the child left none (killed / crashed). */
  readonly verdict: 'reported' | 'unreported'
  readonly status: string
  readonly sha: string
  readonly note: string
}

export type RevertLanding =
  | { readonly kind: 'landed'; readonly landedSha: string }
  | {
      readonly kind: 'failed'
      readonly reason: 'land_failed' | 'land_deadline' | 'landing_unknown'
      readonly detail: string
    }

type BaseObservation =
  | { readonly kind: 'landed'; readonly ref: string; readonly landedSha: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unknown'; readonly detail: string }

type GitRun =
  | { readonly kind: 'exit'; readonly code: number; readonly out: string; readonly err: string }
  | { readonly kind: 'fault'; readonly detail: string }

const short = (sha: string) => sha.slice(0, 8)

function git(repo: string, args: readonly string[]): GitRun {
  const r = spawnSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
    timeout: LANDING_GIT_TIMEOUT_MS,
  })
  if (r.error) return { kind: 'fault', detail: r.error.message }
  if (r.status === null) return { kind: 'fault', detail: `killed by ${r.signal ?? 'signal'}` }
  return {
    kind: 'exit',
    code: r.status,
    out: (r.stdout ?? '').trim(),
    err: (r.stderr ?? '').trim(),
  }
}

const describeRun = (r: GitRun) =>
  r.kind === 'fault' ? r.detail : `rc=${r.code} ${r.err.split('\n')[0] ?? ''}`.trim()

/** The oldest first-parent commit of `ref` containing `sha`: `sha` itself when it is on that chain (fast-forward). */
function landingCommit(repo: string, sha: string, ref: string): string {
  const fp = git(repo, [
    'rev-list',
    '--first-parent',
    '--ancestry-path',
    '--reverse',
    `${sha}..${ref}`,
  ])
  const first = fp.kind === 'exit' && fp.code === 0 ? fp.out.split('\n').find(Boolean) : undefined
  if (!first) return sha
  const parent = git(repo, ['rev-parse', '--verify', '--quiet', `${first}^1`])
  return parent.kind === 'exit' && parent.out === sha ? sha : first
}

/** Whether `sha` reached `<base>`: the local ref, and origin's when the gate publishes there. */
function observeBase(repo: string, base: string, push: boolean, sha: string): BaseObservation {
  const refs = [`refs/heads/${base}`]
  const unread: string[] = []
  if (push) {
    const tracking = `refs/remotes/origin/${base}`
    const f = git(repo, ['fetch', '--quiet', 'origin', `+refs/heads/${base}:${tracking}`])
    if (f.kind === 'exit' && f.code === 0) refs.push(tracking)
    else unread.push(`fetch origin ${base}: ${describeRun(f)}`)
  }
  for (const ref of refs) {
    const a = git(repo, ['merge-base', '--is-ancestor', sha, ref])
    if (a.kind === 'exit' && a.code === 0)
      return { kind: 'landed', ref, landedSha: landingCommit(repo, sha, ref) }
    if (a.kind !== 'exit' || a.code !== 1) unread.push(`${ref}: ${describeRun(a)}`)
  }
  return unread.length ? { kind: 'unknown', detail: unread.join('; ') } : { kind: 'absent' }
}

function revertLandingState(row: LandingRow): MergeOutcomeState {
  const s = classifyMergeOutcome({ status: row.status, mainRed: null })
  return s.kind === 'transient' && s.cause === 'red_lock' ? { kind: 'failed', status: s.status } : s
}

function notLanded(s: SettledMerge<LandingRow>, gate: string): RevertLanding {
  const note = s.outcome.note ? ` (${s.outcome.note})` : ''
  switch (s.kind) {
    case 'terminal':
      return {
        kind: 'failed',
        reason: 'land_failed',
        detail: `${gate}: ${s.outcome.status}${note}`,
      }
    case 'deadline': {
      const why = `still ${s.state.status} (${s.state.cause}) at the landing deadline`
      return { kind: 'failed', reason: 'land_deadline', detail: `${gate}: ${why}${note}` }
    }
    case 'aborted': {
      const why = `aborted while ${s.state.status} (${s.state.cause})`
      return { kind: 'failed', reason: 'land_failed', detail: `${gate}: ${why}${note}` }
    }
    default:
      return assertNever(s)
  }
}

/** Land the revert `branch` (head `sha`) through the gate and settle whether it reached `<base>`. */
export async function landRevertBranch(io: {
  readonly repo: string
  readonly base: string
  /** The gate publishes to origin (merge-batch --push resolution): origin's `<base>` is read too. */
  readonly push: boolean
  readonly lockFile: string
  readonly lockToken: string
  readonly branch: string
  readonly sha: string
  readonly runMergeBatch: (branch: string, lockToken: string) => Promise<LandingRow>
  readonly landingWait: TransientWait
  readonly log: (line: string) => void
}): Promise<RevertLanding> {
  const { repo, base, branch, sha, lockToken } = io
  const settled = await settleMerge<LandingRow>(
    async n =>
      n > 0 && readRedLock(io.lockFile)?.token !== lockToken
        ? {
            verdict: 'reported',
            status: 'RED_LOCK_CHANGED',
            sha: '',
            note: 'the validated main-red.lock was cleared or replaced',
          }
        : io.runMergeBatch(branch, lockToken),
    revertLandingState,
    io.landingWait,
    (s, n) =>
      io.log(
        `RED_REVERT_LANDING_TRANSIENT branch=${branch} status=${s.status} cause=${s.cause} attempt=${n + 1}`,
      ),
  )
  const row = settled.outcome
  if (settled.kind === 'terminal' && row.status === 'MERGED') {
    const head = git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${base}^{commit}`])
    return { kind: 'landed', landedSha: row.sha || (head.kind === 'exit' && head.out) || sha }
  }
  const gate = `merge-batch ${branch}`
  const dropRef = () => git(repo, ['update-ref', '-d', `refs/heads/${branch}`, sha]) // CAS: only our own revert ref
  if (row.verdict === 'reported') {
    dropRef()
    return notLanded(settled, gate)
  }
  const seen = observeBase(repo, base, io.push, sha)
  io.log(
    `RED_REVERT_LANDING_OBSERVED branch=${branch} sha=${short(sha)} status=${row.status} observed=${seen.kind}` +
      (seen.kind === 'landed' ? ` ref=${seen.ref} landed=${short(seen.landedSha)}` : ''),
  )
  switch (seen.kind) {
    case 'landed':
      // The gate passed before it published: clear the validated lock id as merge-batch's post-landing step would.
      if (clearRedLockById(io.lockFile, lockToken))
        io.log(`RED_REVERT_LOCK_CLEARED branch=${branch}`)
      return { kind: 'landed', landedSha: seen.landedSha }
    case 'absent':
      dropRef()
      return notLanded(settled, gate)
    case 'unknown':
      return {
        kind: 'failed',
        reason: 'landing_unknown',
        detail: `${gate}: ${row.status} left no verdict and ${base} could not be read (${seen.detail})`,
      }
    default:
      return assertNever(seen)
  }
}
