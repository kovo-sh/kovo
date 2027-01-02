/**
 * Red-revert landing (merge-train-red-revert.mts step 2, split out of the 800-line module): lands the built
 * `agents/revert-<culprit8>` branch through the gate and settles what actually happened to the base.
 *
 *   - The gate verdict goes through the shared terminality classifier (merge-train-terminal-state.mts); a transient
 *     verdict (merge lock busy, base moved) is re-run within the merge-lock wait budget (QA 5f6f7f95e), and a red lock
 *     blocking it is another writer's (this attempt's own lock id is waived): fail closed, never wait behind it.
 *   - A verdict row merge-batch reported (`verdict: 'reported'`) is trusted: MERGED is landed, anything else is not.
 *     A row that is no verdict on the revert (`rowFault`: origin down at the push, ref lock busy) fails as `fault`,
 *     which the caller retries after its backoff.
 *   - QA bug hunt 55351bc6b: a child that left no verdict row (`verdict: 'unreported'`: killed after it pushed, OOM,
 *     crashed, `INVALID_SUMMARY rc=143`) says nothing about the base, so the base is read instead. The revert commit
 *     is a fresh commit only this attempt built, so it being an ancestor of a base ref proves the landing. Refs read:
 *     the local `<base>` always (with --push merge-batch moves it only after origin accepted the landing), plus
 *     origin's `<base>` (fetched into `refs/remotes/origin/<base>` under `LANDING_GIT_TIMEOUT_MS`) when the gate
 *     publishes there. Contained -> landed; every ref read and none contains it -> `fault` (`rowlessFault`, shared
 *     with red fix-forward): the gate judged nothing, so the caller retries it after its backoff; otherwise
 *     `landing_unknown` (fail closed as unknown, never as "failed"; the revert ref is kept for the operator).
 *   - `proveOwedRedLock`: both red lanes' one proof of the lock that is still there on main's current head.
 */
import { readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseMergeBatchResultV1 } from './harness-contracts.mts'
import { hostSystem, macWords, readMacCommands } from './host-counters.mts'
import { type RedLock, ciHealMayWaiveRedLock, readRedLock } from './main-red-lock-ownership.mts'
import { redLockProofDue } from './main-red-lock-proof.mts'
import { LANDING_GIT_TIMEOUT_MS, pushFaultKind } from './merge-batch-publish.mts'
import { readLandingPushIncident } from './merge-batch-push-incident.mts'
import { batchLandingArgs, type TrainRemoteGate } from './merge-batch-ticket-landing.mts'
import { spawnGroup } from './merge-queue-consumer.mts'
import { type GitRun, trainGit } from './merge-infra-git.mts'
import { assertNever, type InfraFault } from './merge-infra-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { namedReds, parseRedLock } from './merge-train-red-lock.mts'
import { readProcCmdline } from './merge-train-stall.mts'
import {
  type MergeOutcomeState,
  type SettledMerge,
  type TransientWait,
  classifyMergeOutcome,
  settleMerge,
} from './merge-train-terminal-state.mts'

/** The revert branch's merge-batch outcome. */
export type LandingRow =
  /** merge-batch's own row for the branch (`note`: its reason, e.g. a foreign lock). */
  | {
      readonly verdict: 'reported'
      readonly status: string
      readonly sha: string
      readonly note: string
      /** Why the row is no verdict on the revert (an infra fault, `rowFault`); null: it is one. */
      readonly fault: string | null
    }
  /** The child left no row (killed / crashed): never a verdict on the revert (`rowlessFault`). */
  | { readonly verdict: 'unreported'; readonly status: string }

/** Whether the lock `owns` accepts was cleared: only once everything it names passes on the landed `sha`. */
export type ClearProvenLock = (owns: (cur: RedLock) => boolean, sha: string) => Promise<boolean>

export type RevertLanding =
  | { readonly kind: 'landed'; readonly landedSha: string }
  /** Every test the gate failed is red on `<base>` too (the lock now names them): no verdict on this revert. */
  | { readonly kind: 'main_red'; readonly detail: string }
  | {
      readonly kind: 'failed'
      /** `fault`: infrastructure refused the landing, so the lock's revert is rebuilt and retried. */
      readonly reason: 'land_failed' | 'land_deadline' | 'landing_unknown' | 'fault'
      readonly detail: string
    }

/** merge-batch's own verdict row for the gated branch (the parsed row keeps `outcome` / `fault` / `logPath` at runtime). */
export interface MergeBatchRow {
  readonly branch: string
  readonly status: string
  readonly sha: string
  readonly note?: string
}

/** One lock-waiving gate child: its row for the branch, or (killed / crashed / invalid summary) none. */
export type WaivedGate =
  | { readonly kind: 'reported'; readonly row: MergeBatchRow }
  | { readonly kind: 'unreported'; readonly status: string }

/** A gate that named no verdict: its child left no row, or never ran (`threw`). */
export type RowlessGate =
  | Extract<WaivedGate, { kind: 'unreported' }>
  | { readonly kind: 'threw'; readonly detail: string }

/** The infra fault a gate without a row settles as, in both red lanes: it judged nothing, so it is retried. */
export const rowlessFault = (
  gate: RowlessGate,
): { readonly fault: InfraFault; readonly note: string } =>
  gate.kind === 'threw'
    ? { fault: 'spawn', note: gate.detail }
    : { fault: 'no_verdict', note: gate.status }

const MERGE_BATCH_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-batch.mjs')

/**
 * The ONE lock-waiving landing through the normal gate (red-revert and red fix-forward):
 * `merge-batch.mjs <branch> --pin <branch>=<sha> --base <base> --remote-gate auto|off [--train-queue <file>]
 * --clear-red-lock-if <lockToken> --push|--no-push --json`, run off-loop through the consumer's process-group spawner (`abortSignal` SIGTERMs the gate's whole
 * group). `sha` is the head the caller checked: merge-batch gates exactly it, so a push to the branch after that check
 * never lands under the waived lock (a `sha` no longer on the branch: MISSING naming the branch's head, nothing gated;
 * merge-batch-pin.mts). merge-batch waives / clears (on a landing) only the lock whose id is still `lockToken`; any
 * other lock blocks it. A spawn failure throws (no verdict).
 */
export async function runWaivingMergeBatch(
  o: {
    readonly repo: string
    readonly base: string
    readonly remoteGate: TrainRemoteGate
    readonly push: boolean
    /** The claim's merge-train queue (`--train-queue`: a drop mid-gate never publishes); null: an unticketed branch. */
    readonly trainQueueFile: string | null
    readonly env: Record<string, string | undefined>
    readonly abortSignal: AbortSignal
  },
  branch: string,
  sha: string,
  lockToken: string,
): Promise<WaivedGate> {
  const args = [MERGE_BATCH_SCRIPT, branch, '--pin', `${branch}=${sha}`, '--base', o.base]
  args.push(...batchLandingArgs(o))
  if (o.trainQueueFile !== null) args.push('--train-queue', o.trainQueueFile)
  args.push('--clear-red-lock-if', lockToken, '--json')
  const r = await spawnGroup(process.execPath, args, {
    cwd: o.repo,
    env: o.env,
    abort: o.abortSignal,
  })
  if (r.exit.kind === 'spawn_error') throw new Error(`spawn merge-batch: ${r.exit.message}`)
  const parsed = parseMergeBatchResultV1(r.output)
  const row = parsed.ok ? parsed.value.results.find(x => x.branch === branch) : undefined
  if (row) return { kind: 'reported', row }
  const status = parsed.ok ? 'UNRESOLVED' : `INVALID_SUMMARY rc=${r.code} ${parsed.reason}`
  return { kind: 'unreported', status }
}

/**
 * A gate of `branch` pinned to `sha` (`runWaivingMergeBatch`) is running on this host. It leads its own process group, so
 * it can outlive a consumer that was killed, and land the branch later. On macOS the pin is looked for among the words of
 * the joined arguments. A pin holds no space, so a running gate is always found; the same word inside a longer argument
 * counts as a gate too, which only makes the caller wait. A process table that cannot be read throws.
 */
export function pinnedGateRuns(branch: string, sha: string): boolean {
  const pin = `${branch}=${sha}`
  if (hostSystem() === 'darwin')
    return [...readMacCommands().values()].some(p => p.own && macWords(p.args).includes(pin))
  return readdirSync('/proc').some(
    pid => /^\d+$/.test(pid) && readProcCmdline(Number(pid))?.includes(pin),
  )
}

/**
 * The infra fault behind merge-batch's row for the revert, or null when the row judges the revert itself. An
 * `infra_fault` row says so. `FF_FAILED` means the gate passed and only the publish was refused: a verdict when origin's
 * push protection or our private-content guard refused this branch's content (merge-batch's typed push incident), else a
 * fault of the host or of origin, whatever kind the row carries (a busy ref lock or a long outage is a `violation` there so that a ticket spends
 * an attempt; a revert has no attempts, and `main` stays red until it lands).
 */
export function rowFault(row: MergeBatchRow, stateDir: string): string | null {
  const raw = row as { readonly outcome?: unknown; readonly fault?: unknown }
  if (raw.outcome === 'infra_fault') return String(raw.fault ?? 'setup')
  if (row.status !== MERGE_STATUS.FF_FAILED) return null
  const push = readLandingPushIncident(stateDir)
  if (push === null) return 'ref_update'
  const content = pushFaultKind(push.reason) === 'push_protection'
  return content && push.branches.includes(row.branch) ? null : push.reason
}

export type BaseObservation =
  | { readonly kind: 'landed'; readonly ref: string; readonly landedSha: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unknown'; readonly detail: string }

const short = (sha: string) => sha.slice(0, 8)

/** A git run under the landing's registered bound; a kill / spawn failure is a `fault`, never an exit code. */
const git = (repo: string, args: readonly string[]): GitRun =>
  trainGit(repo, args, process.env, LANDING_GIT_TIMEOUT_MS)
const out = (r: GitRun) => (r.kind === 'exited' ? r.stdout.trim() : '')

const describeRun = (r: GitRun) =>
  r.kind === 'fault' ? r.detail : `rc=${r.code} ${r.stderr.trim().split('\n')[0] ?? ''}`.trim()

/** Delete `branch` only while it is still at `sha`, a revert that did not land; false: git left it there, or cannot say. */
export function dropRevertBranch(repo: string, branch: string, sha: string): boolean {
  const ref = `refs/heads/${branch}`
  git(repo, ['update-ref', '-d', ref, sha])
  const left = git(repo, ['rev-parse', '--verify', '--quiet', ref]) // exit 1: no such ref
  return left.kind === 'exited' && left.code <= 1 && out(left) !== sha
}

/**
 * `process.env` under which git flushes the objects it writes. By default it flushes only refs: a power cut could then
 * keep a ledger entry or a branch that names a revert commit which is gone, and nobody could read whether that landed.
 */
export function durableGitEnv(): Record<string, string | undefined> {
  const n = Number(process.env.GIT_CONFIG_COUNT || 0)
  return {
    ...process.env,
    [`GIT_CONFIG_KEY_${n}`]: 'core.fsync',
    [`GIT_CONFIG_VALUE_${n}`]: 'committed',
    // git's default everywhere but on macOS, where it only hands the data to the disk, which may still lose it.
    [`GIT_CONFIG_KEY_${n + 1}`]: 'core.fsyncMethod',
    [`GIT_CONFIG_VALUE_${n + 1}`]: 'fsync',
    GIT_CONFIG_COUNT: String(n + 2),
  }
}

/** The oldest first-parent commit of `ref` containing `sha`: `sha` itself when it is on that chain (fast-forward). */
function landingCommit(repo: string, sha: string, ref: string): string {
  const fp = git(repo, [
    'rev-list',
    '--first-parent',
    '--ancestry-path',
    '--reverse',
    `${sha}..${ref}`,
  ])
  const first =
    fp.kind === 'exited' && fp.code === 0 ? out(fp).split('\n').find(Boolean) : undefined
  if (!first) return sha
  const parent = git(repo, ['rev-parse', '--verify', '--quiet', `${first}^1`])
  return parent.kind === 'exited' && out(parent) === sha ? sha : first
}

const trackingRef = (base: string) => `refs/remotes/origin/${base}`

/** Fetch origin's `<base>` into its tracking ref; the fault, or null. */
function fetchBase(repo: string, base: string): string | null {
  const f = git(repo, ['fetch', '--quiet', 'origin', `+refs/heads/${base}:${trackingRef(base)}`])
  return f.kind === 'exited' && f.code === 0 ? null : `fetch origin ${base}: ${describeRun(f)}`
}

/**
 * Whether `sha` reached `<base>`: the local ref, and origin's when the gate publishes there. Read after a gate child
 * that left no verdict row (red-revert here; red fix-forward's ticket head, merge-train-red-fix-forward.mts).
 */
export function observeBase(
  repo: string,
  base: string,
  push: boolean,
  sha: string,
): BaseObservation {
  const refs = [`refs/heads/${base}`]
  const unread: string[] = []
  if (push) {
    const fault = fetchBase(repo, base)
    if (fault === null) refs.push(trackingRef(base))
    else unread.push(fault)
  }
  for (const ref of refs) {
    const a = git(repo, ['merge-base', '--is-ancestor', sha, ref])
    if (a.kind === 'exited' && a.code === 0)
      return { kind: 'landed', ref, landedSha: landingCommit(repo, sha, ref) }
    if (a.kind !== 'exited' || a.code !== 1) unread.push(`${ref}: ${describeRun(a)}`)
  }
  return unread.length ? { kind: 'unknown', detail: unread.join('; ') } : { kind: 'absent' }
}

type BaseHead =
  | { readonly kind: 'head'; readonly sha: string }
  | { readonly kind: 'unknown'; readonly detail: string }

/**
 * `<base>`'s current head as the refs here say it: the local ref or, where landings publish (`push`), origin's, whichever
 * contains the other. A ref that cannot be read, or two that diverged, name no head.
 */
function baseHead(repo: string, base: string, push: boolean): BaseHead {
  const refs = [`refs/heads/${base}`, ...(push ? [trackingRef(base)] : [])]
  const newest = git(repo, ['merge-base', '--independent', ...refs]) // the refs no other one contains
  if (newest.kind !== 'exited' || newest.code !== 0)
    return { kind: 'unknown', detail: describeRun(newest) }
  const [sha, other] = out(newest).split('\n')
  return sha && !other
    ? { kind: 'head', sha }
    : { kind: 'unknown', detail: `${refs.join(' and ')} diverged` }
}

/**
 * Prove `main-red.lock` on `<base>`'s current head when it owes that (main-red-lock-proof.mts `redLockProofDue`), and
 * clear it on a pass; whether it was cleared. The one proof step of both red lanes, run at most once per wake and lane:
 * only an automated writer's lock (never an operator hold) that names a test or a check, under the consumer flock (busy:
 * the next wake). A head that cannot be read, or moved during the re-run, clears nothing. A fault is logged and never
 * blocks the lane around it.
 */
export async function proveOwedRedLock(
  d: {
    readonly repo: string
    readonly base: string
    readonly push: boolean
    readonly lockFile: string
    readonly acquireLock: () => { release(): void } | null
    readonly clearProvenLock: ClearProvenLock
    readonly log: (line: string) => void
    readonly now: () => string
  },
  stamp: 'stands' | 'judged',
): Promise<boolean> {
  try {
    const lock = readRedLock(d.lockFile)
    if (!lock || !ciHealMayWaiveRedLock(lock)) return false
    const named = namedReds(parseRedLock(lock.text))
    if (!named.tests.length && !named.jobs.length) return false
    const fault = d.push ? fetchBase(d.repo, d.base) : null
    const head: BaseHead =
      fault === null ? baseHead(d.repo, d.base, d.push) : { kind: 'unknown', detail: fault }
    if (head.kind === 'unknown') {
      d.log(`RED_LOCK_PROOF_WAITS lock=${lock.token} ${d.base} head unknown: ${head.detail}`)
      return false
    }
    if (!redLockProofDue(d.lockFile, lock, head.sha, d.now(), stamp)) return false
    const flock = d.acquireLock()
    if (!flock) return false
    try {
      d.log(`RED_LOCK_PROVE lock=${lock.token} head=${head.sha.slice(0, 12)}`)
      const current = () => {
        const cur = baseHead(d.repo, d.base, d.push)
        return cur.kind === 'head' && cur.sha === head.sha
      }
      return await d.clearProvenLock(
        cur => cur.ino === lock.ino && cur.text === lock.text && current(),
        head.sha,
      )
    } finally {
      flock.release()
    }
  } catch (err) {
    d.log(`RED_LOCK_PROVE_FAILED ${err instanceof Error ? err.message : String(err)}`)
    return false
  }
}

function revertLandingState(row: LandingRow): MergeOutcomeState {
  const s = classifyMergeOutcome({ status: row.status, mainRed: null })
  return s.kind === 'transient' && s.cause === 'red_lock' ? { kind: 'failed', status: s.status } : s
}

function notLanded(s: SettledMerge<LandingRow>, gate: string): RevertLanding {
  const row = s.outcome
  if (row.verdict === 'unreported') {
    const { fault, note } = rowlessFault({ kind: 'unreported', status: row.status })
    return { kind: 'failed', reason: 'fault', detail: `${gate}: ${note} fault=${fault}` }
  }
  const note = row.note ? ` (${row.note})` : ''
  switch (s.kind) {
    case 'terminal': {
      const { fault, status } = row
      if (status === MERGE_STATUS.MAIN_RED)
        return { kind: 'main_red', detail: `${gate}: ${status}${note}` }
      return {
        kind: 'failed',
        reason: fault === null ? 'land_failed' : 'fault',
        detail: `${gate}: ${status}${fault === null ? '' : ` fault=${fault}`}${note}`,
      }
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
  /** Land `branch` pinned to its built head `sha` (runWaivingMergeBatch). */
  readonly runMergeBatch: (branch: string, sha: string, lockToken: string) => Promise<LandingRow>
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
            fault: null,
          }
        : io.runMergeBatch(branch, sha, lockToken),
    revertLandingState,
    io.landingWait,
    (s, n) =>
      io.log(
        `RED_REVERT_LANDING_TRANSIENT branch=${branch} status=${s.status} cause=${s.cause} attempt=${n + 1}`,
      ),
  )
  const row = settled.outcome
  if (settled.kind === 'terminal' && row.verdict === 'reported' && row.status === 'MERGED') {
    const head = git(repo, ['rev-parse', '--verify', '--quiet', `refs/heads/${base}^{commit}`])
    return {
      kind: 'landed',
      landedSha: row.sha || (head.kind === 'exited' && head.code === 0 && out(head)) || sha,
    }
  }
  const gate = `merge-batch ${branch}`
  if (row.verdict === 'reported') {
    dropRevertBranch(repo, branch, sha)
    return notLanded(settled, gate)
  }
  const seen = observeBase(repo, base, io.push, sha)
  io.log(
    `RED_REVERT_LANDING_OBSERVED branch=${branch} sha=${short(sha)} status=${row.status} observed=${seen.kind}` +
      (seen.kind === 'landed' ? ` ref=${seen.ref} landed=${short(seen.landedSha)}` : ''),
  )
  switch (seen.kind) {
    case 'landed':
      return { kind: 'landed', landedSha: seen.landedSha }
    case 'absent':
      dropRevertBranch(repo, branch, sha)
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
