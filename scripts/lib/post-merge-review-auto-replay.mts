/**
 * Automatic replay of infra-errored post-merge reviews (POSTMORTEM-FIXES a). A reviewer infra fault (no Claude auth,
 * missing CLI, no authenticated pool node, a review child killed with the consumer) fails every review the same way;
 * once the cause is fixed those ranges used to stay blocking until an operator ran `check-post-merge-review.mts
 * --replay-errors`. Now every landing (post-merge-review.mts `startPostMergeReview`) and every standing-consumer start
 * (merge-queue-daemon.mjs `--daemon`) runs one auto-replay pass:
 *   1. orphaned starts are ledgered `review_orphaned` (recordOrphanedReviews, like every ledger reader);
 *   2. the work list is `planReplay` (the `--replay-errors` selection) narrowed to infra error classes
 *      (INFRA_ERROR_CLASS) of 8-Rule ranges (`reviewIdFor(base, head)` ids: a `kernel-*` id is an old after-landing
 *      kernel review nothing runs any more);
 *   3. the reviewer preflight must pass (consumer-unit PATH resolves the reviewer CLI + a Claude auth source is
 *      visible). A failing preflight replays nothing and prints ONE `REVIEW_BLIND` line per trigger;
 *   3b. a recorded reviewer outage (review-proxy-outage.mts lane `reviewer`: a typed HTTP 429 / 503 on a reviewer
 *      route, e.g. a local "503 connection capacity reached") replays nothing and prints ONE `REVIEWER_OUTAGE` line
 *      naming it and the next probe; once the probe is due, one range replays as the probe (its verdict clears the
 *      outage and the next pass replays the rest; another outage re-stamps it);
 *   4. each range is claimed with a fresh `review_started` (ledger `replayStartedRecord`: the fold makes it pending,
 *      so a second trigger selects nothing until its outcome) and its `--replay-errors` child command
 *      (post-merge-review-replay-child.mts `replayChildCommand`) is spawned detached in its own `kovo-pmr-<id>-<attempt>` scope (post-merge-review-spawn.mts), so a
 *      consumer stop never kills it; a spawn / scope failure is ledgered `transport_failed` (replayable).
 *   0. a range whose last two replay attempts failed with one signature (post-merge-review-replay-stop.mts) is
 *      terminal: never auto-replayed again; the first pass that sees it ledgers one `review_replay_stopped` row and
 *      prints one POST_MERGE_REVIEW_REPLAY_STOPPED line (an outage-window replay error spends nothing).
 * Errored ranges stay blocking (`--fail-on-open`) until their replay reaches a verdict; a content verdict
 * (review_done, e.g. BLOCK) or a `review_failed` error is never auto-replayed. No count caps: the work list is
 * exactly the infra-errored ranges without a repeated failure signature, each at most once in flight.
 */
import type { spawn } from 'node:child_process'
import { type ReplayPlan, planReplay, readReplayQueue } from '../check-post-merge-review.mts'
import { claudeAuthWarning } from './dispatch-claude-auth.mts'
import {
  type FoldedReview,
  type LedgerRecord,
  type ReviewErrorClass,
  appendLedger,
  ledgerPath,
  readLedger,
  reviewBlindness,
  reviewIdFor,
} from './post-merge-review-ledger.mts'
import {
  type ReviewSpawnFailure,
  type ScopeProbe,
  spawnScopedReviewChild,
} from './post-merge-review-spawn.mts'
import { type ReplayStop, replayStopNote, replayStops } from './post-merge-review-replay-stop.mts'
import {
  type SpawnableReplay,
  replayChildCommand,
  replayClaimRecord,
} from './post-merge-review-replay-child.mts'
import { commitTerminalRows, recordOrphanedReviews } from './post-merge-review-writer.mts'
import { consumerUnitEnv, resolveSpawnCommand } from './reviewer-spawn.mts'
import { claimOutageProbe, outageGate, readOutage } from './review-proxy-outage.mts'

/** Error classes whose cause is reviewer infra (re-dispatched once the preflight passes) vs. a review outcome. */
export const INFRA_ERROR_CLASS: Readonly<Record<ReviewErrorClass, boolean>> = {
  auth_missing: true,
  review_orphaned: true,
  transport_failed: true,
  review_failed: false,
}

export type AutoReplayTrigger = 'landing' | 'consumer_start'

/** The reviewer preflight: `ready`, or the typed infra fault that keeps every errored range unreplayed. */
export type AutoReplayPreflight =
  | { readonly kind: 'ready' }
  | {
      readonly kind: 'fault'
      readonly fault: 'env_unresolved' | 'cli_missing' | 'auth_missing'
      readonly detail: string
    }

/**
 * The standing consumer unit's PATH (never the caller's: a plain non-login shell has no `~/.local/bin`, and on
 * 2026-12-16 every review it started died without its CLI) resolves the reviewer CLI, and a Claude auth source is visible.
 */
export function reviewerPreflight(base: NodeJS.ProcessEnv, cwd: string): AutoReplayPreflight {
  const host = consumerUnitEnv(base)
  if (host.kind === 'unresolved')
    return { kind: 'fault', fault: 'env_unresolved', detail: host.reason }
  const cmd = host.env.KOVO_DISPATCH_CLAUDE_BIN?.trim() || 'claude'
  const cli = resolveSpawnCommand(cmd, host.env, cwd)
  if (!cli.ok) return { kind: 'fault', fault: 'cli_missing', detail: `reviewer CLI: ${cli.reason}` }
  const authWarning = claudeAuthWarning(host.env)
  if (authWarning) return { kind: 'fault', fault: 'auth_missing', detail: authWarning }
  return { kind: 'ready' }
}

export interface AutoReplayDeps {
  readonly trigger: AutoReplayTrigger
  /** Env of the replay child (and of the merge-train queue lookup). */
  readonly env: NodeJS.ProcessEnv
  readonly nowMs: number
  /** Ledgered on each claim (post-merge-review.mts REVIEW_BACKSTOP_SEC): the orphan backstop of the replay. */
  readonly backstopSec: number
  readonly preflight: () => AutoReplayPreflight
  readonly spawnChild: typeof spawn
  /** Scope probe of the replay child's own `kovo-pmr-<id>-<attempt>` systemd scope (post-merge-review-spawn.mts). */
  readonly scopeProbe: ScopeProbe
  readonly say: (line: string) => void
}

export type AutoReplayOutcome =
  | { readonly kind: 'idle' }
  | {
      readonly kind: 'blind'
      readonly fault: Extract<AutoReplayPreflight, { kind: 'fault' }>['fault']
      readonly errored: number
    }
  | { readonly kind: 'outage'; readonly errored: number; readonly note: string }
  | { readonly kind: 'replayed'; readonly reviewIds: readonly string[] }

const isAutoReplayable = (r: FoldedReview): boolean =>
  r.errorClass !== null &&
  INFRA_ERROR_CLASS[r.errorClass] &&
  r.reviewId === reviewIdFor(r.base, r.head)

const infraErrored = (records: readonly LedgerRecord[]): FoldedReview[] =>
  reviewBlindness(records).errored.filter(isAutoReplayable)

/** Ledger each not-yet-ledgered repeat-signature stop among `due` once (one line each); returns every stopped id. */
function settleReplayStops(
  ledger: string,
  due: readonly FoldedReview[],
  records: readonly LedgerRecord[],
  deps: AutoReplayDeps,
): ReadonlySet<string> {
  const stops = replayStops(records)
  const fresh: ReplayStop[] = due.flatMap(r => {
    const s = stops.get(r.reviewId)
    return s && !s.ledgered ? [s] : []
  })
  const ts = new Date(deps.nowMs).toISOString()
  appendLedger(
    ledger,
    fresh.map(({ reviewId, signature, errorAt }) => ({
      ...{ kind: 'review_replay_stopped' as const, reviewId, signature, errorAt, ts },
    })),
  )
  for (const s of fresh)
    deps.say(
      `POST_MERGE_REVIEW_REPLAY_STOPPED id=${s.reviewId} trigger=${deps.trigger} ${replayStopNote(s)}`,
    )
  return new Set(due.flatMap(r => (stops.has(r.reviewId) ? [r.reviewId] : [])))
}

/**
 * One auto-replay pass over `<stateDir>`'s ledger (see the module doc). The re-read, claim and spawn after the
 * queue read run synchronously, so passes in one process never claim the same range twice.
 */
export async function autoReplayErroredReviews(
  target: { readonly repo: string; readonly stateDir: string; readonly trainQueue: string },
  deps: AutoReplayDeps,
): Promise<AutoReplayOutcome> {
  const ledger = ledgerPath(target.stateDir)
  const { records } = recordOrphanedReviews(target.stateDir, deps.nowMs)
  const errored = infraErrored(records)
  const stopped = settleReplayStops(ledger, errored, records, deps)
  const due = errored.filter(r => !stopped.has(r.reviewId))
  if (!due.length) return { kind: 'idle' }
  const pf = deps.preflight()
  if (pf.kind === 'fault') {
    deps.say(
      `REVIEW_BLIND trigger=${deps.trigger} auto_replay=0 errored=${due.length} ` +
        `preflight=${pf.fault}: ${pf.detail}`,
    )
    return { kind: 'blind', fault: pf.fault, errored: due.length }
  }
  const paused = (note: string): AutoReplayOutcome => {
    deps.say(`REVIEWER_OUTAGE trigger=${deps.trigger} auto_replay=0 errored=${due.length} ${note}`)
    return { kind: 'outage', errored: due.length, note }
  }
  const gate = outageGate('reviewer', readOutage(target.stateDir, 'reviewer'), deps.nowMs)
  if (gate.kind === 'skip') return paused(gate.note)
  const entries = await readReplayQueue(target.trainQueue, deps.env)
  const now = readLedger(ledger).records
  const halted = replayStops(now)
  const planned = planReplay(now, entries).filter(
    p => isAutoReplayable(p.review) && !halted.has(p.review.reviewId),
  )
  // A due probe replays one range; re-stamping first keeps every other trigger paused until it settles. The claim
  // re-reads the state under the lock: a verdict that cleared the outage during the queue read is never undone.
  const claim =
    gate.probe && planned.length ? claimOutageProbe(target.stateDir, 'reviewer', deps.nowMs) : gate
  if (claim.kind === 'skip') return paused(claim.note)
  const plans = claim.probe ? planned.slice(0, 1) : planned
  if (claim.probe && plans.length) {
    deps.say(
      `REVIEWER_OUTAGE_PROBE trigger=${deps.trigger} id=${plans[0]!.review.reviewId} ` +
        `held=${planned.length - 1} ${claim.note}`,
    )
  }
  const ts = new Date(deps.nowMs).toISOString()
  const t = { root: target.repo, stateDir: target.stateDir }
  // `isAutoReplayable` kept only range reviews, so none is `retired`.
  const ready = plans.flatMap(p => {
    const cmd = replayChildCommand(t, p, deps.env, { rangeBackstopSec: deps.backstopSec })
    return cmd.kind === 'range' ? [{ p, cmd }] : []
  })
  appendLedger(
    ledger,
    ready.map(({ p, cmd }) => replayClaimRecord(p.review, cmd, ts)),
  )
  for (const { p, cmd } of ready) spawnReplay(target, p, cmd, ts, deps)
  return { kind: 'replayed', reviewIds: ready.map(({ p }) => p.review.reviewId) }
}

/**
 * Spawn one claimed replay through the one scoped starter (own `kovo-pmr-<id>-<attempt>` scope, so a consumer stop never
 * kills it); a spawn / scope failure releases the claim as a (replayable) `transport_failed` error.
 */
function spawnReplay(
  target: { readonly repo: string; readonly stateDir: string },
  p: ReplayPlan,
  cmd: SpawnableReplay,
  startedAt: string,
  deps: AutoReplayDeps,
): void {
  const { reviewId, base, head, landed } = p.review
  // Releases only this replay's own claim (`startedAt`): an async spawn `error` never settles a newer attempt.
  const release = (f: ReviewSpawnFailure) => {
    const reason = `auto-replay ${f.reason}`
    const row: LedgerRecord = {
      ...{ kind: 'review_error', reviewId, base, head, landed, ts: new Date().toISOString() },
      ...{ reason, errorClass: f.errorClass, gateFailures: [] },
    }
    const log = { say: deps.say, tag: 'POST_MERGE_REVIEW_AUTO_REPLAY_DROPPED', what: reason }
    if (commitTerminalRows(ledgerPath(target.stateDir), { reviewId, startedAt }, [row], log))
      deps.say(`POST_MERGE_REVIEW_AUTO_REPLAY_ERROR id=${reviewId} reason=${reason}`)
  }
  const { argv, log } = cmd
  const r = spawnScopedReviewChild(reviewId, argv, {
    cwd: target.repo,
    env: cmd.env,
    logPath: log,
    detached: true,
    spawnChild: deps.spawnChild,
    scopeProbe: deps.scopeProbe,
    say: deps.say,
    onSpawnError: release,
  })
  if (r.kind === 'spawn_failed') return release(r)
  deps.say(
    `POST_MERGE_REVIEW_AUTO_REPLAY id=${reviewId} trigger=${deps.trigger} ` +
      `class=${p.review.errorClass} scope=${r.scope.kind} log=${log}`,
  )
}
