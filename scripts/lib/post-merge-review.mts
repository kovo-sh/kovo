#!/usr/bin/env node
/**
 * Post-merge (async, ledgered) 8-Rule Opus seam review of a landed merge-train range.
 *
 * The merge train (scripts/merge-batch.mjs) never blocks on the general Opus diff review: after a batch lands it
 * calls `startPostMergeReview()`, which records `review_started` and spawns THIS module detached
 * (`node scripts/lib/post-merge-review.mts run ...`, own process group, output to
 * `<state>/merge-logs/post-merge-review-<id>.log`). The child escapes the consumer's systemd unit cgroup (a
 * consumer restart would otherwise kill it) via its own `systemd-run --user --scope` unit `kovo-pmr-<id>` in the
 * dispatcher's worker slice (worker-memcap config + probe); without a usable user systemd it is a plain detached
 * spawn. A child killed anyway is ledgered `review_orphaned` by the next ledger reader (recordOrphanedReviews). The child reviews `<pre-batch base>..<landed head>` in its own
 * pooled worktree (post-merge-review-worktree-pool.mts) with the trusted scripts/opus-diff-review.mjs, attributes
 * each finding to the landed branch(es) via merge-batch-blame (git blame + hunk overlap), and appends the outcome to the ledger. The reviewer's PATH is the
 * standing consumer unit's (reviewer-spawn.mts `consumerUnitEnv`), never the PATH of whoever landed or replayed
 * the range. The R3-05 kernel review lane
 * stays a hard PRE-merge gate (scripts/check-kernel-review.ts); it is not this module.
 *
 * Ledger records + folding live in scripts/lib/post-merge-review-ledger.mts (`<state>/post-merge-reviews.jsonl`).
 * Every new open P0 prints `POST_MERGE_P0 id=<id> branch=<b> file=<f>:<line>` to the review log and appends the
 * same line to `<state>/merge-logs/post-merge-p0.log` for the merge-ops monitor. P1 findings keep flowing to
 * review-queue.json through opus-diff-review.mjs `--queue-file`.
 *
 * AUTH_MISSING: the review child is always spawned; scripts/opus-diff-review.mjs routes the reviewer onto an
 * authenticated remote pool node or local claude, and fails closed (`DEGRADED_ASYNC` + `authMissing`, exit 77) only
 * when no reviewer is authenticated anywhere. That outcome (or a reason carrying the CLI login prompt) is ledgered
 * `review_error { errorClass: 'auth_missing' }`. `merge-queue-daemon --status` raises POST_MERGE_REVIEW_BLIND and
 * `check-post-merge-review.mts --replay-errors` re-runs the errored ranges (through this same child, never probing
 * local auth). A BLOCK with failed shards (`reason` set) ledgers review_done AND a `partial:` review_error, so the
 * unreviewed shards stay replayable. A `transportError` outcome (the reviewer or its driver never ran: spawn
 * failure, e.g. the updater re-pointing `claude` mid-review) re-runs the same tier once in-process
 * (POST_MERGE_REVIEW_RETRY); only a second failure is ledgered. SIGTERM/SIGINT/SIGHUP abort the review driver's process group (its reviewer
 * groups + worktree are torn down) before the child exits 143; that error is `transport_failed` (a scope / consumer stop
 * is infra, so auto-replay re-runs the range). A reviewer quota outage (opus-diff-review `outage`: every route answered
 * HTTP 429 / 503) is `transport_failed` with a `reviewer_outage:` reason: auto-replayed, never re-run in-process.
 *
 * P0-AUTO-OWN (scripts/lib/post-merge-p0-dispatch.mts): each new open P0 gets one claimed fix-forward worker
 * (`fix-p0-<id>`, kovo-dispatch); every landing first closes findings named by `Fixes-post-merge: <id>` trailers.
 */
import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { appendFileSync, closeSync, mkdirSync, openSync, realpathSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { AUTH_MISSING_EXIT_CODE, isClaudeLoginPrompt } from './dispatch-claude-auth.mts'
import { CYBER_SHADOWING_ENV, cyberEnvPresent, loadCyberEnv } from './dispatch-cyber-env.mts'
import { nextEscalationModel } from './kovo-dispatch-escalation.mts'
import { parseOpusQuotaOutage } from './opus-quota-outage.mts'
import { REVIEWER_OUTAGE_REASON } from './opus-diff-review-remote.mts'
import { clearOutage, recordOutage } from './review-proxy-outage.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { acquireReviewWorktree, releaseReviewWorktree } from './post-merge-review-worktree-pool.mts'
import { attributeFindings, type BatchBranch, type Finding } from './merge-batch-blame.mts'
import {
  type P0DispatchDeps,
  closeLandedFixes,
  dispatchOpenP0s,
  waitingP0s,
} from './post-merge-p0-dispatch.mts'
import {
  type FindingRecord,
  type LedgerRecord,
  type ReviewErrorRecord,
  type ReviewDoneRecord,
  type ReviewSkippedRecord,
  type ReviewSkipReason,
  type Severity,
  appendLedger,
  ledgerPath,
  p0LogPath,
  releasedP0s,
  reviewIdFor,
  reviewLogPath,
} from './post-merge-review-ledger.mts'
import * as autoReplay from './post-merge-review-auto-replay.mts'
import { recordReviewerAuthOutage, recordReviewerHealthy } from './post-merge-review-health.mts'
import { type AttemptRef, childAttempt, commitTerminalRows } from './post-merge-review-writer.mts'
import {
  type ReviewScope,
  type ScopeProbe,
  defaultScopeProbe,
  spawnScopedReviewChild,
} from './post-merge-review-spawn.mts'
import { DRIVER_KILL_GRACE_MS, consumerUnitEnv, runReviewDriver } from './reviewer-spawn.mts'

interface OpusReviewLib {
  REVIEW_MODEL: string
  DEFAULT_TIMEOUT_SEC: number
  appendQueue(queueFile: string, entries: Array<Record<string, unknown>>): unknown
  changedProdFiles(cwd: string, base: string, head?: string): string[]
}
const SELF = fileURLToPath(import.meta.url)
const SCRIPTS_DIR = resolve(dirname(SELF), '..')
const opus = (await import(
  pathToFileURL(join(SCRIPTS_DIR, 'opus-diff-review.mjs')).href
)) as OpusReviewLib

/** Grace on top of the reviewer's own runaway ceiling before the driver group is killed (review_error). */
const DRIVER_BACKSTOP_GRACE_SEC = 30
/** After a termination signal: how long past the driver's own SIGTERM->SIGKILL grace the child waits to settle. */
const SIGNAL_EXIT_GRACE_MS = 5_000
/** The review driver's kill backstop; ledgered on `review_started` so readers can detect orphaned children. */
export const REVIEW_BACKSTOP_SEC = opus.DEFAULT_TIMEOUT_SEC + DRIVER_BACKSTOP_GRACE_SEC

export type { ReviewScope, ScopeProbe, SystemRun } from './post-merge-review-spawn.mts'

export interface ReviewRange {
  repo: string
  baseSha: string
  headSha: string
  branches: BatchBranch[]
  stateDir: string
  queueFile: string
}
export interface ReviewOutcome {
  verdict?: string
  reason?: string
  skipped?: boolean
  findings?: Array<Record<string, unknown>>
  /** opus-diff-review.mjs: no authenticated reviewer reachable (local or remote pool). */
  authMissing?: boolean
  /** The reviewer (or its driver) never ran: spawn failure / silent transport exit. runPostMergeReview re-runs once. */
  transportError?: boolean
  /** opus-diff-review.mjs: every reviewer route answered a typed quota outage (HTTP 429 / 503): replayable, no re-run. */
  outage?: boolean
}
export type ReviewFn = (r: {
  /** Escalation tier running the reviewer: REVIEW_BASE_TIER, else the Tier-1.5 cyber hop (`opus-cyber`). */
  tier: string
  repo: string
  baseSha: string
  headSha: string
  queueFile: string
  /** Aborted by the review child's termination signal: the driver group is killed, the worktree removed. */
  signal: AbortSignal | null
}) => Promise<ReviewOutcome>

const message = (err: unknown): string => String((err as Error)?.message ?? err)
const nowIso = (): string => new Date().toISOString()
/** The log tag of a terminal row the one writer refused (a newer attempt owns the id, or this one settled). */
const DROPPED = 'POST_MERGE_REVIEW_DROPPED'

/**
 * Typed `review_error` fields from the reviewer's own outcome: `authMissing` (opus-diff-review.mjs found no
 * authenticated reviewer) or the CLI login prompt in the reason is `auth_missing` (`auth-missing: <first line>`);
 * an `outage` outcome or a typed quota outage in the reason (`parseOpusQuotaOutage`: HTTP 429 / 503 API error) is
 * reviewer infra, `transport_failed` with a `reviewer_outage:` reason (auto-replayed, never review_failed); a
 * `transportError` outcome (the reviewer / driver never ran, e.g. a missing CLI) is `transport_failed`.
 */
export function classifyReviewError(
  reason: string,
  rv: Pick<ReviewOutcome, 'authMissing' | 'transportError' | 'outage'>,
): Pick<ReviewErrorRecord, 'reason' | 'errorClass' | 'gateFailures'> {
  // The typed `outage` flag outranks a login prompt in the reason: a route-level outage (e.g. a local 503 capacity
  // error) names every failed route, including remote nodes that answered "Not logged in".
  const loginFailed = rv.outage !== true && (rv.authMissing === true || isClaudeLoginPrompt(reason))
  if (!loginFailed) {
    const quota = parseOpusQuotaOutage(reason)
    if (rv.outage === true || quota !== null) {
      const typed = reason.includes(REVIEWER_OUTAGE_REASON)
        ? reason
        : `${REVIEWER_OUTAGE_REASON}: ${quota ?? 'outage'}: ${reason}`
      return { reason: typed, errorClass: 'transport_failed', gateFailures: [] }
    }
    const errorClass = rv.transportError === true ? 'transport_failed' : 'review_failed'
    return { reason, errorClass, gateFailures: [] }
  }
  const first = reason.split('\n').find(l => l.trim()) ?? reason
  return { reason: `auth-missing: ${first.trim()}`, errorClass: 'auth_missing', gateFailures: [] }
}

/** A `review_error` typed as a reviewer outage by classifyReviewError (its `reviewer_outage:` reason). */
const isReviewerOutage = (r: ReviewErrorRecord): boolean =>
  r.errorClass === 'transport_failed' && r.reason.includes(`${REVIEWER_OUTAGE_REASON}:`)

function git(cwd: string, args: string[], { allowFail = false } = {}) {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(),
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0 && !allowFail)
    throw new Error(`git ${args.join(' ')} failed (${r.status}): ${(r.stderr || '').trim()}`)
  return { ok: r.status === 0, out: (r.stdout || '').trim() }
}

/**
 * Safety-stop escalation over kovo-dispatch's ladder (kovo-dispatch-escalation.mts `nextEscalationModel`, `--mode
 * review`): a reviewer stream that ends in `safety_stops:<n>` re-runs the same reviewer contract ONCE per next tier
 * (opus -> opus-cyber when the cyber custody file is provisioned, then stop). The ledger records the tier that
 * produced each outcome; every tier stopping stays a blocking `review_error` with a SAFETY_STOP_EXHAUSTED reason.
 */
export const REVIEW_BASE_TIER = 'opus'
/** kovo-dispatch-escalation's trigger reason for the Tier-1.5 cyber hop. */
const SAFETY_STOP_HOP_REASON = 'genuine-safety-stop'
export const SAFETY_STOP_EXHAUSTED = 'safety_stop_exhausted'
/** dispatch-outcome's `safety_stops:<n>` violation code, carried in opus-diff-review's shard failure reason. */
const SAFETY_STOP_RE = /\bsafety_stops:[1-9]\d*/

/** True when the outcome is not a full review AND a reviewer shard ended in a safety stop. */
export function isSafetyStopped(rv: ReviewOutcome | null | undefined): boolean {
  if (!rv || rv.skipped) return false
  const incomplete = !['PASS', 'BLOCK'].includes(String(rv.verdict)) || Boolean(rv.reason)
  return incomplete && SAFETY_STOP_RE.test(String(rv.reason ?? ''))
}

/**
 * Reviewer child env for `tier`: the base tier inherits; a cyber tier runs the LOCAL reviewer (pool nodes use their
 * own login) with the custody file's proxy credentials replacing inherited auth, and must pin the reviewer model.
 */
export function reviewTierEnv(
  tier: string,
  base: NodeJS.ProcessEnv,
): { env: NodeJS.ProcessEnv; reason: null } | { env: null; reason: string } {
  if (tier === REVIEW_BASE_TIER) return { env: base, reason: null }
  const cyber = loadCyberEnv(tier, base)
  if (!cyber.ok) return { env: null, reason: `${tier}: ${cyber.reason} (${cyber.detail})` }
  if (cyber.model !== opus.REVIEW_MODEL)
    return {
      env: null,
      reason: `${tier}: pins ${cyber.model}, not reviewer model ${opus.REVIEW_MODEL}`,
    }
  const env: NodeJS.ProcessEnv = { ...base, KOVO_OPUS_REVIEW_LOCAL: '1' }
  for (const k of CYBER_SHADOWING_ENV) delete env[k]
  return { env: Object.assign(env, cyber.authEnv), reason: null }
}

/** Default review: the trusted opus-diff-review.mjs over base..head in a pooled detached worktree at `headSha`. */
export const defaultReview: ReviewFn = async ({
  tier,
  repo,
  baseSha,
  headSha,
  queueFile,
  signal,
}) => {
  // One reviewer env whoever started this child (lander, daemon, --replay-errors): PATH from the consumer's unit.
  const host = consumerUnitEnv(ensureKovoTmpEnv())
  if (host.kind === 'unresolved') return { verdict: 'DEGRADED_ASYNC', reason: host.reason }
  const tierEnv = reviewTierEnv(tier, host.env)
  if (!tierEnv.env) return { verdict: 'DEGRADED_ASYNC', reason: tierEnv.reason }
  // A pooled worktree moved to exactly headSha (only changed paths written); a faulted / dirty one is discarded.
  const opened = acquireReviewWorktree(repo, headSha, process.env)
  if (!opened.ok) throw new Error(opened.err)
  const wt = opened.worktree.wt
  process.stderr.write(`post-merge-review: worktree ${wt} reused=${opened.worktree.reused}\n`)
  try {
    const args = [
      join(SCRIPTS_DIR, 'opus-diff-review.mjs'),
      ...['--base', baseSha, '--head', 'HEAD', '--cwd', wt, '--queue-file', queueFile, '--json'],
    ]
    const backstopMs = REVIEW_BACKSTOP_SEC * 1000
    const r = await runReviewDriver(args, { cwd: wt, env: tierEnv.env, backstopMs, signal })
    const exitAuthMissing = r.code === AUTH_MISSING_EXIT_CODE
    try {
      const parsed = JSON.parse(r.out.trim().split('\n').pop() || '') as ReviewOutcome
      if (parsed && ['PASS', 'BLOCK', 'DEGRADED_ASYNC'].includes(String(parsed.verdict)))
        return exitAuthMissing ? { ...parsed, authMissing: true } : parsed
    } catch (err) {
      r.reason ||= `unparsable review output (exit ${r.code}): ${message(err)}`
    }
    const reason = r.reason || `review exited ${r.code} without a verdict`
    opus.appendQueue(queueFile, [
      { type: 'DEGRADED_ASYNC', base: baseSha, head: headSha, reason, ts: nowIso() },
    ])
    const flags = exitAuthMissing
      ? { authMissing: true }
      : r.transportError
        ? { transportError: true }
        : {}
    return { verdict: 'DEGRADED_ASYNC', reason, ...flags }
  } finally {
    releaseReviewWorktree(opened.worktree)
  }
}

const SEVERITIES: readonly string[] = ['P0', 'P1', 'P2']
const findingId = (head: string, f: Record<string, unknown>): string =>
  `pmr-${createHash('sha256')
    .update([head, f.ruleId, f.file, f.line ?? '', f.proof].join('\0'))
    .digest('hex')
    .slice(0, 12)}`

/** Owners (landed branch names) + attribution method for every finding, in input order. */
function attribute(range: ReviewRange, findings: readonly Finding[]) {
  const owners = findings.map(() => ({ names: [] as string[], blame: 'none' }))
  if (range.branches.length === 1) {
    for (const o of owners) Object.assign(o, { names: [range.branches[0]!.name], blame: 'single' })
    return owners
  }
  const tagged = findings.map((f, i) => ({ ...f, pmrIndex: i }))
  const { byBranch } = attributeFindings(git, range.repo, {
    baseSha: range.baseSha,
    tipSha: range.headSha,
    group: range.branches,
    findings: tagged,
  })
  for (const [name, fs] of byBranch) {
    for (const f of fs) {
      const o = owners[Number(f.pmrIndex)]!
      o.names.push(name)
      o.blame = f.blame
    }
  }
  return owners
}

/**
 * Review one landed range and ledger the outcome. Never throws for review failures: a crash, timeout, or
 * degraded/unparsable review is a `review_error` record. Every terminal row goes through the one serialized writer
 * (post-merge-review-writer.mts) as this child's own attempt: once a newer attempt owns the id (the orphan scan
 * restarted it), this child appends nothing and logs one POST_MERGE_REVIEW_DROPPED line. Returns the records it
 * appended.
 */
export async function runPostMergeReview(
  range: ReviewRange,
  deps: {
    review?: ReviewFn
    say?: (m: string) => void
    dispatch?: P0DispatchDeps
    signal?: AbortSignal
    /** Cyber custody file provisioned (stat only); default cyberEnvPresent(process.env). */
    cyberReady?: () => boolean
  } = {},
): Promise<{ reviewId: string; records: LedgerRecord[] }> {
  const say = deps.say ?? ((m: string) => process.stdout.write(`${m}\n`))
  const reviewId = reviewIdFor(range.baseSha, range.headSha)
  const ledger = ledgerPath(range.stateDir)
  const attempt = childAttempt(ledger, reviewId)
  const commit = (rows: readonly LedgerRecord[], what: string) =>
    commitTerminalRows(ledger, attempt, rows, { say, tag: DROPPED, what })
  const landed = range.branches.map(b => b.name)
  const ctx = { reviewId, base: range.baseSha, head: range.headSha, landed }
  const tried: string[] = []
  let exhausted = false
  // The first transport failure (reviewer / driver never ran) re-runs the same tier once, in-process.
  let transportRetry: string | null = null
  // Every tier safety-stopped: the error stays blocking and replayable, its reason names the walked tiers.
  const errorReason = (reason: string) => {
    const r = transportRetry
      ? `retried after transport error (${transportRetry}); ${reason}`
      : reason
    return exhausted ? `${SAFETY_STOP_EXHAUSTED}: tiers=${tried.join(',')}; ${r}` : r
  }
  const tier = () => tried.at(-1) ?? REVIEW_BASE_TIER
  const fail = (reason: string, flags: Parameters<typeof classifyReviewError>[1]) => {
    // Killed by a scope / consumer stop: infra, never a review outcome -> transport_failed (auto-replayed).
    const killed = deps.signal?.aborted === true
    const rec: ReviewErrorRecord = {
      kind: 'review_error',
      ...ctx,
      ts: nowIso(),
      ...classifyReviewError(
        errorReason(reason),
        killed ? { ...flags, transportError: true } : flags,
      ),
      ...(tried.length ? { tier: tier() } : {}),
    }
    if (!commit([rec], `review_error ${rec.errorClass}: ${rec.reason}`))
      return { reviewId, records: [] }
    say(`POST_MERGE_REVIEW_ERROR id=${reviewId} class=${rec.errorClass} reason=${rec.reason}`)
    if (rec.errorClass === 'auth_missing')
      recordReviewerAuthOutage(
        range.stateDir,
        { kind: 'rule', reviewId, error: rec.reason, now: rec.ts },
        say,
      )
    if (isReviewerOutage(rec)) settleReviewerOutage(range.stateDir, rec, say)
    return { reviewId, records: [rec] }
  }
  let rv: ReviewOutcome
  let records: LedgerRecord[]
  try {
    const cyberReady = deps.cyberReady ?? (() => cyberEnvPresent(process.env))
    let next: string | null = REVIEW_BASE_TIER
    const runTier = (t: string) =>
      (deps.review ?? defaultReview)({
        tier: t,
        repo: range.repo,
        baseSha: range.baseSha,
        headSha: range.headSha,
        queueFile: range.queueFile,
        signal: deps.signal ?? null,
      })
    do {
      tried.push(next)
      rv = await runTier(next)
      // A quota outage is never re-run in-process: the replay waits for quota (auto-replay / --replay-errors).
      const rerun = rv?.transportError === true && rv.outage !== true
      if (rerun && transportRetry === null && !deps.signal?.aborted) {
        transportRetry = rv.reason || 'transport error'
        say(`POST_MERGE_REVIEW_RETRY id=${reviewId} tier=${next} reason=${transportRetry}`)
        rv = await runTier(next)
      }
      if (!isSafetyStopped(rv) || deps.signal?.aborted) break
      next = nextEscalationModel(tier(), SAFETY_STOP_HOP_REASON, { mode: 'review', cyberReady })
      exhausted = next === null
      if (next)
        say(
          `POST_MERGE_REVIEW_ESCALATE id=${reviewId} from=${tier()} to=${next} reason=safety_stops`,
        )
    } while (next)
    if (!rv || !['PASS', 'BLOCK'].includes(String(rv.verdict)))
      return fail(rv?.reason || `review verdict ${rv?.verdict ?? 'missing'}`, rv ?? {})
    const raw = (rv.findings ?? []).filter(f => SEVERITIES.includes(String(f.severity)))
    const owners = attribute(range, raw as Finding[])
    const ts = nowIso()
    records = raw.map((f, i): FindingRecord => {
      const o = owners[i]!
      return {
        kind: 'finding',
        id: findingId(range.headSha, f),
        reviewId,
        severity: String(f.severity) as Severity,
        ruleId: String(f.ruleId ?? ''),
        file: String(f.file ?? ''),
        line: Number.isInteger(f.line) ? Number(f.line) : null,
        edge: f.edge ? String(f.edge) : null,
        proof: String(f.proof ?? ''),
        branch: o.names.length ? o.names.join(',') : null,
        blame: o.blame,
        landed,
        base: range.baseSha,
        head: range.headSha,
        status: f.overridden === true ? 'overridden' : 'open',
        ts,
      }
    })
  } catch (err) {
    return fail(`review crashed: ${message(err)}`, {})
  }
  const findings = records as FindingRecord[]
  const p0 = findings.filter(f => f.severity === 'P0' && f.status === 'open')
  const done: ReviewDoneRecord = {
    kind: 'review_done',
    ...ctx,
    ts: nowIso(),
    verdict: String(rv.verdict),
    findings: findings.length,
    openP0: p0.length,
    tier: tier(),
  }
  // A BLOCK with failed shards (opus-diff-review keeps `reason`) is NOT a full review: ledger the partial outcome
  // as the range's latest review_error so --fail-on-open stays red and --replay-errors re-reviews it.
  const partial: ReviewErrorRecord[] =
    rv.reason && !rv.skipped
      ? [
          {
            kind: 'review_error',
            ...ctx,
            ts: nowIso(),
            ...classifyReviewError(errorReason(`partial: ${rv.reason}`), rv),
            tier: tier(),
          },
        ]
      : []
  const rows = [...findings, done, ...partial]
  if (!commit(rows, `review_done ${done.verdict} findings=${findings.length} openP0=${p0.length}`))
    return { reviewId, records: [] }
  for (const p of partial)
    say(`POST_MERGE_REVIEW_ERROR id=${reviewId} class=${p.errorClass} reason=${p.reason}`)
  // ASYNC-ALL-MERGE-REVIEWS a: a verdict proves reviewer auth; an auth-missing shard (re)opens the outage instead.
  const authShard = partial.find(p => p.errorClass === 'auth_missing')
  if (authShard)
    recordReviewerAuthOutage(
      range.stateDir,
      { kind: 'rule', reviewId, error: authShard.reason, now: authShard.ts },
      say,
    )
  else recordReviewerHealthy(range.stateDir, { kind: 'rule', reviewId, now: done.ts }, say)
  settleReviewerOutage(range.stateDir, partial.find(isReviewerOutage) ?? null, say)
  const lines = p0.map(
    f =>
      `POST_MERGE_P0 id=${f.id} branch=${f.branch ?? 'unattributed'} file=${f.file}:${f.line ?? '-'}`,
  )
  for (const l of lines) say(l)
  if (lines.length) {
    mkdirSync(dirname(p0LogPath(range.stateDir)), { recursive: true })
    appendFileSync(p0LogPath(range.stateDir), lines.map(l => `${done.ts} ${l}\n`).join(''))
    await dispatchOpenP0s(
      { repo: range.repo, stateDir: range.stateDir, findings: p0 },
      { say, ...deps.dispatch },
    )
  }
  return { reviewId, records: rows }
}

/**
 * The recorded reviewer outage (review-proxy-outage.mts lane `reviewer`, which pauses auto-replay): a typed outage
 * error opens / re-stamps it, a verdict without one clears it. A state write failure is announced, never fatal.
 */
function settleReviewerOutage(
  stateDir: string,
  outage: ReviewErrorRecord | null,
  say: (m: string) => void,
): void {
  try {
    if (outage) recordOutage(stateDir, 'reviewer', outage.reason, Date.parse(outage.ts))
    else if (clearOutage(stateDir, 'reviewer')) say('POST_MERGE_REVIEWER_OUTAGE_CLEARED')
  } catch (err) {
    say(`POST_MERGE_REVIEWER_OUTAGE_STATE_ERROR state=${stateDir} reason=${message(err)}`)
  }
}

/** Ledger an intentional skip so `--status` never reports the landing as a silent review gap. */
export function recordReviewSkipped(
  stateDir: string,
  range: { base: string; head: string; landed: string[] },
  reason: ReviewSkipReason,
): void {
  const rec: ReviewSkippedRecord = {
    kind: 'review_skipped',
    reviewId: reviewIdFor(range.base, range.head),
    base: range.base,
    head: range.head,
    landed: range.landed,
    reason,
    ts: nowIso(),
  }
  // A skip-only id is coverage (never started): it lands unless that id's latest attempt already settled.
  const say = (m: string) => process.stderr.write(`${m}\n`)
  const attempt = { reviewId: rec.reviewId, startedAt: null }
  commitTerminalRows(ledgerPath(stateDir), attempt, [rec], {
    say,
    tag: DROPPED,
    what: `review_skipped ${reason}`,
  })
}

export interface StartResult {
  started: boolean
  reviewId: string
  base: string
  head: string
  landed: string[]
  logPath?: string
  pid?: number
  skipped?: string
  /** Spawn failure (ledgered `review_error`). */
  error?: string
  /** Findings closed by `Fixes-post-merge:` trailers in the landed range (`closeError` when that scan failed). */
  closed: Array<{ id: string; by: string }>
  closeError?: string
  /** Open P0s released from a closed lead's group; a detached `--dispatch-open` pass was started for them. */
  released: string[]
  /** Set once the child spawned: its own systemd scope, or why it runs unscoped (it dies with the consumer). */
  scope?: ReviewScope
}

/**
 * A closed lead's released members (ledger `releasedP0s`) and every P0 still waiting behind a holder (`waitingP0s`:
 * this landing may have ended it) are re-evaluated at once: one detached
 * `check-post-merge-review --dispatch-open` pass (the same dispatch path as the review child; owned P0s are only
 * reported), output to `<state>/merge-logs/post-merge-p0-dispatch-open.log`. Returns the released ids; a spawn
 * failure is announced (`POST_MERGE_P0_RELEASED_DISPATCH_ERROR`) and the members stay visible as unclaimed.
 */
function startReleasedDispatch(
  range: ReviewRange,
  spawnFn: typeof spawn,
  say: (m: string) => void,
): string[] {
  const ids = [...releasedP0s(ledgerPath(range.stateDir)).keys()]
  const waiting = waitingP0s(ledgerPath(range.stateDir)).map(f => f.id)
  if (!ids.length && !waiting.length) return ids
  const what = `ids=${ids.join(',')} waiting=${waiting.join(',')}`
  startDispatchOpenPass(range, spawnFn, {
    started: log => say(`POST_MERGE_P0_RELEASED_DISPATCH ${what} log=${log}`),
    failed: reason => say(`POST_MERGE_P0_RELEASED_DISPATCH_ERROR ${what} reason=${reason}`),
  })
  return ids
}

/**
 * The one detached `check-post-merge-review --dispatch-open` pass starter (landings: startReleasedDispatch; the
 * standing consumer's unowned-P0 timer: post-merge-p0-retry-timer.mts), output appended to
 * `<state>/merge-logs/post-merge-p0-dispatch-open.log`. A spawn failure (sync or async) reaches `failed`, never silent.
 */
export function startDispatchOpenPass(
  target: { repo: string; stateDir: string },
  spawnFn: typeof spawn,
  on: { started: (logPath: string) => void; failed: (reason: string) => void },
): ChildProcess | null {
  const logPath = join(dirname(p0LogPath(target.stateDir)), 'post-merge-p0-dispatch-open.log')
  try {
    mkdirSync(dirname(logPath), { recursive: true })
    const fd = openSync(logPath, 'a')
    const args = [join(SCRIPTS_DIR, 'check-post-merge-review.mts'), '--dispatch-open']
    args.push('--state-dir', target.stateDir, '--root', target.repo)
    let child: ChildProcess
    try {
      child = spawnFn(process.execPath, args, {
        cwd: target.repo,
        env: ensureKovoTmpEnv(),
        detached: true,
        stdio: ['ignore', fd, fd],
      })
    } finally {
      closeSync(fd)
    }
    child.on('error', err => on.failed(message(err)))
    child.unref()
    on.started(logPath)
    return child
  } catch (err) {
    on.failed(message(err))
    return null
  }
}

/**
 * Fire-and-forget auto-replay pass (post-merge-review-auto-replay.mts) over infra-errored ranges: every landing and
 * the standing consumer's start. A throw is announced (`POST_MERGE_REVIEW_AUTO_REPLAY_ERROR`), never silent.
 */
export function startAutoReplay(
  target: { repo: string; stateDir: string },
  trigger: autoReplay.AutoReplayTrigger,
  spawnFn: typeof spawn,
  say: (m: string) => void,
): void {
  const preflight = () => autoReplay.reviewerPreflight(process.env, target.repo)
  const env = ensureKovoTmpEnv()
  const scopeProbe = defaultScopeProbe(process.env)
  const deps = { trigger, env, nowMs: Date.now(), spawnChild: spawnFn, scopeProbe, say }
  autoReplay
    .autoReplayErroredReviews(
      { repo: target.repo, stateDir: target.stateDir, trainQueue: '' },
      { ...deps, backstopSec: REVIEW_BACKSTOP_SEC, preflight },
    )
    .catch(err =>
      say(`POST_MERGE_REVIEW_AUTO_REPLAY_ERROR trigger=${trigger} reason=${message(err)}`),
    )
}

/**
 * Fire-and-forget: ledger `review_started`, then spawn the detached review child and return immediately.
 * A test/doc-only range is skipped in-process; a spawn / scope failure is a replayable `transport_failed`
 * `review_error` (never silent). The child starts through post-merge-review-spawn.mts (own kovo-pmr scope). Reviewer
 * auth is never probed here: the child always spawns and the reviewer's own outcome classifies `auth_missing`.
 */
export function startPostMergeReview(
  range: ReviewRange,
  deps: { spawnChild?: typeof spawn; scopeProbe?: ScopeProbe } = {},
): StartResult {
  const reviewId = reviewIdFor(range.baseSha, range.headSha)
  const landed = range.branches.map(b => b.name)
  const say = (m: string) => process.stderr.write(`${m}\n`)
  let closeError: string | undefined
  let closed: Array<{ id: string; by: string }> = []
  try {
    closed = closeLandedFixes(range, say)
  } catch (err) {
    closeError = message(err)
    say(`POST_MERGE_P0_CLOSE_ERROR range=${range.baseSha}..${range.headSha} reason=${closeError}`)
  }
  const released = startReleasedDispatch(range, deps.spawnChild ?? spawn, say)
  startAutoReplay(range, 'landing', deps.spawnChild ?? spawn, say)
  const ctx = { reviewId, base: range.baseSha, head: range.headSha, landed }
  const out = { ...ctx, closed, released, ...(closeError ? { closeError } : {}) }
  if (!opus.changedProdFiles(range.repo, range.baseSha, range.headSha).length) {
    recordReviewSkipped(range.stateDir, ctx, 'no_prod_files')
    return { started: false, ...out, skipped: 'no_prod_files' }
  }
  const ledger = ledgerPath(range.stateDir)
  const logPath = reviewLogPath(range.stateDir, reviewId)
  const startedAt = nowIso()
  const attempt: AttemptRef = { reviewId, startedAt }
  appendLedger(ledger, [
    {
      kind: 'review_started',
      ...ctx,
      ts: startedAt,
      backstopSec: REVIEW_BACKSTOP_SEC,
      reviewer: null,
    },
  ])
  // A spawn failure settles only this attempt (an async `error` may come after a newer attempt started).
  const recordError = (reason: string, errorClass: ReviewErrorRecord['errorClass']) =>
    commitTerminalRows(
      ledger,
      attempt,
      [{ kind: 'review_error', ...ctx, ts: nowIso(), reason, errorClass, gateFailures: [] }],
      { say, tag: DROPPED, what: `review_error ${errorClass}: ${reason}` },
    )
  const args = [
    SELF,
    'run',
    ...['--repo', range.repo, '--base', range.baseSha, '--head', range.headSha],
    ...['--state-dir', range.stateDir, '--queue-file', range.queueFile],
    ...range.branches.flatMap(b => ['--branch', `${b.name}=${b.sha}`]),
  ]
  // A spawn / scope failure is reviewer infra (transport_failed): auto-replay re-dispatches the range.
  const r = spawnScopedReviewChild(reviewId, args, {
    cwd: range.repo,
    env: ensureKovoTmpEnv(),
    logPath,
    detached: true,
    spawnChild: deps.spawnChild ?? spawn,
    scopeProbe: deps.scopeProbe ?? defaultScopeProbe(process.env),
    say,
    onSpawnError: f => recordError(f.reason, f.errorClass),
  })
  if (r.kind === 'spawn_failed') {
    recordError(r.reason, r.errorClass)
    return { started: false, ...out, error: r.reason }
  }
  const pid = r.child.pid
  return { started: true, ...out, logPath, scope: r.scope, ...(pid ? { pid } : {}) }
}

/** `run` CLI argv (the detached child): --repo --base --head --state-dir --queue-file --branch <name>=<sha>... */
export function parseRunArgs(argv: readonly string[]): ReviewRange {
  const o: Record<string, string> = {}
  const branches: BatchBranch[] = []
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!
    const v = argv[i + 1]
    if (!flag.startsWith('--') || v === undefined) throw new Error(`bad argument ${flag}`)
    i += 1
    if (flag === '--branch') {
      const at = v.lastIndexOf('=')
      if (at <= 0) throw new Error(`--branch expects <name>=<sha>, got ${v}`)
      branches.push({ name: v.slice(0, at), sha: v.slice(at + 1) })
    } else o[flag.slice(2)] = v
  }
  for (const k of ['repo', 'base', 'head', 'state-dir', 'queue-file'])
    if (!o[k]) throw new Error(`--${k} is required`)
  if (!branches.length) throw new Error('at least one --branch is required')
  return {
    repo: resolve(o.repo!),
    baseSha: o.base!,
    headSha: o.head!,
    branches,
    stateDir: resolve(o['state-dir']!),
    queueFile: resolve(o['queue-file']!),
  }
}

async function main(argv: string[]): Promise<number> {
  if (argv[0] !== 'run') {
    process.stderr.write(
      'usage: node scripts/lib/post-merge-review.mts run --repo <dir> --base <sha> --head <sha> ' +
        '--state-dir <dir> --queue-file <path> --branch <name>=<sha> [--branch ...]\n',
    )
    return 2
  }
  const range = parseRunArgs(argv.slice(1))
  const reviewId = reviewIdFor(range.baseSha, range.headSha)
  const ledger = ledgerPath(range.stateDir)
  // This child's attempt (as runPostMergeReview reads it): the SIGTERM backstop settles only that attempt.
  const attempt = childAttempt(ledger, reviewId)
  const abort = new AbortController()
  let settled = false // runPostMergeReview returned: it already ledgered its own outcome
  for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const) {
    process.once(sig, () => {
      const reason = `review child terminated by ${sig}`
      // A signalled child never exits 0, even if the loop drains before main() resolves.
      process.exitCode = 143
      // Kill the driver group (it SIGTERMs its reviewer groups); runPostMergeReview then ledgers the error once the
      // driver closed and the worktree is gone. Backstop: still unsettled after the kill grace -> ledger + exit here.
      abort.abort(reason)
      setTimeout(() => {
        if (!settled) {
          try {
            const row: ReviewErrorRecord = {
              ...{ kind: 'review_error', reviewId, base: range.baseSha, head: range.headSha },
              ...{ landed: range.branches.map(b => b.name), ts: nowIso(), reason },
              ...{ errorClass: 'transport_failed', gateFailures: [] },
            }
            const say = (m: string) => process.stderr.write(`${m}\n`)
            commitTerminalRows(ledger, attempt, [row], { say, tag: DROPPED, what: reason })
          } catch (err) {
            process.stderr.write(
              `post-merge-review: REVIEW_ERROR_LEDGER_FAILED ${reviewId}: ${message(err)}\n`,
            )
          }
        }
        process.exit(143)
      }, DRIVER_KILL_GRACE_MS + SIGNAL_EXIT_GRACE_MS).unref()
    })
  }
  await runPostMergeReview(range, { signal: abort.signal })
  settled = true
  return abort.signal.aborted ? 143 : 0
}

const isMain = (): boolean => {
  try {
    return !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(SELF)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false // argv[1] is not a file (REPL / -e)
    throw err
  }
}
if (isMain()) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`post-merge-review: fatal: ${message(err)}\n`)
      process.exitCode = 2
    },
  )
}
