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
 * worktree with the trusted scripts/opus-diff-review.mjs, attributes each finding to the landed branch(es) via
 * merge-batch-blame (git blame + hunk overlap), and appends the outcome to the ledger. The R3-05 kernel review lane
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
 * unreviewed shards stay replayable. SIGTERM/SIGINT/SIGHUP abort the review driver's process group (its reviewer
 * groups + worktree are torn down) before the child exits 143.
 *
 * P0-AUTO-OWN (scripts/lib/post-merge-p0-dispatch.mts): each new open P0 gets one claimed fix-forward worker
 * (`fix-p0-<id>`, kovo-dispatch); every landing first closes findings named by `Fixes-post-merge: <id>` trailers.
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  realpathSync,
  rmSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { AUTH_MISSING_EXIT_CODE, isClaudeLoginPrompt } from './dispatch-claude-auth.mts'
import { CYBER_SHADOWING_ENV, cyberEnvPresent, loadCyberEnv } from './dispatch-cyber-env.mts'
import { nextEscalationModel } from './kovo-dispatch-escalation.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { attributeFindings, type BatchBranch, type Finding } from './merge-batch-blame.mts'
import {
  type P0DispatchDeps,
  closeLandedFixes,
  dispatchOpenP0s,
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
  reviewIdFor,
  reviewLogPath,
} from './post-merge-review-ledger.mts'

interface OpusReviewLib {
  REVIEW_MODEL: string
  DEFAULT_TIMEOUT_SEC: number
  DRIVER_KILL_GRACE_MS: number
  appendQueue(queueFile: string, entries: Array<Record<string, unknown>>): unknown
  changedProdFiles(cwd: string, base: string, head?: string): string[]
  runReviewDriver(
    args: string[],
    o: {
      cwd: string
      env: Record<string, string | undefined>
      backstopMs: number
      signal: AbortSignal | null
    },
  ): Promise<{ code: number | null; out: string; reason?: string }>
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

/** The slice of scripts/lib/worker-memcap.mjs (dispatcher scopes) the review child's scope reuses. */
interface MemCapLib {
  resolveMemCapConfig(
    o: Record<string, never>,
    env: NodeJS.ProcessEnv,
  ): { enabled: boolean; reason: string | null; slice: string }
  probeSystemdScope(o: {
    config: { slice: string }
    run: SystemRun
    platform: NodeJS.Platform
    apply: boolean
  }): { available: boolean; reason: string | null }
  makeSystemRunner(env: NodeJS.ProcessEnv): SystemRun
}
export type SystemRun = (
  cmd: string,
  args: string[],
) => { status: number | null; error?: Error; stdout?: string; stderr?: string }
const memcap = (await import(
  pathToFileURL(join(SCRIPTS_DIR, 'lib', 'worker-memcap.mjs')).href
)) as MemCapLib
/** Host probes for the review child's scope (tests inject a fake runner + env). */
export interface ScopeProbe {
  env: NodeJS.ProcessEnv
  run: SystemRun
  platform: NodeJS.Platform
}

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

/**
 * Typed `review_error` fields from the reviewer's own outcome: `authMissing` (opus-diff-review.mjs found no
 * authenticated reviewer) or the CLI login prompt in the reason is `auth_missing` (`auth-missing: <first line>`).
 */
export function classifyReviewError(
  reason: string,
  authMissing: boolean,
): Pick<ReviewErrorRecord, 'reason' | 'errorClass'> {
  if (!authMissing && !isClaudeLoginPrompt(reason)) return { reason, errorClass: 'review_failed' }
  const first = reason.split('\n').find(l => l.trim()) ?? reason
  return { reason: `auth-missing: ${first.trim()}`, errorClass: 'auth_missing' }
}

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

/** Default review: the trusted opus-diff-review.mjs over base..head in a detached worktree at `headSha`. */
export const defaultReview: ReviewFn = async ({
  tier,
  repo,
  baseSha,
  headSha,
  queueFile,
  signal,
}) => {
  const tierEnv = reviewTierEnv(tier, ensureKovoTmpEnv())
  if (!tierEnv.env) return { verdict: 'DEGRADED_ASYNC', reason: tierEnv.reason }
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-post-merge-review-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    git(repo, ['worktree', 'add', '--quiet', '--detach', wt, headSha])
    const args = [
      join(SCRIPTS_DIR, 'opus-diff-review.mjs'),
      ...['--base', baseSha, '--head', 'HEAD', '--cwd', wt, '--queue-file', queueFile, '--json'],
    ]
    const backstopMs = REVIEW_BACKSTOP_SEC * 1000
    const r = await opus.runReviewDriver(args, { cwd: wt, env: tierEnv.env, backstopMs, signal })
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
    return { verdict: 'DEGRADED_ASYNC', reason, ...(exitAuthMissing ? { authMissing: true } : {}) }
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
    rmSync(wt, { recursive: true, force: true })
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
 * degraded/unparsable review is a `review_error` record. Returns the records it appended.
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
  const landed = range.branches.map(b => b.name)
  const ctx = { reviewId, base: range.baseSha, head: range.headSha, landed }
  const tried: string[] = []
  let exhausted = false
  // Every tier safety-stopped: the error stays blocking and replayable, its reason names the walked tiers.
  const errorReason = (reason: string) =>
    exhausted ? `${SAFETY_STOP_EXHAUSTED}: tiers=${tried.join(',')}; ${reason}` : reason
  const tier = () => tried.at(-1) ?? REVIEW_BASE_TIER
  const fail = (reason: string, authMissing: boolean) => {
    const rec: ReviewErrorRecord = {
      kind: 'review_error',
      ...ctx,
      ts: nowIso(),
      ...classifyReviewError(errorReason(reason), authMissing),
      ...(tried.length ? { tier: tier() } : {}),
    }
    appendLedger(ledger, [rec])
    say(`POST_MERGE_REVIEW_ERROR id=${reviewId} class=${rec.errorClass} reason=${rec.reason}`)
    return { reviewId, records: [rec] }
  }
  let rv: ReviewOutcome
  let records: LedgerRecord[]
  try {
    const cyberReady = deps.cyberReady ?? (() => cyberEnvPresent(process.env))
    let next: string | null = REVIEW_BASE_TIER
    do {
      tried.push(next)
      rv = await (deps.review ?? defaultReview)({
        tier: next,
        repo: range.repo,
        baseSha: range.baseSha,
        headSha: range.headSha,
        queueFile: range.queueFile,
        signal: deps.signal ?? null,
      })
      if (!isSafetyStopped(rv) || deps.signal?.aborted) break
      next = nextEscalationModel(tier(), SAFETY_STOP_HOP_REASON, { mode: 'review', cyberReady })
      exhausted = next === null
      if (next)
        say(
          `POST_MERGE_REVIEW_ESCALATE id=${reviewId} from=${tier()} to=${next} reason=safety_stops`,
        )
    } while (next)
    if (!rv || !['PASS', 'BLOCK'].includes(String(rv.verdict)))
      return fail(
        rv?.reason || `review verdict ${rv?.verdict ?? 'missing'}`,
        rv?.authMissing === true,
      )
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
    return fail(`review crashed: ${message(err)}`, false)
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
            ...classifyReviewError(errorReason(`partial: ${rv.reason}`), rv.authMissing === true),
            tier: tier(),
          },
        ]
      : []
  appendLedger(ledger, [...findings, done, ...partial])
  for (const p of partial)
    say(`POST_MERGE_REVIEW_ERROR id=${reviewId} class=${p.errorClass} reason=${p.reason}`)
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
  return { reviewId, records: [...findings, done, ...partial] }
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
  appendLedger(ledgerPath(stateDir), [rec])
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
}

/**
 * `systemd-run` argv prefix putting the review child in its own transient scope `kovo-pmr-<reviewId>` in the
 * dispatcher's worker slice, or the reason it runs as a plain detached child (worker-memcap: `node --test`
 * hermetic, KOVO_WORKER_MEM_CAP=0, no user systemd). No new caps: the scope only changes cgroup ownership.
 */
function reviewScopePrefix(
  reviewId: string,
  probe: ScopeProbe,
): { argv: string[]; reason: null } | { argv: null; reason: string } {
  const config = memcap.resolveMemCapConfig({}, probe.env)
  if (!config.enabled) return { argv: null, reason: String(config.reason) }
  const p = memcap.probeSystemdScope({
    config,
    run: probe.run,
    platform: probe.platform,
    apply: false,
  })
  if (!p.available) return { argv: null, reason: `unavailable:${p.reason}` }
  const scope = ['--user', '--scope', '--quiet', '--collect', `--unit=kovo-pmr-${reviewId}`]
  return { argv: ['systemd-run', ...scope, `--slice=${config.slice}`, '--'], reason: null }
}

/**
 * Fire-and-forget: ledger `review_started`, then spawn the detached review child and return immediately.
 * A test/doc-only range is skipped in-process; a spawn failure is a `review_error` record (never silent). Reviewer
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
  const ctx = { reviewId, base: range.baseSha, head: range.headSha, landed }
  const out = { ...ctx, closed, ...(closeError ? { closeError } : {}) }
  if (!opus.changedProdFiles(range.repo, range.baseSha, range.headSha).length) {
    recordReviewSkipped(range.stateDir, ctx, 'no_prod_files')
    return { started: false, ...out, skipped: 'no_prod_files' }
  }
  const ledger = ledgerPath(range.stateDir)
  const logPath = reviewLogPath(range.stateDir, reviewId)
  appendLedger(ledger, [
    { kind: 'review_started', ...ctx, ts: nowIso(), backstopSec: REVIEW_BACKSTOP_SEC },
  ])
  const recordError = (reason: string, errorClass: ReviewErrorRecord['errorClass']) =>
    appendLedger(ledger, [{ kind: 'review_error', ...ctx, ts: nowIso(), reason, errorClass }])
  const childEnv = ensureKovoTmpEnv()
  try {
    mkdirSync(dirname(logPath), { recursive: true })
    const fd = openSync(logPath, 'a')
    const args = [
      SELF,
      'run',
      ...['--repo', range.repo, '--base', range.baseSha, '--head', range.headSha],
      ...['--state-dir', range.stateDir, '--queue-file', range.queueFile],
      ...range.branches.flatMap(b => ['--branch', `${b.name}=${b.sha}`]),
    ]
    const probe = deps.scopeProbe ?? {
      env: process.env,
      run: memcap.makeSystemRunner(process.env),
      platform: process.platform,
    }
    const scope = reviewScopePrefix(reviewId, probe)
    if (scope.reason?.startsWith('unavailable:'))
      say(`POST_MERGE_REVIEW_UNSCOPED id=${reviewId} reason=${scope.reason}`)
    const [cmd, ...cmdArgs] = scope.argv
      ? [...scope.argv, process.execPath, ...args]
      : [process.execPath, ...args]
    const child = (deps.spawnChild ?? spawn)(cmd!, cmdArgs, {
      cwd: range.repo,
      env: childEnv,
      detached: true,
      stdio: ['ignore', fd, fd],
    })
    closeSync(fd)
    child.on('error', err => recordError(`spawn-error: ${message(err)}`, 'review_failed'))
    child.unref()
    return { started: true, ...out, logPath, ...(child.pid ? { pid: child.pid } : {}) }
  } catch (err) {
    recordError(`spawn-error: ${message(err)}`, 'review_failed')
    return { started: false, ...out, error: message(err) }
  }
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
  const abort = new AbortController()
  for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const) {
    process.once(sig, () => {
      const reason = `review child terminated by ${sig}`
      // Kill the driver group (it SIGTERMs its reviewer groups); runPostMergeReview then ledgers the error once the
      // driver closed and the worktree is gone. Backstop: still alive after the kill grace -> ledger + exit here.
      abort.abort(reason)
      setTimeout(() => {
        appendLedger(ledgerPath(range.stateDir), [
          {
            kind: 'review_error',
            reviewId,
            base: range.baseSha,
            head: range.headSha,
            landed: range.branches.map(b => b.name),
            ts: nowIso(),
            reason,
            errorClass: 'review_failed',
          },
        ])
        process.exit(143)
      }, opus.DRIVER_KILL_GRACE_MS + SIGNAL_EXIT_GRACE_MS).unref()
    })
  }
  await runPostMergeReview(range, { signal: abort.signal })
  return abort.signal.aborted ? 143 : 0
}

const isMain = (): boolean => {
  try {
    return !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(SELF)
  } catch {
    return false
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
