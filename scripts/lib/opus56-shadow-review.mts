#!/usr/bin/env node
/**
 * OPUS56-NONCYBER-PHASE-IN shadow reviews: a non-blocking `claude-opus-5-6` re-review beside each authoritative
 * `claude-opus-5-5` review, logged for model-parity metrics ONLY. Promoting the shadow model stays a human
 * sign-off (AGENTS.md "Opus 5.6 zero trust"); this module never decides it, it only measures.
 *
 * Isolation: a shadow review writes exactly one `kovo.opus56-shadow/v1` line (O_APPEND) to
 * `<state>/opus56-shadow-reviews.jsonl` and nothing else authoritative: never `post-merge-reviews.jsonl`,
 * `review-queue.json`, delta / outage state, a commit, a trailer or a coord-backlog row. `KERNEL_REVIEW_MODEL` and
 * the PMR reviewer pin stay `claude-opus-5-5`; the authoritative lane supplies its own model as `authModel`.
 * Kill switch: `KOVO_OPUS56_SHADOW=0` makes every trigger (and a child started before it was set) a no-op.
 *
 * Lanes (each started detached once the authoritative review has settled its ledger rows; a spawn failure is one
 * `OPUS56_SHADOW_SPAWN_ERROR` line, never an authoritative exit or ledger change):
 *   - `pmr`: `scripts/opus-diff-review.mjs --model claude-opus-5-6 --shadow --json` over the same `<base>..<head>`
 *     in a pooled review worktree at head (post-merge-review-worktree-pool.mts), under the standing consumer
 *     unit's PATH (reviewer-spawn.mts `consumerUnitEnv`), exactly like the authoritative post-merge review.
 *   - `r305`: one pool-placed (post-land-pool-verifier `poolRemoteRun`, never this host) read-only
 *     `scripts/dispatch-worker.mjs --mode review --expected-model claude-opus-5-6 --no-preamble` session over the
 *     landing range `M^1..M` (the R3-05 lane's own range) whose last `KOVO_SHADOW_VERDICT {json}` line is the
 *     shadow verdict. Review mode is read-only (Read/Grep/Glob): zero commits, zero trailers. Its FP pin is the
 *     rejecting negative-control case the reviewer says it would pin; the authoritative pin is the approval's.
 *
 * `summarizeShadowParity` is the promotion gate's arithmetic over the log (latest record per lane + review +
 * range): `pass` needs PROMOTION_PAIRED_REVIEWS clean paired reviews, zero missed P0s and zero FP-pin mismatches.
 *
 *   node scripts/lib/opus56-shadow-review.mts run --job <json>
 *   node scripts/lib/opus56-shadow-review.mts summary --state-dir <dir>   (exit 0 pass, 1 hold)
 * Test hooks (shared with the R3-05 lane): KOVO_R305_POOL_SCHEDULER_BIN, KOVO_REDBLUE_DISPATCH_BIN.
 */
import { spawn, spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { gzipSync } from 'node:zlib'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DISPATCH_TIMEOUT_MS } from './kernel-post-merge-review-child-argv.mts'
import type { ReviewResult } from './kernel-post-merge-review-result.mts'
import { REVIEWER_SAFETY_STOP_EXIT } from './kernel-review-route.mts'
import { REMOTE_PATH_PREFIX } from './kovo-paths.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { poolRemoteRun, schedulerPool } from './post-land-pool-verifier.mts'
import { ANTHROPIC_ENV_FILE } from './post-job-remote-session.mts'
import type { LedgerRecord } from './post-merge-review-ledger.mts'
import { acquireReviewWorktree, releaseReviewWorktree } from './post-merge-review-worktree-pool.mts'
import { consumerUnitEnv, runReviewDriver } from './reviewer-spawn.mts'

const SELF = fileURLToPath(import.meta.url)
const SCRIPTS_DIR = dirname(dirname(SELF))
export const SHADOW_SCHEMA = 'kovo.opus56-shadow/v1'
export const SHADOW_MODEL = 'claude-opus-5-6'
export const SHADOW_LEDGER_FILE = 'opus56-shadow-reviews.jsonl'
export const SHADOW_KILL_SWITCH_ENV = 'KOVO_OPUS56_SHADOW'
/** Clean paired reviews (OPUS56-NONCYBER-PHASE-IN live 12-PR gate) before the summary reads `pass`. */
export const PROMOTION_PAIRED_REVIEWS = 12
/** Grace on top of the reviewer's runaway ceiling before the shadow driver group is killed (as post-merge-review.mts). */
const PMR_DRIVER_BACKSTOP_GRACE_MS = 30_000
/** The shadow R3-05 session's wall clock: the authoritative lane's own dispatch timeout. */
const R305_SESSION_TIMEOUT_SEC = Math.ceil(DISPATCH_TIMEOUT_MS / 1000)
const VERDICT_MARKER = 'KOVO_SHADOW_VERDICT '
const POSIX_TIMEOUT_EXIT = 124

export type ShadowLane = 'pmr' | 'r305'
export type ShadowStatus = 'ok' | 'error' | 'refused'
type Say = (line: string) => void
/** One side's verdict. `fpPin` is null where the lane has no FP pin (pmr). */
export interface VerdictSide {
  readonly verdict: string
  readonly p0: number
  readonly p1: number
  readonly fpPin: boolean | null
}
export type ShadowOutcome =
  | { readonly kind: 'ok'; readonly side: VerdictSide }
  | { readonly kind: 'error' | 'refused'; readonly error: string }
/** Everything a detached shadow child needs (passed as one JSON argv value). */
export interface ShadowJob {
  readonly lane: ShadowLane
  readonly reviewId: string
  readonly base: string
  readonly head: string
  readonly repoDir: string
  readonly stateDir: string
  readonly authModel: string
  readonly auth: VerdictSide
}
export interface ShadowRecord {
  readonly schema: typeof SHADOW_SCHEMA
  readonly ts: string
  readonly lane: ShadowLane
  readonly reviewId: string
  readonly base: string
  readonly head: string
  readonly authModel: string
  readonly shadowModel: string
  readonly authVerdict: string
  readonly shadowVerdict: string | null
  readonly authP0: number
  readonly shadowP0: number | null
  readonly authP1: number
  readonly shadowP1: number | null
  readonly authFpPin: boolean | null
  readonly shadowFpPin: boolean | null
  readonly p0Parity: boolean | null
  readonly fpPinParity: boolean | null
  readonly shadowStatus: ShadowStatus
  readonly shadowError: string | null
  readonly elapsedMs: number
}

const message = (err: unknown): string => String((err as Error)?.message ?? err)
const shadowEnabled = (env: NodeJS.ProcessEnv): boolean => env[SHADOW_KILL_SWITCH_ENV] !== '0'
export const shadowLedgerPath = (stateDir: string): string => join(stateDir, SHADOW_LEDGER_FILE)
const shadowLogPath = (job: ShadowJob): string =>
  join(job.stateDir, 'merge-logs', `opus56-shadow-${job.lane}-${job.reviewId}.log`)

/** The record for one shadow attempt; parity is null when the shadow produced no verdict (or the lane has no pin). */
export function shadowRecord(
  job: ShadowJob,
  outcome: ShadowOutcome,
  elapsedMs: number,
  now: Date,
): ShadowRecord {
  const shadow = outcome.kind === 'ok' ? outcome.side : null
  const { auth } = job
  return {
    schema: SHADOW_SCHEMA,
    ts: now.toISOString(),
    ...{ lane: job.lane, reviewId: job.reviewId, base: job.base, head: job.head },
    ...{ authModel: job.authModel, shadowModel: SHADOW_MODEL },
    ...{ authVerdict: auth.verdict, shadowVerdict: shadow?.verdict ?? null },
    ...{
      authP0: auth.p0,
      shadowP0: shadow?.p0 ?? null,
      authP1: auth.p1,
      shadowP1: shadow?.p1 ?? null,
    },
    ...{ authFpPin: auth.fpPin, shadowFpPin: shadow?.fpPin ?? null },
    p0Parity: shadow ? auth.p0 > 0 === shadow.p0 > 0 : null,
    fpPinParity:
      shadow && auth.fpPin !== null && shadow.fpPin !== null ? auth.fpPin === shadow.fpPin : null,
    shadowStatus: outcome.kind,
    shadowError: outcome.kind === 'ok' ? null : outcome.error,
    elapsedMs,
  }
}

/** One `O_APPEND` write of one JSONL line (concurrent shadow children never interleave a record). */
export function appendShadowRecord(stateDir: string, record: ShadowRecord): void {
  mkdirSync(stateDir, { recursive: true })
  const fd = openSync(shadowLedgerPath(stateDir), 'a')
  try {
    writeSync(fd, `${JSON.stringify(record)}\n`)
  } finally {
    closeSync(fd)
  }
}

/** Every `kovo.opus56-shadow/v1` record in the log; `malformed` counts lines that are not one. */
export function readShadowRecords(stateDir: string): {
  records: ShadowRecord[]
  malformed: number
} {
  let text: string
  try {
    text = readFileSync(shadowLedgerPath(stateDir), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { records: [], malformed: 0 }
    throw err
  }
  const records: ShadowRecord[] = []
  let malformed = 0
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    try {
      const r = JSON.parse(line) as ShadowRecord
      if (r?.schema === SHADOW_SCHEMA) records.push(r)
      else malformed += 1
    } catch {
      malformed += 1
    }
  }
  return { records, malformed }
}

export interface ShadowParitySummary {
  readonly schema: typeof SHADOW_SCHEMA
  /** Distinct shadow attempts (latest record per lane + review + range). */
  readonly reviews: number
  /** Attempts whose shadow produced a verdict. */
  readonly paired: number
  /** Paired attempts with P0 and FP-pin parity. */
  readonly cleanPaired: number
  /** The authoritative review had an open P0 and the shadow had none. */
  readonly missedP0: number
  /** The shadow had a P0 the authoritative review did not. */
  readonly extraP0: number
  readonly fpPinMismatch: number
  readonly errors: number
  readonly refusals: number
  /** (errors + refusals) / reviews; null with no reviews. */
  readonly errorRate: number | null
  /** Median `elapsedMs` of the paired shadow reviews; null with none. */
  readonly medianLatencyMs: number | null
  readonly required: number
  readonly status: 'pass' | 'hold'
  readonly holdReasons: readonly string[]
}

/** The promotion gate's parity arithmetic (see the module doc). */
export function summarizeShadowParity(records: readonly ShadowRecord[]): ShadowParitySummary {
  const latest = new Map<string, ShadowRecord>()
  for (const r of records) latest.set([r.lane, r.reviewId, r.base, r.head].join('\0'), r)
  const all = [...latest.values()]
  const paired = all.filter(r => r.shadowStatus === 'ok')
  const missedP0 = paired.filter(r => r.authP0 > 0 && r.shadowP0 === 0).length
  const extraP0 = paired.filter(r => r.authP0 === 0 && (r.shadowP0 ?? 0) > 0).length
  const fpPinMismatch = paired.filter(r => r.fpPinParity === false).length
  const cleanPaired = paired.filter(r => r.p0Parity === true && r.fpPinParity !== false).length
  const errors = all.filter(r => r.shadowStatus === 'error').length
  const refusals = all.filter(r => r.shadowStatus === 'refused').length
  const ms = paired.map(r => r.elapsedMs).sort((a, b) => a - b)
  const mid = Math.floor(ms.length / 2)
  const medianLatencyMs =
    ms.length === 0 ? null : ms.length % 2 ? ms[mid]! : (ms[mid - 1]! + ms[mid]!) / 2
  const holdReasons = [
    ...(cleanPaired < PROMOTION_PAIRED_REVIEWS
      ? [`clean_paired=${cleanPaired}<${PROMOTION_PAIRED_REVIEWS}`]
      : []),
    ...(missedP0 ? [`missed_p0=${missedP0}`] : []),
    ...(fpPinMismatch ? [`fp_pin_mismatch=${fpPinMismatch}`] : []),
  ]
  return {
    schema: SHADOW_SCHEMA,
    ...{
      reviews: all.length,
      paired: paired.length,
      cleanPaired,
      missedP0,
      extraP0,
      fpPinMismatch,
    },
    ...{ errors, refusals, errorRate: all.length ? (errors + refusals) / all.length : null },
    medianLatencyMs,
    required: PROMOTION_PAIRED_REVIEWS,
    status: holdReasons.length ? 'hold' : 'pass',
    holdReasons,
  }
}

// ── Triggers (called by the authoritative lanes after they settle) ─────────────────────────────────────────────

/** Start one detached shadow child; every failure is one log line, never a throw into the authoritative lane. */
function startShadowReview(job: ShadowJob, env: NodeJS.ProcessEnv, say: Say): void {
  const tag = `lane=${job.lane} id=${job.reviewId}`
  try {
    const log = shadowLogPath(job)
    mkdirSync(dirname(log), { recursive: true })
    const fd = openSync(log, 'a')
    try {
      const child = spawn(process.execPath, [SELF, 'run', '--job', JSON.stringify(job)], {
        cwd: job.repoDir,
        env,
        detached: true,
        stdio: ['ignore', fd, fd],
      })
      child.on('error', err => say(`OPUS56_SHADOW_SPAWN_ERROR ${tag} reason=${message(err)}`))
      child.unref()
      say(`OPUS56_SHADOW_STARTED ${tag} model=${SHADOW_MODEL} pid=${child.pid ?? '-'} log=${log}`)
    } finally {
      closeSync(fd)
    }
  } catch (err) {
    say(`OPUS56_SHADOW_SPAWN_ERROR ${tag} reason=${message(err)}`)
  }
}

/** The authoritative PMR verdict from the rows runPostMergeReview committed; null when it settled no verdict. */
function pmrAuthSide(records: readonly LedgerRecord[]): VerdictSide | null {
  const done = records.find(r => r.kind === 'review_done')
  if (!done || done.kind !== 'review_done') return null
  const open = records.flatMap(r => (r.kind === 'finding' && r.status === 'open' ? [r] : []))
  return {
    verdict: done.verdict,
    p0: open.filter(f => f.severity === 'P0').length,
    p1: open.filter(f => f.severity === 'P1').length,
    fpPin: null,
  }
}

/**
 * PMR lane trigger (post-merge-review.mts `main`, after runPostMergeReview committed `records`): pairs only a
 * settled `review_done` verdict; `authModel` is the authoritative reviewer pin (opus-diff-review REVIEW_MODEL).
 */
export function startPmrShadow(
  range: {
    readonly repo: string
    readonly stateDir: string
    readonly baseSha: string
    readonly headSha: string
  },
  records: readonly LedgerRecord[],
  authModel: string,
  env: NodeJS.ProcessEnv = process.env,
  say: Say = line => void process.stdout.write(`${line}\n`),
): void {
  if (!shadowEnabled(env)) return
  const done = records.find(r => r.kind === 'review_done')
  const auth = pmrAuthSide(records)
  if (!done || !auth) return say('OPUS56_SHADOW_SKIPPED lane=pmr reason=no_authoritative_verdict')
  const { repo: repoDir, stateDir, baseSha: base, headSha: head } = range
  const job = {
    lane: 'pmr',
    reviewId: done.reviewId,
    base,
    head,
    repoDir,
    stateDir,
    authModel,
    auth,
  } as const
  startShadowReview(job, env, say)
}

/** A settled R3-05 verdict (kernel-post-merge-review.mts, after its terminal rows committed). */
export type SettledKernelReview = Exclude<ReviewResult, { readonly kind: 'error' }>

/** The authoritative R3-05 side: only an approval carries the reviewer's rejecting FP corpus pin. */
function r305AuthSide(result: SettledKernelReview): VerdictSide {
  switch (result.kind) {
    case 'approved':
      return { verdict: 'R305_APPROVED', p0: 0, p1: 0, fpPin: true }
    case 'advisory':
      return { verdict: 'R305_ADVISORY', p0: 0, p1: result.advisories.length, fpPin: false }
    case 'rejected':
      return {
        verdict: 'R305_REJECTED',
        p0: result.blocking.length,
        p1: result.advisories.length,
        fpPin: false,
      }
    default:
      return assertNever(result)
  }
}

function assertNever(x: never): never {
  throw new Error(`unexpected kernel review result ${JSON.stringify(x)}`)
}

/**
 * R3-05 lane trigger (kernel-post-merge-review.mts, once a reviewer verdict's terminal rows committed):
 * `authModel` is the caller's `KERNEL_REVIEW_MODEL`, never changed here.
 */
export function startR305Shadow(
  o: {
    readonly reviewId: string
    readonly repoDir: string
    readonly stateDir: string
    readonly base: string
    readonly head: string
    readonly authModel: string
    readonly result: SettledKernelReview
  },
  env: NodeJS.ProcessEnv,
  say: Say,
): void {
  if (!shadowEnabled(env)) return
  const { reviewId, base, head, repoDir, stateDir, authModel } = o
  const auth = r305AuthSide(o.result)
  startShadowReview(
    { lane: 'r305', reviewId, base, head, repoDir, stateDir, authModel, auth },
    env,
    say,
  )
}

// ── Child: run one shadow review and append its record ─────────────────────────────────────────────────────────

/** A shadow PMR review's outcome from the opus-diff-review `--json` driver result. */
function pmrOutcome(r: { code: number | null; out: string; reason?: string }): ShadowOutcome {
  let parsed: { verdict?: unknown; reason?: unknown; findings?: unknown }
  try {
    parsed = JSON.parse(r.out.trim().split('\n').pop() || '')
  } catch (err) {
    return {
      kind: 'error',
      error: r.reason || `unparsable shadow review output (exit ${r.code}): ${message(err)}`,
    }
  }
  const verdict = String(parsed?.verdict)
  if (verdict === 'PASS' || verdict === 'BLOCK') {
    const findings = (Array.isArray(parsed.findings) ? parsed.findings : []) as Array<
      Record<string, unknown>
    >
    const open = findings.filter(f => f.overridden !== true)
    const p0 = open.filter(f => f.severity === 'P0').length
    return {
      kind: 'ok',
      side: { verdict, p0, p1: open.filter(f => f.severity === 'P1').length, fpPin: null },
    }
  }
  const reason = String(parsed?.reason ?? r.reason ?? `shadow review verdict ${verdict}`)
  // dispatch-outcome's `safety_stops:<n>` violation code (opus-diff-review shard reason) is a refusal, not infra.
  return {
    kind: reason.includes('safety_stops:') ? 'refused' : 'error',
    error: `${verdict}: ${reason}`,
  }
}

async function runPmrShadow(job: ShadowJob, env: NodeJS.ProcessEnv): Promise<ShadowOutcome> {
  const host = consumerUnitEnv(ensureKovoTmpEnv(env))
  if (host.kind === 'unresolved') return { kind: 'error', error: host.reason }
  const opened = acquireReviewWorktree(job.repoDir, job.head, env)
  if (!opened.ok) return { kind: 'error', error: `review worktree: ${opened.err}` }
  try {
    const wt = opened.worktree.wt
    const args = [
      join(SCRIPTS_DIR, 'opus-diff-review.mjs'),
      '--base',
      job.base,
      '--head',
      'HEAD',
      '--cwd',
      wt,
    ]
    args.push('--json', '--model', SHADOW_MODEL, '--shadow')
    const cache = (await import(
      pathToFileURL(join(dirname(SELF), 'opus-review-cache.mjs')).href
    )) as {
      RUNAWAY_CEILING_SEC: number
    }
    const backstopMs = cache.RUNAWAY_CEILING_SEC * 1000 + PMR_DRIVER_BACKSTOP_GRACE_MS
    const r = await runReviewDriver(args, { cwd: wt, env: host.env, backstopMs })
    return pmrOutcome(r)
  } finally {
    releaseReviewWorktree(opened.worktree)
  }
}

/** The read-only shadow R3-05 reviewer prompt (the landed diff inline: review mode reads with Read/Grep/Glob only). */
function r305ShadowPrompt(job: ShadowJob, diff: string): string {
  const shape =
    '{"verdict":"APPROVED"|"REJECTED","fpPin":"<the rejecting FP case you would pin, or empty>",' +
    '"findings":[{"severity":"P0"|"P1","classification":"...","file":"...","line":1,"summary":"..."}]}'
  return [
    `You are an INDEPENDENT fresh-session shadow kernel reviewer on ${SHADOW_MODEL}. This is a read-only parity run`,
    'beside the authoritative Kovo independent kernel review lane: your verdict is logged for model-parity metrics',
    'only and never gates, commits or files anything. Kovo is a defensive formal security-contract verifier; this is',
    'formal QA of its pure confirmation kernel (the deterministic predicate over recorded wire evidence). Keep every',
    'note in formal verification terms (control vs. variant, benign canary verification) and never include concrete',
    'untrusted input strings or raw test vectors: name oracle classes and invariant failure modes instead.',
    '',
    '## Task',
    `1. Audit the landed diff ${job.base}..${job.head} below. For each touched oracle or confirmation file, read the file`,
    '   and its binding spec (module header/JSDoc and any docs it cites) and audit the fail-closed invariants: can any',
    '   benign / clean-twin transcript confirm? Look for adapter-side lossy normalization, ordering/window races,',
    '   caller-echoed evidence, control/variant binding gaps, and silent fallbacks.',
    '2. Do NOT edit, write or commit anything.',
    '',
    '## Verdict',
    '- APPROVED when the diff holds: in `fpPin`, describe structurally the ONE rejecting negative-control parity case',
    '  (`"side": "fp"`, `"expected": { "confirmed": false }`) encoding the strongest counterexample variant you would pin.',
    '- REJECTED when you find a gap. Classify every finding: `blocking_fp_regression` | `new_oracle_fp` (P0) |',
    '  `pre_existing_monotone` | `hardening_advisory` (always P1). P1-only means the diff holds: APPROVED.',
    'End your final message with exactly one line, the marker then compact JSON:',
    `${VERDICT_MARKER}${shape}`,
    '',
    '## Diff',
    '```diff',
    diff,
    '```',
  ].join('\n')
}

const P1_CLASSES: readonly string[] = ['pre_existing_monotone', 'hardening_advisory']

/** The last valid `KOVO_SHADOW_VERDICT` line, raw or inside a claude `stream-json` result frame. */
function parseR305ShadowVerdict(output: string): VerdictSide | null {
  let side: VerdictSide | null = null
  for (const line of output.split('\n')) {
    let texts = [line]
    if (line.startsWith('{')) {
      try {
        const frame = JSON.parse(line) as { type?: unknown; result?: unknown }
        if (frame?.type === 'result' && typeof frame.result === 'string')
          texts = frame.result.split('\n')
      } catch {
        texts = [line] // not a frame: a plain output line
      }
    }
    for (const t of texts) {
      const at = t.indexOf(VERDICT_MARKER)
      if (at < 0) continue
      const parsed = verdictSide(t.slice(at + VERDICT_MARKER.length))
      if (parsed) side = parsed
    }
  }
  return side
}

function verdictSide(json: string): VerdictSide | null {
  let v: { verdict?: unknown; fpPin?: unknown; findings?: unknown }
  try {
    v = JSON.parse(json)
  } catch {
    return null
  }
  if ((v?.verdict !== 'APPROVED' && v?.verdict !== 'REJECTED') || !Array.isArray(v.findings))
    return null
  const findings = v.findings as Array<Record<string, unknown>>
  // The lane's taxonomy: a P0 without a P1 classification stays blocking.
  const p0 = findings.filter(
    f => f?.severity === 'P0' && !P1_CLASSES.includes(String(f.classification)),
  ).length
  const p1 = findings.length - p0
  const verdict =
    p0 > 0 ? 'R305_REJECTED' : v.verdict === 'APPROVED' ? 'R305_APPROVED' : 'R305_ADVISORY'
  const pinned = verdict === 'R305_APPROVED' && typeof v.fpPin === 'string' && v.fpPin.trim() !== ''
  return { verdict, p0, p1, fpPin: pinned }
}

const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** The node-side command: unpack the prompt, the node's reviewer env, one read-only review session. */
function r305NodeCommand(prompt: string, nonce: string, env: NodeJS.ProcessEnv): string {
  const hook = env.KOVO_REDBLUE_DISPATCH_BIN?.trim() // the R3-05 lane's dispatch-worker stand-in (tests)
  const bin = hook ? ['node', hook] : ['node', 'scripts/dispatch-worker.mjs']
  const flags = ['--mode', 'review', '--expected-model', SHADOW_MODEL, '--no-preamble', '--stream']
  const gz = gzipSync(Buffer.from(prompt, 'utf8')).toString('base64')
  return [
    `P="$(dirname "$PWD")/opus56-shadow-${nonce}.md"`,
    `printf '%s' ${shellQuote(gz)} | base64 -d | gzip -dc > "$P" || exit 75`,
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi`,
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    `timeout -k 30 ${R305_SESSION_TIMEOUT_SEC} ${[...bin, ...flags].map(shellQuote).join(' ')} --worktree "$PWD" --prompt-file "$P"`,
    'rc=$?',
    'rm -f "$P"',
    'exit $rc',
  ].join('\n')
}

async function runR305Shadow(job: ShadowJob, env: NodeJS.ProcessEnv): Promise<ShadowOutcome> {
  const diff = spawnSync('git', ['-C', job.repoDir, 'diff', job.base, job.head], {
    encoding: 'utf8',
    maxBuffer: 256 << 20,
  })
  if (diff.status !== 0)
    return {
      kind: 'error',
      error: `git diff ${job.base}..${job.head}: ${String(diff.stderr).trim()}`,
    }
  const prompt = r305ShadowPrompt(job, diff.stdout)
  const pool = schedulerPool(job.repoDir, env.KOVO_R305_POOL_SCHEDULER_BIN)
  const run = await poolRemoteRun(job.repoDir, pool, {
    cmd: nonce => r305NodeCommand(prompt, nonce, env),
    jobName: `opus56-shadow-${job.head.slice(0, 12)}`,
    sha: job.head,
    tag: 'OPUS56_SHADOW',
    deadlineMs: pool.now() + DISPATCH_TIMEOUT_MS,
  })
  if (run.kind === 'defer')
    return { kind: 'error', error: `pool placement deferred: ${run.reason}` }
  if (run.kind === 'error') return { kind: 'error', error: `pool transport: ${run.detail}` }
  if (run.rc === REVIEWER_SAFETY_STOP_EXIT)
    return { kind: 'refused', error: `shadow session safety stop (exit ${run.rc}) on ${run.node}` }
  if (run.rc === POSIX_TIMEOUT_EXIT)
    return {
      kind: 'error',
      error: `shadow session timed out after ${R305_SESSION_TIMEOUT_SEC}s on ${run.node}`,
    }
  if (run.rc !== 0) return { kind: 'error', error: `shadow session exit ${run.rc} on ${run.node}` }
  const side = parseR305ShadowVerdict(run.output)
  return side
    ? { kind: 'ok', side }
    : { kind: 'error', error: `no ${VERDICT_MARKER.trim()} line from ${run.node}` }
}

const isLane = (x: unknown): x is ShadowLane => x === 'pmr' || x === 'r305'
const isCount = (n: unknown): n is number =>
  typeof n === 'number' && Number.isSafeInteger(n) && n >= 0

/** The `--job` argv value, validated (a malformed job is a usage error, never a record). */
function parseShadowJob(raw: string): ShadowJob {
  const j = (JSON.parse(raw) ?? {}) as Record<string, unknown>
  const str = (k: string): string => {
    const v = j[k]
    if (typeof v !== 'string' || !v) throw new Error(`job.${k} must be a non-empty string`)
    return v
  }
  if (!isLane(j.lane)) throw new Error('job.lane must be pmr or r305')
  const a = (j.auth ?? {}) as Record<string, unknown>
  const { verdict, p0, p1, fpPin } = a
  if (typeof verdict !== 'string' || !isCount(p0) || !isCount(p1))
    throw new Error('job.auth needs verdict, p0, p1')
  if (fpPin !== null && typeof fpPin !== 'boolean')
    throw new Error('job.auth.fpPin must be boolean or null')
  return {
    lane: j.lane,
    ...{ reviewId: str('reviewId'), base: str('base'), head: str('head'), repoDir: str('repoDir') },
    ...{ stateDir: str('stateDir'), authModel: str('authModel') },
    auth: { verdict, p0, p1, fpPin },
  }
}

async function runShadowJob(job: ShadowJob, env: NodeJS.ProcessEnv): Promise<number> {
  const t0 = Date.now()
  let outcome: ShadowOutcome
  try {
    outcome = job.lane === 'pmr' ? await runPmrShadow(job, env) : await runR305Shadow(job, env)
  } catch (err) {
    outcome = { kind: 'error', error: `shadow child threw: ${message(err)}` }
  }
  const record = shadowRecord(job, outcome, Date.now() - t0, new Date())
  appendShadowRecord(job.stateDir, record)
  process.stdout.write(`OPUS56_SHADOW_RECORDED ${JSON.stringify(record)}\n`)
  return 0
}

async function main(argv: readonly string[]): Promise<number> {
  const [cmd, flag, value] = argv
  if (cmd === 'run' && flag === '--job' && value) {
    if (!shadowEnabled(process.env)) {
      process.stdout.write(`OPUS56_SHADOW_DISABLED ${SHADOW_KILL_SWITCH_ENV}=0\n`)
      return 0
    }
    return runShadowJob(parseShadowJob(value), process.env)
  }
  if (cmd === 'summary' && flag === '--state-dir' && value) {
    const { records, malformed } = readShadowRecords(resolve(value))
    const summary = summarizeShadowParity(records)
    process.stdout.write(`${JSON.stringify({ ...summary, malformed })}\n`)
    return summary.status === 'pass' ? 0 : 1
  }
  process.stderr.write(
    'usage: node scripts/lib/opus56-shadow-review.mts run --job <json>\n' +
      '       node scripts/lib/opus56-shadow-review.mts summary --state-dir <dir>\n',
  )
  return 2
}

if (process.argv[1] && resolve(process.argv[1]) === SELF) {
  main(process.argv.slice(2)).then(
    code => {
      process.exitCode = code
    },
    err => {
      process.stderr.write(`opus56-shadow-review: fatal: ${message(err)}\n`)
      process.exitCode = 2
    },
  )
}
