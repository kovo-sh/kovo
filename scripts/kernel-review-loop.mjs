#!/usr/bin/env node
/**
 * Autonomous Independent Kernel Review Loop (independent kernel review lane, AGENTS.md "Independent kernel review lane").
 *
 * Drives a confirmation-kernel branch from "author done" to "independently approved" without coordinator turns:
 *
 *   0. Pre-R1 fuzz gate: `node --test <fuzz-test>` ($0 LLM, ~1s, default `tests/kernel-property-fn-fp-fuzzer.test.ts`) in
 *      the worktree. A red fuzzer dispatches an Author Opus fix (`dispatch-worker.mjs --tier standard`) BEFORE any
 *      review round is spent (re-checked before every round; bounded by `--max-fuzz-fixes`).
 *   1. Round N: a FRESH independent Reviewer Opus session (`dispatch-worker.mjs --tier standard --mode implement`;
 *      every dispatch is a new `claude -p` session that never saw the author's context) audits `git diff <base>..HEAD`
 *      against the touched oracles' fail-closed invariants and writes a structured verdict file (outside the repo):
 *        - APPROVED: it scaffolded `tests/parity/{corpus,pin-signatures}/<case-id>.json` (a `side: "fp"` case with
 *          `expected.confirmed: false` + its signature pin) and committed both with `Reviewed-by: <reviewer-model> <case-id>`
 *          (plus `Closes-post-review: <review-id>` on the SAME commit for `--review-id`). The loop then independently
 *          verifies: the corpus case, its pin (fail fast), the git trailer(s), that the reviewer's commits touch ONLY
 *          parity-corpus files, a clean tree, `node scripts/check-kernel-review.ts --base <base>`, with `--review-id`
 *          that `check-kernel-review.ts --list-pending --json` reports the review CLOSED, and
 *          (when `<base>..HEAD` adds a `side: "tp"` corpus case, after a host commit of the refreshed TP-invariance baseline)
 *          `bash scripts/worker-gate.sh --preflight` ON A POOL NODE at HEAD (`--recut-from M`: M..HEAD recut onto main,
 *          lib/kernel-review-closer-preflight.mts; no pool node = inconclusive, never a local run). All green -> exit 0.
 *        - REJECTED: typed findings (classification -> P0/P1, lib/kernel-review-verdict.mts). The host runs each P0's inline
 *          repro against HEAD and base (lib/kernel-review-repro-gate.mts) and rewrites the verdict file host-gated; P0s left
 *          are SANITIZED (code refs kept; variant-input-shaped spans, URLs, credentials redacted) and feed an Author Opus
 *          dispatch, then Round N+1. P1-only (ADVISORY) never dispatches the author. An APPROVED that fails ONLY the
 *          format gates (corpus / pin / trailers) gets FORMAT_RETRY_BUDGET in-round reviewer retries.
 *   2. `dispatch-worker.mjs` exit 42 (`safety_stops` / model-downgrade handoff) stops the loop cleanly with exit 42 and
 *      a concise handoff summary so the post-merge route escalates to Opus Cyber (else waits) on the preserved worktree.
 *
 * Hard timeouts (bls-05 K-18b): every child is bounded so a hung dispatch / fuzz / gate / git step can never silently
 * stall the 24h review SLA. Dispatch sessions get `--dispatch-timeout-ms` (default 3h), every other step
 * `--step-timeout-ms` (default 30m), git plumbing GIT_STEP_TIMEOUT_MS. A timed-out child gets SIGTERM, then SIGKILL after
 * PROCESS_KILL_GRACE_MS, and the loop stops with `status=inconclusive` naming the step; git also fails closed on non-zero.
 *
 * Output (token budget): stdout is ONE machine-readable line
 *   `[kernel-redblue] DONE status=<approved|handoff|rejected|exhausted|fuzz_failed|no_verdict|inconclusive|error> exit=<n>
 *    rounds=<N> head=<sha> log=<path>`
 * plus <= 10 summary lines on non-approved outcomes. Progress notes go to stderr; raw step output, prompts, verdict
 * files and a JSONL event log live OUTSIDE the repo (`$KOVO_REDBLUE_LOG_DIR`, default
 * `${KOVO_STATE_DIR:-~/.config/kovo}/redblue-logs/<worktree>-<stamp>/`).
 *
 * Test hooks: `KOVO_REDBLUE_DISPATCH_BIN` replaces `scripts/dispatch-worker.mjs` (same argv; `.mjs/.js/.ts` run via
 * node). Dispatch children also get `KOVO_REDBLUE_ROLE`, `KOVO_REDBLUE_ROUND`, `KOVO_REDBLUE_VERDICT_FILE`.
 * `runRedBlueLoop(options, deps)` takes an injectable `deps.run` for hermetic unit tests.
 *
 * Exit codes: 0 approved, 1 not approved (rejected/exhausted/fuzz_failed/no_verdict/error), 2 usage, 42 handoff.
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { writeGeneratedBrief } from './lib/log-redact.mts'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { INFRA_FAULT_EXIT, childVerdict, gateVerdict, verdictExits } from './lib/merge-infra-verdict.mts'
import { reapWorktreeOrphans, runProcess } from './lib/kernel-review-dispatch-process.mts'
import { gitTrailerLines } from './lib/kernel-post-review.ts'
import { AUTHOR_LAUNCH, proxyModelRefusal, resolveDispatchCommand, reviewerLaunch } from './lib/kernel-review-launcher.mts'
import { POOL_PREFLIGHT_GATE, runPoolPreflight } from './lib/kernel-review-pool-preflight.mts'
import { recutCloserPreflightTip } from './lib/kernel-review-closer-preflight.mts'
import { closureScanFailures, readTeedLog, resetTeedLog } from './lib/kernel-review-closure-scan.mts'
import { redblueReceiptLines } from './lib/r305-review-receipt.mts'
import { formatFinding, gatedVerdictDoc, parseVerdict, renderFindings, sanitizeText, summarizeTestFailure } from './lib/kernel-review-verdict.mts'
import { gateRepros } from './lib/kernel-review-repro-gate.mts'
import { CORPUS_DIR, FORMAT_RETRY_BUDGET, NO_NOTES, buildAuthorPrompt, buildReviewerPrompt } from './lib/kernel-review-prompts.mts'
import {
  GIT_STEP_TIMEOUT_MS, HANDOFF_EXIT_CODE, RedBlueUsageError, USAGE, USAGE_EXIT_CODE, optionsToArgv, parseArgs, resolveLogDir,
} from './lib/kernel-review-loop-options.mts'
import { TP_BASELINE_UPDATE, buildPlan, checkCorpusCase, checkPinSignature } from './lib/kernel-review-loop-plan.mts'
import { runFuzzGateStep } from './lib/kernel-review-fuzz-gate.mts'
import { spawnPoolScheduler } from './lib/post-job-remote-offload.mts'
export { resolveDispatchCommand }
export {
  BYPASS_ID_RE, DEFAULT_DISPATCH_TIMEOUT_MS, DEFAULT_FUZZ_TEST, DEFAULT_MAX_FUZZ_FIXES, DEFAULT_MAX_ROUNDS, DEFAULT_REVIEWER_MODEL,
  DEFAULT_STEP_TIMEOUT_MS, DEFAULT_VERDICT_GRACE_MS, GIT_STEP_TIMEOUT_MS, HANDOFF_EXIT_CODE, MAX_ROUNDS_CAP, RedBlueUsageError,
  TIMEOUT_CEILING_MS, USAGE, USAGE_EXIT_CODE, optionsToArgv, parseArgs, resolveLogDir,
} from './lib/kernel-review-loop-options.mts'
export { buildPlan, checkCorpusCase } from './lib/kernel-review-loop-plan.mts'
export { MAX_FINDINGS, MAX_FINDING_CHARS, formatFinding, parseVerdict, sanitizeFinding, sanitizeText, summarizeTestFailure }
  from './lib/kernel-review-verdict.mts'

/** dispatch-worker.mjs's exits: 0 clean, 1 error, HANDOFF_EXIT_CODE handoff (137 OOM is a crash: no verdict). */
const DISPATCH_EXITS = verdictExits({ 0: 0, 1: 1, [HANDOFF_EXIT_CODE]: HANDOFF_EXIT_CODE })
/** `node --test` and check-kernel-review.ts: 0 pass, 1 fail; any other exit (2 usage, 3 git read) names no verdict. */
const PASS_FAIL_EXITS = verdictExits({ 0: 0, 1: 1 })
/** A git read: only exit 0 is its answer; any other exit (128 fatal) is no verdict, never "no files / clean tree". */
const GIT_READ_EXITS = verdictExits({ 0: 0 })
export { CORPUS_DIR, FORMAT_RETRY_BUDGET, buildAuthorPrompt, buildReviewerPrompt }
/** Files an independent reviewer may commit (negative-control corpus + the parity ratchet it may have to prune). */
export const REVIEWER_WRITABLE_RE = /^tests\/(?:parity\/|path-parity\.test\.ts$)/
/** Host-refreshed for a new TP corpus case (never reviewer-writable). */
const TP_BASELINE = 'scripts/tp-invariance-baseline.json'
export const SUMMARY_MAX_LINES = 10
export { OUTPUT_TAIL_BYTES, PROCESS_KILL_GRACE_MS, TIMEOUT_EXIT_CODE, runProcess } from './lib/kernel-review-dispatch-process.mts'
const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
const DONE_PREFIX = '[kernel-redblue] DONE'

/** `[dispatch-worker] DONE ...` line + optional `handoff: <path> reason=...` line from a dispatch summary. */
export function parseDispatchSummary(text) {
  const lines = String(text ?? '').split('\n')
  const done = lines.find((l) => l.startsWith('[dispatch-worker] DONE')) ?? null
  const handoff = lines.find((l) => l.startsWith('handoff: ')) ?? null
  const status = done ? (/\bstatus=(\S+)/.exec(done)?.[1] ?? null) : null
  return { done, handoff, status }
}

// ------------------------------------------------------------------------------------------------
// Process + filesystem helpers
// ------------------------------------------------------------------------------------------------
/** A step that prevents the loop from reaching a review verdict. */
export class RedBlueStepError extends Error {
  constructor(message, status) {
    super(message)
    this.name = 'RedBlueStepError'
    this.status = status
  }
}

const isInside = (child, parent) => {
  const rel = relative(parent, child)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

// ------------------------------------------------------------------------------------------------
// The loop
// ------------------------------------------------------------------------------------------------
export function formatDone({ status, exitCode, rounds, head, logPath, lines = [] }) {
  const first = `${DONE_PREFIX} status=${status} exit=${exitCode} rounds=${rounds} head=${head ?? '-'} log=${logPath ?? '-'}`
  return `${[first, ...lines.slice(0, SUMMARY_MAX_LINES)].join('\n')}\n`
}

/**
 * Run the loop. `deps.run(command, args, { cwd, env, logPath, timeoutMs })` -> `Promise<{ code, output, timedOut? }>` is
 * injectable for tests;
 * `deps.readFile` / `deps.now` / `deps.stdout` / `deps.stderr` / `deps.env` likewise; `deps.preflight` replaces the pool
 * placement of the approval preflight (lib/kernel-review-pool-preflight.mts `runPoolPreflight`); `deps.dispatch` places every
 * dispatch-worker session (the async post-merge lane: a pool node, lib/kernel-post-review-pool-session.mts).
 */
export async function runRedBlueLoop(options, deps = {}) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const run = deps.run ?? runProcess
  const readFile = deps.readFile ?? ((p) => readFileSync(p, 'utf8'))
  const now = deps.now ?? Date.now
  const poolPreflight = deps.preflight ?? runPoolPreflight
  const scheduler = deps.scheduler ?? spawnPoolScheduler
  /** Where a dispatch-worker session runs: here (`run`), or the caller's placement (lib/kernel-post-review-pool-session). */
  const dispatchRun = deps.dispatch ?? ((s) => run(s.command, [...s.prefix, ...s.flags, '--worktree', s.worktree,
    '--prompt-file', s.promptFile, '--log', s.dispatchLog, ...s.tail], {
    cwd: s.worktree, logPath: s.stdoutLog, timeoutMs: s.timeoutMs, processGroup: true, doneFile: s.doneFile,
    env: { ...s.env, ...s.extraEnv },
  }))

  let opts
  let worktree
  try {
    opts = parseArgs(Array.isArray(options) ? options : optionsToArgv(options))
    if (opts.help) { stdout.write(USAGE); return { exitCode: 0, status: 'help' } }
    worktree = resolve(opts.worktree)
    if (!existsSync(worktree) || !statSync(worktree).isDirectory()) throw new RedBlueUsageError(`--worktree ${worktree} is not a directory`)
  } catch (err) {
    if (err instanceof RedBlueUsageError) {
      stderr.write(`[kernel-redblue] error: ${err.message}\n\n${USAGE}`)
      return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: err.message }
    }
    throw err
  }
  const logDir = resolveLogDir({ opts, worktree, env, now: now() })
  if (isInside(logDir, worktree)) {
    stderr.write(`[kernel-redblue] error: log dir ${logDir} must be outside the worktree\n`)
    return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: 'log dir inside worktree' }
  }
  if (opts.dryRun) {
    const plan = buildPlan(opts, { worktree, env, logDir })
    stdout.write(`${JSON.stringify({ ...plan, fuzzTestExists: existsSync(join(worktree, opts.fuzzTest)) }, null, 2)}\n`)
    return { exitCode: 0, status: 'dry-run', plan }
  }
  if (!existsSync(join(worktree, opts.fuzzTest))) {
    stderr.write(`[kernel-redblue] error: fuzz test ${opts.fuzzTest} not found in ${worktree}\n`)
    return { exitCode: USAGE_EXIT_CODE, status: 'usage', reason: 'fuzz test missing' }
  }

  mkdirSync(logDir, { recursive: true })
  const logPath = join(logDir, 'loop.jsonl')
  const event = (kind, data = {}) => appendFileSync(logPath, `${JSON.stringify({ t: new Date(now()).toISOString(), kind, ...data })}\n`)
  const note = (text) => stderr.write(`[kernel-redblue] ${text}\n`)
  /** One step's exit, only when `exits` (that child's verdict exits) lists it; any other end throws `inconclusive`. */
  const checkStep = (res, label, timeoutMs, exits) => {
    const verdict = res.timedOut
      ? childVerdict({ kind: 'timed_out', detail: `${timeoutMs}ms` }, label, () => null)
      : gateVerdict(res.code, label, exits)
    if (verdict.kind === 'inconclusive') throw new RedBlueStepError(verdict.detail, 'inconclusive')
    return verdict.value
  }
  /** Fail closed: a hung or failing git read must never be mistaken for "no commits / clean tree / no files". */
  const git = async (args) => {
    const res = await run('git', args, { cwd: worktree, env, timeoutMs: GIT_STEP_TIMEOUT_MS })
    checkStep(res, `git ${args[0]}`, GIT_STEP_TIMEOUT_MS, GIT_READ_EXITS)
    return res.output.trim()
  }
  /** `git` whose WHOLE output gates a verdict: read from the teed log, never the OUTPUT_TAIL_BYTES tail (fails open). */
  const gitFull = async (args, logName) => {
    const logPath = join(logDir, logName)
    resetTeedLog(logPath)
    const res = await run('git', args, { cwd: worktree, env, logPath, timeoutMs: GIT_STEP_TIMEOUT_MS })
    checkStep(res, `git ${args[0]}`, GIT_STEP_TIMEOUT_MS, GIT_READ_EXITS)
    return readTeedLog(logPath).trim()
  }
  /** Best-effort HEAD for the DONE line only (`-` when unreadable); never gates a verdict. */
  const head = async () => {
    const res = await run('git', ['rev-parse', '--short', 'HEAD'], { cwd: worktree, env, timeoutMs: GIT_STEP_TIMEOUT_MS })
    return res.code === 0 && !res.timedOut ? res.output.trim() || null : null
  }
  event('start', {
    worktree, base: opts.base, bypassId: opts.bypassId, reviewId: opts.reviewId ?? null, maxRounds: opts.maxRounds, fuzzTest: opts.fuzzTest,
    priorGateFailures: opts.priorGateFailures.length, dispatchTimeoutMs: opts.dispatchTimeoutMs, stepTimeoutMs: opts.stepTimeoutMs,
  })
  note(`start worktree=${worktree} base=${opts.base} bypass-id=${opts.bypassId} max-rounds=${opts.maxRounds} log=${logPath}`)

  let reviewRounds = 0
  const finish = async (status, exitCode, lines = []) => {
    const sha = await head()
    event('done', { status, exitCode, rounds: reviewRounds, head: sha })
    const text = formatDone({ status, exitCode, rounds: reviewRounds, head: sha, logPath, lines: lines.map((l) => sanitizeText(l, 400)) })
    stdout.write(text)
    return { exitCode, status, rounds: reviewRounds, head: sha, logPath, summary: text }
  }

  /** One dispatch-worker run. Returns `{ code, summary }`; exit 42 / non-zero are handled by the caller. */
  const runDispatch = async (role, round, prompt, extraEnv = {}, tag = `${role}-r${round}`, doneFile = null) => {
    const promptFile = join(logDir, `${tag}.prompt.md`)
    writeGeneratedBrief(promptFile, prompt)
    const launch = role === 'review' ? reviewerLaunch(opts) : AUTHOR_LAUNCH
    const refusal = proxyModelRefusal(launch, opts.reviewerModel, env)
    event('dispatch_route', { role, round, route: launch.route, refusal })
    if (refusal !== null) throw new RedBlueStepError(`${role} dispatch refused: ${refusal}`, 'error')
    const spec = { ...resolveDispatchCommand(env, launch), flags: launch.flags, tail: launch.tail, program: launch.program,
      route: launch.route, worktree, promptFile, dispatchLog: join(logDir, `${tag}.dispatch.log`),
      stdoutLog: join(logDir, `${tag}.stdout.log`), timeoutMs: opts.dispatchTimeoutMs, doneFile, env,
      extraEnv: { KOVO_REDBLUE_ROLE: role === 'review' ? 'reviewer' : 'author', KOVO_REDBLUE_ROUND: String(round), ...extraEnv } }
    note(`round ${round}: dispatch ${role === 'review' ? 'independent Reviewer' : 'Author'} ${launch.route}`)
    const res = await dispatchRun(spec)
    const summary = parseDispatchSummary(res.output)
    const timedOut = res.timedOut === true
    event('dispatch', { role, round, code: res.code, status: summary.status, timedOut, ended: res.ended ?? null })
    const reap = await reapWorktreeOrphans(worktree) // a detached daemon (own session) outlives the group kill
    if (reap.kind !== 'reaped' || reap.pids.length > 0) {
      event('reap', { role, round, result: reap.kind, pids: reap.pids ?? [], failed: reap.failed ?? [], detail: reap.detail ?? null })
    }
    return { code: res.code, output: res.output, summary, timedOut }
  }
  const dispatchOutcome = async (role, round, res) => {
    const code = checkStep(res, `${role} dispatch in round ${round} (--dispatch-timeout-ms)`, opts.dispatchTimeoutMs, DISPATCH_EXITS)
    if (code === HANDOFF_EXIT_CODE) {
      return finish('handoff', HANDOFF_EXIT_CODE, [
        `${role} dispatch exited ${HANDOFF_EXIT_CODE} (safety stop / model handoff) in round ${round}; worktree preserved untouched.`,
        `next: the reviewer route escalates (Opus Cyber, else wait for an Opus tier) on ${worktree} and re-runs this loop.`,
        ...(res.summary.handoff ? [res.summary.handoff] : []),
      ])
    }
    if (code !== 0) {
      return finish('error', 1, [`${role} dispatch exited ${code} in round ${round}`, ...(res.summary.done ? [res.summary.done] : [])])
    }
    return null
  }

  /** Pre-round fuzz gate with bounded Author fix attempts (never spends a review round on a red fuzzer). */
  const fuzzGate = async (round) => {
    if (opts.fuzzAttested) {
      const [at, dirty] = [await git(['rev-parse', 'HEAD']), await git(['status', '--porcelain', '--untracked-files=no'])]
      event('fuzz', { round, attested: opts.fuzzAttested, head: at, dirty: dirty !== '' })
      const short = at.slice(0, 12)
      if (at === opts.fuzzAttested && !dirty) { note(`round ${round}: fuzz gate green (attested at ${short})`); return null }
      const why = `--fuzz-attested ${opts.fuzzAttested.slice(0, 12)} does not cover HEAD ${short}${dirty ? ' (dirty)' : ''}`
      return finish('error', 1, [why])
    }
    for (let attempt = 0; ; attempt++) {
      const fuzzLog = join(logDir, `fuzz-r${round}-${attempt}.log`)
      const step = await runFuzzGateStep({ worktree, fuzzTest: opts.fuzzTest, env, timeoutMs: opts.stepTimeoutMs, logPath: fuzzLog,
        runHere: () => run(process.execPath, ['--test', opts.fuzzTest],
          { cwd: worktree, env, logPath: fuzzLog, timeoutMs: opts.stepTimeoutMs }),
        scheduler, say: note })
      if (step.kind === 'no-verdict') throw new RedBlueStepError(step.detail, 'inconclusive')
      const res = step.run
      event('fuzz', { round, attempt, code: res.code, timedOut: res.timedOut === true })
      const code = checkStep(res, `fuzz gate node --test ${opts.fuzzTest} (--step-timeout-ms) in round ${round}`, opts.stepTimeoutMs, PASS_FAIL_EXITS)
      if (code === 0) { note(`round ${round}: fuzz gate green`); return null }
      const failure = summarizeTestFailure(res.output)
      note(`round ${round}: fuzz gate RED (${failure.length} line(s)); ${attempt < opts.maxFuzzFixes ? 'dispatching Author fix' : 'no fix attempts left'}`)
      if (attempt >= opts.maxFuzzFixes) return finish('fuzz_failed', 1, [`fuzz gate ${opts.fuzzTest} still red after ${attempt} author fix attempt(s)`, ...failure])
      const fix = await runDispatch('author', round, buildAuthorPrompt({ base: opts.base, round, fuzzFailure: failure, fuzzTest: opts.fuzzTest }),
        {}, `author-r${round}-fuzzfix${attempt}`)
      const stop = await dispatchOutcome('author', round, fix)
      if (stop) return stop
    }
  }

  /**
   * Independent post-approval verification; returns human-readable failures (empty = approved), each typed:
   * `format` (corpus JSON / pin signature / trailers / their check-kernel-review provenance + closure scan),
   * `breach` (reviewer touched non-parity files or left the tree dirty), `preflight` (the pool preflight's tests, or a
   * refused TP-invariance baseline refresh: both are the author's to fix).
   */
  const verifyApproval = async (preReviewHead) => {
    const failures = []
    const kinds = new Set()
    const fail = (msg, kind) => { failures.push(msg); kinds.add(kind) }
    const corpus = checkCorpusCase(worktree, opts.bypassId, readFile)
    if (!corpus.ok) fail(corpus.reason, 'format')
    // Git trailer paragraphs only, per commit: a prose mention never counts, and a closure needs both on ONE commit.
    const trailer = `Reviewed-by: ${opts.reviewerModel} ${opts.bypassId}`
    const closesTrailer = opts.reviewId ? `Closes-post-review: ${opts.reviewId}` : null
    const commits = (await git(['log', '-z', '--format=%B', `${preReviewHead}..HEAD`])).split('\0')
      .map((m) => gitTrailerLines(m).map((l) => l.trim()))
    const reviewed = commits.filter((t) => t.includes(trailer))
    if (reviewed.length === 0) fail(`no reviewer commit in this round carries the git trailer ${trailer}`, 'format')
    else if (closesTrailer && !reviewed.some((t) => t.includes(closesTrailer))) {
      fail(`the reviewer commit carrying ${trailer} lacks the git trailer ${closesTrailer} (both must be on one commit)`, 'format')
    }
    const touched = (await gitFull(['diff', '--name-only', `${preReviewHead}..HEAD`], `reviewer-files-r${reviewRounds}.log`))
      .split('\n').filter(Boolean)
    const foreign = touched.filter((f) => !REVIEWER_WRITABLE_RE.test(f))
    if (foreign.length > 0) {
      fail(`reviewer commits touched non-parity files (independence breach): ${foreign.slice(0, 5).join(', ')}`, 'breach')
    }
    const dirty = (await git(['status', '--porcelain', '--untracked-files=no'])).split('\n').filter(Boolean)
    if (dirty.length > 0) fail(`worktree has ${dirty.length} uncommitted tracked change(s)`, 'breach')
    const review = await run(process.execPath, ['scripts/check-kernel-review.ts', '--base', opts.base],
      { cwd: worktree, env, logPath: join(logDir, `check-kernel-review-r${reviewRounds}.log`), timeoutMs: opts.stepTimeoutMs })
    const reviewLabel = `check-kernel-review.ts --base ${opts.base}`
    const reviewCode = checkStep(review, reviewLabel, opts.stepTimeoutMs, PASS_FAIL_EXITS)
    if (reviewCode !== 0) fail(`${reviewLabel} exited ${reviewCode}`, 'format')
    if (opts.reviewId) for (const f of await postReviewClosureFailures()) fail(f, 'format')
    const gateResult = () => {
      const only = (kind) => failures.length > 0 && kinds.size === 1 && kinds.has(kind)
      const res = { failures, preflightOnly: only('preflight'), formatOnly: only('format') }
      event('approval_gates', { round: reviewRounds, failures: failures.length, gateFailures: failures.map((f) => sanitizeText(f)),
        kinds: [...kinds], formatOnly: res.formatOnly })
      return res
    }
    const pinFailure = checkPinSignature(worktree, opts.bypassId, readFile)
    if (pinFailure) { fail(pinFailure, 'format'); return gateResult() }
    // Every reviewer gate passed: only now may the host add its own commit (a failed approval keeps the reviewer's HEAD).
    if (failures.length === 0) {
      const refused = await refreshTpBaseline()
      if (refused) { fail(refused, 'preflight'); return gateResult() }
    }
    // Pool node only: no node / a transport fault is inconclusive (exit 75), never a local run or a rejection.
    const recut = opts.recutFrom ? recutCloserPreflightTip({ worktree, env, from: opts.recutFrom }) : null
    if (recut?.kind === 'failed') throw new RedBlueStepError(`closer recut onto main for the preflight: ${recut.detail}`, 'inconclusive')
    const [at, mainBase] = recut ? [recut.tip, recut.main] : [await git(['rev-parse', 'HEAD']), await git(['merge-base', 'HEAD', 'main'])]
    const preflight = await poolPreflight({ worktree, head: at, base: mainBase, timeoutMs: opts.stepTimeoutMs, env,
      jobName: `r305-preflight-${at.slice(0, 12)}` })
    writeFileSync(join(logDir, `preflight-r${reviewRounds}.log`), `node=${preflight.node ?? '-'}\n${preflight.output}`)
    event('preflight', { round: reviewRounds, node: preflight.node, verdict: preflight.verdict.kind })
    if (preflight.verdict.kind === 'inconclusive') throw new RedBlueStepError(preflight.verdict.detail, 'inconclusive')
    const preflightCode = preflight.verdict.value
    if (preflightCode !== 0) {
      const why = summarizeTestFailure(preflight.output, 4).join(' | ') || 'see log'
      fail(`${POOL_PREFLIGHT_GATE} exited ${preflightCode} on ${preflight.node}: ${why}`, 'preflight')
    }
    return gateResult()
  }

  /**
   * When the branch adds a TP corpus case, refresh the TP-invariance baseline and commit that one file. Returns the
   * refusal (the fuzzer wrote nothing), or null; exit 2 (incomplete run) is no verdict and stops the loop.
   */
  const refreshTpBaseline = async () => {
    const added = (await gitFull(['diff', '--name-only', '--no-renames', '--diff-filter=A', `${opts.base}..HEAD`, '--', `${CORPUS_DIR}/*.json`],
      `added-corpus-r${reviewRounds}.log`)).split('\n').filter(Boolean)
    let hasTp
    try { hasTp = added.some((f) => JSON.parse(readFile(join(worktree, f)))?.side === 'tp') } catch (err) {
      return `cannot read the added parity corpus cases: ${err?.message ?? err}`
    }
    if (!hasTp) return null
    const label = `node ${TP_BASELINE_UPDATE.join(' ')}`
    note(`round ${reviewRounds}: new TP corpus case; ${label}`)
    const update = await run(process.execPath, TP_BASELINE_UPDATE,
      { cwd: worktree, env, logPath: join(logDir, `tp-baseline-r${reviewRounds}.log`), timeoutMs: opts.stepTimeoutMs })
    const code = checkStep(update, label, opts.stepTimeoutMs, PASS_FAIL_EXITS)
    event('tp_baseline', { round: reviewRounds, code })
    if (code !== 0) {
      const why = update.output.split('\n').find((l) => l.includes('baseline not written:')) ?? 'see log'
      return `${label} exited ${code}: ${sanitizeText(why)}`
    }
    const diff = await run('git', ['diff', '--quiet', '--', TP_BASELINE], { cwd: worktree, env, timeoutMs: GIT_STEP_TIMEOUT_MS })
    if (checkStep(diff, 'git diff --quiet', GIT_STEP_TIMEOUT_MS, PASS_FAIL_EXITS) === 0) return null
    await git(['commit', '-q', '-m', 'chore(tp-invariance): refresh the baseline for the new TP corpus case', '--', TP_BASELINE])
    return null
  }

  /** The gate's own backlog scan is the closure authority: the review must be listed CLOSED at HEAD. */
  const postReviewClosureFailures = async () => {
    const scanLog = join(logDir, `list-pending-r${reviewRounds}.log`)
    resetTeedLog(scanLog)
    const res = await run(process.execPath, ['scripts/check-kernel-review.ts', '--list-pending', '--json'],
      { cwd: worktree, env, logPath: scanLog, timeoutMs: opts.stepTimeoutMs })
    const label = 'check-kernel-review.ts --list-pending --json'
    const code = checkStep(res, label, opts.stepTimeoutMs, PASS_FAIL_EXITS)
    // The whole teed scan, never the in-memory tail (OUTPUT_TAIL_BYTES): lib/kernel-review-closure-scan.mts.
    return closureScanFailures({ logPath: scanLog, code, label, reviewId: opts.reviewId })
  }

  /**
   * One reviewer session of `round` (`attempt` 0 = the round's review, >= 1 = a format-only approval retry): dispatch,
   * parse, host repro gate (lib/kernel-review-repro-gate.mts), then write the host-gated verdict over the verdict file (the
   * reviewer's raw file is kept as `<tag>.reviewer-verdict.json`). Returns `{ kind: 'stop' | 'retry_unusable' | 'verdict' }`.
   */
  const reviewOnce = async (round, attempt, preReviewHead, notes) => {
    const verdictFile = join(logDir, `review-r${round}.verdict.json`)
    const tag = attempt === 0 ? `review-r${round}` : `review-r${round}-retry${attempt}`
    if (attempt > 0 && existsSync(verdictFile)) renameSync(verdictFile, join(logDir, `review-r${round}-a${attempt - 1}.verdict.json`))
    const reviewer = await runDispatch('review', round, buildReviewerPrompt({
      base: opts.base, bypassId: opts.bypassId, round, maxRounds: opts.maxRounds, verdictFile, reviewerModel: opts.reviewerModel,
      reviewId: opts.reviewId, notes, receipt: redblueReceiptLines(preReviewHead, opts),
    }), { KOVO_REDBLUE_VERDICT_FILE: verdictFile }, tag,
    { path: verdictFile, graceMs: opts.verdictGraceMs, isDone: (text) => parseVerdict({ verdictFileText: text }) !== null })
    const code = checkStep(reviewer, `reviewer dispatch in round ${round} (--dispatch-timeout-ms)`, opts.dispatchTimeoutMs, DISPATCH_EXITS)
    if (attempt > 0 && code !== 0 && code !== HANDOFF_EXIT_CODE) {
      return { kind: 'retry_unusable', detail: `format retry dispatch exited ${code}` }
    }
    const reviewStop = await dispatchOutcome('reviewer', round, reviewer)
    if (reviewStop) return { kind: 'stop', result: reviewStop }
    let verdictFileText = ''
    try { verdictFileText = readFile(verdictFile) } catch { /* fall back to the dispatch summary */ }
    const parsed = parseVerdict({ verdictFileText, stdoutText: reviewer.output })
    if (!parsed) {
      event('verdict', { round, attempt, verdict: null, findings: 0, source: null })
      if (attempt > 0) return { kind: 'retry_unusable', detail: 'format retry produced no VERDICT' }
      const why = `round ${round}: reviewer produced no VERDICT (verdict file or VERDICT: line); failing closed`
      return { kind: 'stop', result: await finish('no_verdict', 1, [why]) }
    }
    if (verdictFileText.trim()) writeFileSync(join(logDir, `${tag}.reviewer-verdict.json`), verdictFileText)
    const gate = await gateRepros(parsed, { run, worktree, base: opts.base, logDir, round, env, gitTimeoutMs: GIT_STEP_TIMEOUT_MS })
    const verdict = gate.verdict
    writeFileSync(verdictFile, `${JSON.stringify(gatedVerdictDoc(verdict), null, 2)}\n`)
    event('verdict', { round, attempt, verdict: parsed.reviewerVerdict, effective: verdict.verdict, findings: verdict.findings.length,
      advisories: verdict.advisories.length, reproRuns: gate.runs, source: parsed.source })
    note(`round ${round}: VERDICT ${parsed.reviewerVerdict} -> ${verdict.verdict} (${verdict.findings.length} P0, `
      + `${verdict.advisories.length} P1 advisory)`)
    return { kind: 'verdict', verdict }
  }

  // A step error stops the loop with a DONE line naming the step.
  try {
    let notes = opts.priorGateFailures.length > 0 ? { kind: 'prior_gate', lines: opts.priorGateFailures } : NO_NOTES
    let lastFindings = []
    let formatRetries = 0
    for (let round = 1; round <= opts.maxRounds; round++) {
      const fuzzStop = await fuzzGate(round)
      if (fuzzStop) return fuzzStop
      reviewRounds = round
      const preReviewHead = (await git(['rev-parse', 'HEAD'])) || 'HEAD'
      let authorPrompt = null
      let failedGates = []
      for (let attempt = 0; ; attempt++) {
        const r = await reviewOnce(round, attempt, preReviewHead, notes)
        notes = NO_NOTES
        if (r.kind === 'stop') return r.result
        if (r.kind === 'retry_unusable') {
          return finish('exhausted', 1, [`round ${round} approval failed the independent gate (${r.detail}):`, ...failedGates])
        }
        const { verdict } = r
        if (verdict.verdict === 'REJECTED') {
          lastFindings = verdict.findings
          if (round === opts.maxRounds) {
            const lead = `REJECTED in final round ${round}/${opts.maxRounds}; findings (sanitized):`
            return finish('exhausted', 1, [lead, ...renderFindings(lastFindings)])
          }
          authorPrompt = buildAuthorPrompt({ base: opts.base, round, findings: lastFindings, fuzzTest: opts.fuzzTest })
          break
        }
        if (verdict.verdict === 'ADVISORY') {
          const lines = renderFindings(verdict.advisories)
          if (round === opts.maxRounds) {
            return finish('exhausted', 1, [`REJECTED in final round ${round} with only P1 advisories (no host-verified P0):`, ...lines])
          }
          notes = { kind: 'advisory_only', lines }
          break
        }
        const gates = await verifyApproval(preReviewHead)
        if (gates.failures.length === 0) return finish('approved', 0)
        failedGates = gates.failures
        note(`round ${round}: approval failed ${gates.failures.length} independent gate(s)`)
        if (gates.formatOnly && formatRetries < FORMAT_RETRY_BUDGET) {
          formatRetries++
          event('format_retry', { round, attempt: attempt + 1, gateFailures: gates.failures.map((f) => sanitizeText(f)) })
          notes = { kind: 'format_retry', lines: gates.failures }
          continue
        }
        if (round === opts.maxRounds) {
          return finish('exhausted', 1, [`round ${round} approval failed the independent gate:`, ...gates.failures])
        }
        if (!gates.preflightOnly) { notes = { kind: 'prior_gate', lines: gates.failures }; break }
        authorPrompt = buildAuthorPrompt({ base: opts.base, round, gateFailures: gates.failures, fuzzTest: opts.fuzzTest })
        break
      }
      if (authorPrompt === null) continue
      const author = await runDispatch('author', round, authorPrompt)
      const authorStop = await dispatchOutcome('author', round, author)
      if (authorStop) return authorStop
    }
    return finish('exhausted', 1, [`no approval within ${opts.maxRounds} round(s)`, ...renderFindings(lastFindings)])
  } catch (err) {
    if (err instanceof RedBlueStepError) {
      return finish(err.status, err.status === 'inconclusive' ? INFRA_FAULT_EXIT : 1, [err.message])
    }
    throw err
  }
}

async function main() {
  const res = await runRedBlueLoop(process.argv.slice(2))
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[kernel-redblue] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
