/**
 * Worker-side pre-merge preflight + Opus seam review for kovo-dispatch (`--preflight-review`).
 * Runs from the `job-done` hook on an `implement` job that exited 0 (after the R3-05
 * kernel lane, BEFORE any merge) on the job's local worktree:
 *   1. `bash scripts/worker-gate.sh --preflight` (static / AST / size / tsc / unwired) in the worktree.
 *      Both the gate (`KOVO_GATE_BASE_REF`) and the review diff against `preflightReviewBase(job)`: the
 *      `--target-branch` tip when set (integration-branch streams), else `main`. The gate and the step-3
 *      repair session run on a pool node (`post-job-placement.mts`, kinds `preflight-review` / `kernel-review`;
 *      repair commits are pulled back onto the branch), on this host only when no remote is eligible.
 *   2. `scripts/opus-diff-review.mjs --json` over `merge-base(<base>, branch)..branch` (8-Rule seam gate).
 *   3. A failing preflight, or any un-overridden P0 finding / P1 R1–R6 finding, triggers at most
 *      MAX_SELF_REPAIR focused repair turns (pinned Opus dispatch-worker on the same worktree); then
 *      1–2 re-run on the new head. Still dirty -> `{ ok: false }` (the job fails closed, never merges).
 *   4. Clean + reviewer PASS -> a tree-SHA-bound `refs/notes/premerge-opus-review` note in exactly the
 *      format `merge-batch.mjs` verifies (formatPremergeReviewNote / verifyPremergeReview), so the
 *      merge train skips only the redundant per-branch seam review. A degraded / errored review writes
 *      no note (merge-batch then runs the full review; the merged-tree gate + R3-05 are never skipped).
 *   5. Landing is `--auto-merge`'s job: kovo-dispatch enqueues every main landing onto the ONE coalescing
 *      merge train (createDagMergeTrain) with `preflightVerified`.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { REVIEW_MODEL } from '../opus-diff-review.mjs'
import {
  AUTHOR_SESSION_PIN,
  buildReviewerArgv,
  runKernelReviewChain,
} from './kovo-dispatch-kernel-review.mjs'
import { kernelLaneChain, kernelReviewModeFor } from './kernel-async-post-review.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { PREMERGE_NOTES_REF, formatPremergeReviewNote } from './merge-train-git-facts.mts'
import { recordDispatchRejection } from './dispatch-rejections.mts'
import { deferUnwiredForTarget, withUnwiredDeferEnv } from './dispatch-preflight.mts'
import {
  POST_JOB_KIND,
  logPostJobFallback,
  postJobGateSpec,
  remoteFallbackReason,
} from './post-job-placement.mts'
import { runPostJobSession, withPostJobPlacement } from './post-job-placement.mts'
import {
  assertNever,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  gateVerdict,
  inconclusive,
  WORKER_GATE_EXITS,
} from './merge-infra-verdict.mts'
import { gateRangeBase } from './kovo-dispatch-target-ref.mts'
import { preflightGateCauseLines } from './preflight-gate-cause.mts'
import { PREFLIGHT_INFRA_FAULT } from './dag-runner.mts' // gate / repair / regen faulted: no verdict, no blame
import { regenTargetManifests } from './dispatch-target-manifest-regen.mts'
import {
  PREFLIGHT_GATE_CMD,
  PREFLIGHT_TAIL_LINES,
  buildSelfRepairPrompt,
  preflightAutoRepair,
  preflightGateCommand,
} from './kovo-dispatch-preflight-repair.mts'
export { PREFLIGHT_GATE_CMD, buildSelfRepairPrompt, preflightGateCommand }

/** Default review / gate base; a `--target-branch` integration ref replaces it (`preflightReviewBase`). */
export const PREFLIGHT_REVIEW_BASE = 'main'
export const PREFLIGHT_REVIEW_FAILED = 'preflight-review-failed'
/** `--target-branch --auto-merge` rows whose fail-fast preflight gate failed (never fast-merged). */
export const PREFLIGHT_GATE_FAILED = 'preflight-gate-failed'
/** A pre-merge head no chain attests (moved past the reviewed head, or again by the R3-05 re-review): fail closed. */
export const PREMERGE_HEAD_UNATTESTED = 'premerge-head-unattested'
/** Custom / hermetic preflight gate command (`bash -c`, in the worktree), like merge-batch's KOVO_MERGE_BATCH_GATE_CMD. */
export const PREFLIGHT_GATE_CMD_ENV = 'KOVO_PREFLIGHT_GATE_CMD'
export const REVIEW_SCRIPT_REL = 'scripts/opus-diff-review.mjs'
/** The dispatcher checkout's reviewer (like merge-batch.mjs), not the branch's possibly-edited copy. */
const REVIEW_SCRIPT = fileURLToPath(new URL('../opus-diff-review.mjs', import.meta.url))
/** Focused self-repair turns before the job fails closed (brief: exactly one). */
export const MAX_SELF_REPAIR = 1
/** P1 findings on these rules also trigger repair (R7 / R8 P1 are advisory); any un-overridden P0 always does. */
export const REPAIR_P1_RULES = Object.freeze(['R1', 'R2', 'R3', 'R4', 'R5', 'R6'])
/** Backstop wall-clock for the preflight gate (worker-gate targets <= 15s warm; tsc cold can be slower). */
export const PREFLIGHT_GATE_TIMEOUT_SEC = 900
/** Backstop for the review subprocess; opus-diff-review enforces its own (smaller) deadline first. */
export const REVIEW_TIMEOUT_SEC = 600
/**
 * The ref a branch's preflight gate + seam review diff against: its integration branch (`reviewBase` on a job
 * ctx, `targetBranch` on dispatch opts, `targetMerge.into` on a planned job), else `main`.
 */
export function preflightReviewBase(src) {
  return src?.reviewBase || src?.targetBranch || src?.targetMerge?.into || PREFLIGHT_REVIEW_BASE
}

const NOTE_ID = {
  GIT_AUTHOR_NAME: 'kovo-preflight-review',
  GIT_AUTHOR_EMAIL: 'preflight-review@kovo.local',
  GIT_COMMITTER_NAME: 'kovo-preflight-review',
  GIT_COMMITTER_EMAIL: 'preflight-review@kovo.local',
}
const SHA_RE = /^[0-9a-f]{40}$/
const TAIL_LINES = PREFLIGHT_TAIL_LINES
/** Claim prefix on each `PREFLIGHT_FINDING` log line (the full proof lands in the dispatch-rejections ledger). */
const FINDING_LOG_CHARS = 200

export const PREFLIGHT_REVIEW_USAGE = `  --preflight-review     implement jobs that exit 0 (after the R3-05 lane, before any merge): worker-gate.sh
                         --preflight + the opus-diff-review.mjs seam review on agents/<stream> (diffed against
                         --target-branch when set, else main); a failure or a
                         P0 / P1 R1-R6 finding gets ${MAX_SELF_REPAIR} focused self-repair turn, else the job fails closed.
                         A clean PASS writes a tree+base-bound ${PREMERGE_NOTES_REF} note (merge-batch.mjs).
  (--target-branch + --auto-merge always runs worker-gate.sh --preflight against the target tip on each green
   implement branch BEFORE it fast-merges onto the integration branch; a 1-3 test-file or static-check failure
   of a leased job gets ONE bounded repair round unless --no-preflight-repair, else the row fails fast.)
`
export const PREMERGE_FLAGS = Object.freeze({
  '--preflight-review': 'preflightReview',
  '--no-preflight-repair': 'noPreflightRepair',
})

/** Plan-level wiring (null when off). */
export function premergePlan(opts) {
  if (!opts.preflightReview) return null
  const base = preflightReviewBase(opts)
  return {
    reviewBase: base,
    gate: `KOVO_GATE_BASE_REF=<newest merge-base of ${base} / origin/main / main> ${PREFLIGHT_GATE_CMD.join(' ')}`,
    review: `node ${REVIEW_SCRIPT_REL} --base <merge-base ${base}> --json`,
    maxSelfRepair: MAX_SELF_REPAIR,
    note: PREMERGE_NOTES_REF,
  }
}

/**
 * job-done ctx fields: `kernelReview` stays the runJobDone pre-merge seam trigger, `kernelLane` keeps R3-05.
 * An implement job that fast-merges onto `--target-branch` (`targetMerge`) without the full preflight review
 * gets `targetPreflight` (gate-only fail-fast before `fastMergeOntoTarget`); `reviewBase` is the diff base.
 */
export function premergeJobCtx(job, premerge, opts = {}) {
  const kernelLane = Boolean(job.kernelReview)
  const implement = job.mode === 'implement'
  const preflightReview = Boolean(premerge) && implement
  const targetPreflight = !preflightReview && implement && Boolean(job.targetMerge?.into)
  return {
    kernelReview: kernelLane || preflightReview || targetPreflight,
    kernelLane,
    // R305-POST-MERGE-POLICY a: async post-merge R3-05 unless the job opted into the synchronous reviewer turn.
    ...(kernelLane ? { kernelReviewMode: kernelReviewModeFor(Boolean(job.syncKernelReview)) } : {}),
    preflightReview,
    ...(targetPreflight ? { targetPreflight } : {}),
    ...(targetPreflight && opts.noPreflightRepair ? { noPreflightRepair: true } : {}),
    ...(preflightReview || targetPreflight
      ? { reviewBase: job.targetMerge?.into || preflightReviewBase(premerge) }
      : {}),
  }
}

const output = r => `${r?.stdout ?? ''}\n${r?.stderr ?? ''}`.trim()
const tail = r => output(r).split('\n').slice(-TAIL_LINES).join('\n')

/** Issues that trigger self-repair: un-overridden P0 (any rule) or P1 on R1–R6. */
export function repairFindings(review) {
  return (review?.findings ?? []).filter(
    f =>
      !f.overridden &&
      (f.severity === 'P0' || (f.severity === 'P1' && REPAIR_P1_RULES.includes(f.ruleId))),
  )
}

/** One single-line `PREFLIGHT_FINDING` per finding of a non-clean round (never only a count). */
function preflightFindingLines(stream, round, findings) {
  return findings.map(f => {
    const at = f.line ? `${f.file}:${f.line}` : f.file
    const claim = String(f.proof ?? '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, FINDING_LOG_CHARS)
    return `[kovo-dispatch] PREFLIGHT_FINDING job=${stream} round=${round} sev=${f.severity} rule=${f.ruleId} file=${at} ${claim}`
  })
}

/** The structured findings a PREFLIGHT_REVIEW_FAILED ledger record carries. */
const ledgerFindings = findings =>
  findings.map(f => ({
    severity: f.severity,
    ruleId: f.ruleId,
    file: f.file,
    line: f.line ?? null,
    summary: String(f.proof ?? ''),
  }))

/** `{ clean, gateFailed, findings }` for one preflight + review round. */
export function classifyRound({ gate, review }) {
  const findings = repairFindings(review)
  const blocked = review?.verdict === 'BLOCK'
  return { clean: gate.ok && !findings.length && !blocked, gateFailed: !gate.ok, findings }
}

/**
 * `{ cmd, args, opts }` of the preflight gate (shared by `runPreflightGate` and the concurrent gate + review round).
 * `deferUnwired` (a non-main `--target-branch`, `deferUnwiredForTarget`) sets `KOVO_GATE_DEFER_UNWIRED=1`; otherwise
 * the var is stripped so an ambient value can never defer check-unwired on a main-targeted preflight.
 */
function preflightGateSpec({ worktree, base, env, deferUnwired }) {
  const custom = env[PREFLIGHT_GATE_CMD_ENV]
  const [cmd, ...args] = custom ? ['bash', '-c', custom] : PREFLIGHT_GATE_CMD
  const opts = {
    env: withUnwiredDeferEnv({ ...ensureKovoTmpEnv(env), KOVO_GATE_BASE_REF: base }, deferUnwired),
    encoding: 'utf8',
    maxBuffer: 64 << 20,
    cwd: worktree,
    timeout: PREFLIGHT_GATE_TIMEOUT_SEC * 1000,
  }
  return { cmd, args, opts }
}
/**
 * A spawnSync-shaped gate / session run -> `{ ok, tail, output, infra }` (`output`: full stdout + stderr). Only a run
 * that exited names a verdict; exit 75 (worker-gate INFRA_FAULT / remote transport), 124 / 126 / 127 / > 128, a timeout
 * kill or a spawn error is `infra`
 * (the detail): never a FAIL on the branch, so it neither earns a self-repair turn nor a rejection.
 */
/** A gate no host may run (`local` disabled, no remote placed): no verdict, never a FAIL on the branch. */
function unplacedGate(reason) {
  const line = `preflight gate unplaced: ${reason}`
  return foldInfraVerdict(inconclusive('setup', line), {
    conclusive: ok => ({ ok, tail: line, output: line, infra: null }),
    inconclusive: (_fault, detail) => ({ ok: false, tail: detail, output: detail, infra: detail }),
  })
}

function runVerdict(r, label = 'preflight gate') {
  const error = r.error
    ? typeof r.error === 'string'
      ? r.error
      : (r.error.code ?? r.error.message)
    : ''
  const exit = error
    ? error === 'ETIMEDOUT'
      ? { kind: 'timed_out', detail: error }
      : { kind: 'spawn_error', message: String(error) }
    : closeExit(r.status ?? null, r.signal ?? null, '')
  const v =
    exit.kind === 'exited'
      ? gateVerdict(exit.code, label, WORKER_GATE_EXITS)
      : childVerdict(exit, label, () => null)
  return foldInfraVerdict(v, {
    conclusive: rc => ({ ok: rc === 0, tail: tail(r), output: output(r), infra: null }),
    inconclusive: (_fault, detail) => ({
      ok: false,
      tail: tail(r),
      output: output(r),
      infra: detail,
    }),
  })
}

/**
 * `bash scripts/worker-gate.sh --preflight` in `worktree` with `KOVO_GATE_BASE_REF=<base>` (so the size /
 * contract / trailer / format checks diff against the stream's real base) -> `{ ok, tail }`. Shared by this
 * chain and the pre-`fastMergeOntoTarget` fail-fast (kovo-dispatch-helpers.mjs).
 */
export function runPreflightGate({
  worktree,
  base,
  env = process.env,
  spawnSync = nodeSpawnSync,
  deferUnwired = false,
}) {
  const { cmd, args, opts } = preflightGateSpec({ worktree, base, env, deferUnwired })
  return runVerdict(spawnSync(cmd, args, opts))
}

/** `{ cmd, args, opts }` of the `opus-diff-review.mjs --json` seam review over `base..head`. */
function reviewSpec({ worktree, base, head, env }) {
  const args = [REVIEW_SCRIPT, '--base', base, '--head', head, '--cwd', worktree, '--json']
  const opts = {
    env,
    encoding: 'utf8',
    maxBuffer: 64 << 20,
    cwd: worktree,
    timeout: REVIEW_TIMEOUT_SEC * 1000,
  }
  return { cmd: process.execPath, args, opts }
}
function reviewResult(r) {
  const last =
    String(r.stdout ?? '')
      .trim()
      .split('\n')
      .pop() || ''
  try {
    return JSON.parse(last)
  } catch (err) {
    return {
      verdict: 'ERROR',
      reason: `exit=${r.status ?? 'signal'}: ${err.message}`,
      findings: [],
    }
  }
}

/**
 * Driver for `spawnAllSync`: reads `[{ cmd, args, cwd, env, timeout, maxBuffer }]` on stdin, launches EVERY child
 * at once, and prints one JSON array of spawnSync-shaped `{ status, signal, stdout, stderr, error }` when all exit.
 */
const SPAWN_ALL_DRIVER = `
const { spawn } = require('node:child_process')
let input = ''
process.stdin.setEncoding('utf8').on('data', c => (input += c)).on('end', () => {
  const specs = JSON.parse(input)
  const out = specs.map(() => null)
  let left = specs.length
  specs.forEach((s, i) => {
    const r = { status: null, signal: null, stdout: '', stderr: '', error: null }
    const child = spawn(s.cmd, s.args, { cwd: s.cwd, env: s.env, timeout: s.timeout, stdio: ['ignore', 'pipe', 'pipe'] })
    const take = key => c => {
      if (r[key].length + c.length > s.maxBuffer) (r.error = 'ENOBUFS'), child.kill('SIGTERM')
      else r[key] += c
    }
    child.stdout.setEncoding('utf8').on('data', take('stdout'))
    child.stderr.setEncoding('utf8').on('data', take('stderr'))
    child.on('error', e => (r.error = e.code || e.message))
    child.on('close', (code, sig) => {
      Object.assign(r, { status: code, signal: sig })
      out[i] = r
      if (--left === 0) process.stdout.write(JSON.stringify(out))
    })
  })
})`

/**
 * Run `specs` (`{ cmd, args, opts }`) CONCURRENTLY from synchronous code (the job-done seam is not awaited):
 * one `spawnSync` of a node driver that launches every child together and waits for all -> spawnSync-shaped
 * results in order, so a round costs max(gate, review) instead of their sum. A driver failure fails closed:
 * every result gets `status: null` and the driver's error, so the gate reads FAIL and the review ERROR.
 */
export function spawnAllSync(specs, { spawnSync = nodeSpawnSync, env = process.env } = {}) {
  const wire = specs.map(({ cmd, args, opts = {} }) => ({
    cmd,
    args,
    cwd: opts.cwd,
    env: opts.env ?? env,
    timeout: opts.timeout,
    maxBuffer: opts.maxBuffer ?? 64 << 20,
  }))
  const r = spawnSync(process.execPath, ['--input-type=commonjs', '-e', SPAWN_ALL_DRIVER], {
    env,
    input: JSON.stringify(wire),
    encoding: 'utf8',
    maxBuffer: wire.reduce((n, w) => n + 2 * w.maxBuffer, 1 << 20),
    timeout: Math.max(0, ...wire.map(w => w.timeout ?? 0)) + 30_000,
  })
  let results = null
  try {
    results = JSON.parse(String(r.stdout ?? ''))
  } catch (err) {
    const error = `spawn-all driver exit=${r.status ?? r.signal}: ${err.message}`
    results = wire.map(() => ({
      status: null,
      signal: r.signal ?? null,
      stdout: '',
      stderr: String(r.stderr ?? ''),
      error,
    }))
  }
  // A child spawn error / ENOBUFS kill is surfaced in the stderr tail the gate + repair brief report.
  return results.map(x =>
    x.error ? { ...x, stderr: `${x.stderr}\n[spawn-all] ${x.error}`.trim() } : x,
  )
}

/**
 * Default runners (all synchronous: runJobDone calls the pre-merge seam without awaiting). The gate and the
 * self-repair session are placed on the pool (`post-job-placement.mts`); the seam review is an API call and
 * stays here. A custom KOVO_PREFLIGHT_GATE_CMD may name host-local paths, so it runs where it was configured.
 */
function defaultRunners(job, deps) {
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const env = ensureKovoTmpEnv(deps.env ?? process.env)
  const opts = { env, encoding: 'utf8', maxBuffer: 64 << 20 }
  const post = { repoRoot: deps.repoRoot, env, say: deps.say, spawnSync }
  const gatePin = env[PREFLIGHT_GATE_CMD_ENV] ? `${PREFLIGHT_GATE_CMD_ENV} is host-local` : null
  // Cutover (non-main --target-branch) preflights defer check-unwired to --promote-main's strict merge gate.
  const deferUnwired = deferUnwiredForTarget(preflightReviewBase(job))
  // worker-gate.sh resolves the deferral the same in every placement (the remote-gate's KOVO_MERGE_STREAM_BASE included).
  const remoteGate = {
    baseRef: preflightReviewBase(job),
    gateCmd: preflightGateCommand(deferUnwired),
  }
  const gateSpec = (range, p) =>
    p.where === 'remote'
      ? postJobGateSpec(
          p,
          { ...range, ...remoteGate, timeoutMs: PREFLIGHT_GATE_TIMEOUT_SEC * 1000 },
          post,
        )
      : preflightGateSpec({ ...range, env, deferUnwired })
  // A remote unreachable before the gate ran falls back to the local gate; a remote gate FAIL never does.
  // A remote gate that faulted without a verdict (exit 75, a killed wrapper, ...) reruns locally too. `local`
  // disabled in the registry: no placement / fallback ever runs here; the gate is inconclusive (`unplacedGate`).
  const settleGate = (r, p, range) => {
    if (p.where !== 'remote') return runVerdict(r)
    const fellBack = remoteFallbackReason(r)
    const g = fellBack === null ? runVerdict(r) : null
    const why = fellBack ?? g.infra
    if (!why) return g
    const fb = logPostJobFallback(job, POST_JOB_KIND.gate, p, why, post)
    if (fb.to === 'unplaced') return unplacedGate(fb.reason)
    return runPreflightGate({ ...range, env, spawnSync, deferUnwired })
  }
  const placedGate = run => withPostJobPlacement(job, POST_JOB_KIND.gate, post, run, gatePin)
  const runReview = range => {
    const { cmd, args, opts: o } = reviewSpec({ ...range, env })
    return reviewResult(spawnSync(cmd, args, o))
  }
  return {
    runGate: range =>
      placedGate((p, step) => {
        if (p.where === 'unplaced') return unplacedGate(p.reason)
        const s = gateSpec(range, p)
        // The placement lease is held across the gate child's own wall budget (pool-lease-hold step).
        return settleGate(
          step(s.opts.timeout, () => spawnSync(s.cmd, s.args, s.opts)),
          p,
          range,
        )
      }),
    runReview,
    /** Both children launched together (`spawnAllSync`), joined before `classifyRound`. */
    runGateAndReview: range =>
      placedGate((p, step) => {
        if (p.where === 'unplaced')
          return { gate: unplacedGate(p.reason), review: runReview(range) }
        const gr = gateRange(range)
        const specs = [gateSpec(gr, p), reviewSpec({ ...range, env })]
        const budgetMs = Math.max(...specs.map(s => s.opts.timeout))
        const [g, r] = step(budgetMs, () => spawnAllSync(specs, { spawnSync, env }))
        return { gate: settleGate(g, p, gr), review: reviewResult(r) }
      }),
    runRepair: ({ worktree, prompt }) => {
      const repairArgv = at => buildReviewerArgv({ ...at, ...AUTHOR_SESSION_PIN })
      const runLocal = () => {
        const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-preflight-repair-'))
        try {
          const promptFile = join(tmp, 'repair.md')
          writeGeneratedBrief(promptFile, prompt)
          const argv = repairArgv({ worktree, promptFile })
          return spawnSync(process.execPath, argv, { ...opts, cwd: deps.repoRoot })
        } finally {
          rmSync(tmp, { recursive: true, force: true })
        }
      }
      const r = runPostJobSession(job, { prompt, argv: repairArgv, runLocal }, post)
      return { ...runVerdict(r, 'self-repair session'), exit: r.status }
    },
  }
}

function gitIn(repo, args, { spawnSync = nodeSpawnSync, env = process.env, input } = {}) {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env, input })
  return {
    ok: r.status === 0,
    out: String(r.stdout ?? '').trim(),
    err: String(r.stderr ?? '').trim(),
  }
}

/** Attach the tree+base-bound PASS note merge-batch.mjs verifies (overwrites a stale note on that commit). */
export function writePremergeReviewNote({
  repo,
  head,
  base,
  reviewer = REVIEW_MODEL,
  env = process.env,
}) {
  const tree = gitIn(repo, ['rev-parse', '--verify', '--quiet', `${head}^{tree}`]).out
  if (!SHA_RE.test(head) || !SHA_RE.test(base) || !SHA_RE.test(tree))
    return { ok: false, reason: 'non-sha head/base/tree' }
  const body = formatPremergeReviewNote({ verdict: 'PASS', tree, base, reviewer })
  const r = gitIn(repo, ['notes', `--ref=${PREMERGE_NOTES_REF}`, 'add', '-f', '-F', '-', head], {
    env: { ...env, ...NOTE_ID },
    input: body,
  })
  return r.ok
    ? { ok: true, tree }
    : { ok: false, reason: `git notes add: ${r.err.split('\n').pop()}` }
}

/** Re-attach the branch worktree when it is absent (remote jobs pull back only the branch). */
function ensureWorktree(job, { repoRoot, env, spawnSync, exists }) {
  if (job.localWorktree && exists(job.localWorktree)) return true
  const args = ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha]
  const r = spawnSync('bash', args, { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8' })
  return r.status === 0
}

/** A gate runner's `{ worktree, head, base }`: its `--base` range checks start at `gateBase`, not the review base. */
const gateRange = ({ worktree, head, gateBase }) => ({ worktree, head, base: gateBase })

/**
 * `{ head, base, gateBase }`: `base` (review diff + note binding) is `merge-base(<reviewBase>, head)`; the gate's
 * `--base` range checks run from `gateBase`, which also excludes commits merged in from origin/main / main.
 */
function resolveRange(repoRoot, branch, reviewBase) {
  const head = gitIn(repoRoot, [
    'rev-parse',
    '--verify',
    '--quiet',
    `refs/heads/${branch}^{commit}`,
  ]).out
  if (!SHA_RE.test(head)) return null
  const base = gitIn(repoRoot, ['merge-base', reviewBase, head]).out
  const git = (cwd, args) => {
    const r = gitIn(cwd, args)
    return { code: r.ok ? 0 : 1, stdout: r.out, stderr: r.err }
  }
  const gateBase = gateRangeBase({ git, repoRoot, reviewBase, head })
  return SHA_RE.test(base) && gateBase ? { head, base, gateBase } : null
}

/**
 * Preflight + review (+ up to MAX_SELF_REPAIR repairs) + note for one finished job.
 * Returns `{ ok, detail?, reason?, head?, base?, noted?, repaired? }`.
 * `deps`: { repoRoot, env, say, spawnSync, exists, runGate, runReview, runRepair }.
 */
export function runPreflightReviewChain(job, deps) {
  const { repoRoot, env = process.env, say = () => {} } = deps
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const injected = { ...defaultRunners(job, deps), ...pickRunners(deps) }
  // An injected (hermetic) runGate / runReview is an opaque sync function: the pair then runs through it in order.
  const run =
    deps.runGate || deps.runReview
      ? {
          ...injected,
          runGateAndReview: a => ({
            gate: injected.runGate(gateRange(a)),
            review: injected.runReview(a),
          }),
        }
      : injected
  const reviewBase = preflightReviewBase(job)
  /** Last round's head / gate / findings: the ledger record names what is still dirty. */
  let last = { head: null, gateOk: null, verdict: null, findings: [] }
  const fail = reason => {
    say(`[kovo-dispatch] PREFLIGHT_REVIEW_FAILED job=${job.stream} ${reason}`)
    // THE dispatch-rejection writer (dir 0700 / file 0600, DISPATCH_REJECTED line, write failure reported, never thrown).
    const findings = ledgerFindings(last.findings)
    const preflight = { detail: reason, branch: job.branch, base: reviewBase, ...last, findings }
    const input = {
      reason: PREFLIGHT_REVIEW_FAILED,
      streams: [job.stream],
      promptFiles: [],
      ruleIds: findings.map(f => f.ruleId),
      message: reason,
      argv: [],
      preflight,
    }
    const stderr = { write: line => say(String(line).replace(/\n$/, '')) }
    recordDispatchRejection(input, { env, cwd: repoRoot, stderr, now: () => new Date() })
    return { ok: false, detail: PREFLIGHT_REVIEW_FAILED, reason }
  }
  if (!ensureWorktree(job, { repoRoot, env, spawnSync, exists: deps.exists ?? existsSync }))
    return fail('worktree re-attach failed')
  const worktree = job.localWorktree
  let repaired = 0
  for (;;) {
    const range = resolveRange(repoRoot, job.branch, reviewBase)
    if (!range) return fail(`cannot resolve ${reviewBase}...${job.branch}`)
    const { gate, review } = run.runGateAndReview({ worktree, ...range })
    const round = classifyRound({ gate, review })
    const what = `gate=${gate.ok ? 'PASS' : 'FAIL'} review=${review.verdict} findings=${round.findings.length}`
    say(
      `[kovo-dispatch] PREFLIGHT_REVIEW job=${job.stream} base=${reviewBase} head=${range.head.slice(0, 12)} ${what}`,
    )
    // gate=FAIL always names its cause (phase / test / check + persisted log path, else the output tail).
    const cause = gate.ok
      ? []
      : preflightGateCauseLines({ stream: job.stream, output: gate.output ?? '', env })
    for (const line of cause) say(line)
    for (const line of preflightFindingLines(job.stream, repaired + 1, round.findings)) say(line)
    last = { head: range.head, gateOk: gate.ok, verdict: review.verdict, findings: round.findings }
    if (gate.infra) return infraFault(job, range, gate.infra, say)
    if (round.clean) return finishClean(job, { ...range, review, repaired }, { ...deps, say })
    if (repaired >= MAX_SELF_REPAIR)
      return fail(`still dirty after ${repaired} self-repair(s): ${what}`)
    repaired += 1
    const prompt = buildSelfRepairPrompt({
      stream: job.stream,
      branch: job.branch,
      deferUnwired: deferUnwiredForTarget(reviewBase),
      ...range,
      ...round,
      gate,
    })
    say(
      `[kovo-dispatch] PREFLIGHT_SELF_REPAIR job=${job.stream} attempt=${repaired}/${MAX_SELF_REPAIR}`,
    )
    const rep = run.runRepair({ worktree, prompt, job })
    if (rep.infra) return infraFault(job, range, rep.infra, say)
    if (!rep.ok) return fail(`self-repair exit=${rep.exit ?? 'signal'}`)
  }
}

/** No verdict on this head (the gate / repair session faulted): the job fails closed, the branch is not blamed. */
function infraFault(job, range, infra, say) {
  const reason = `head=${range.head.slice(0, 12)} inconclusive: ${infra}`
  say(`[kovo-dispatch] PREFLIGHT_INFRA_FAULT job=${job.stream} ${reason}`)
  return { ok: false, detail: PREFLIGHT_INFRA_FAULT, reason }
}

function pickRunners(deps) {
  const out = {}
  for (const k of ['runGate', 'runReview', 'runRepair']) if (deps[k]) out[k] = deps[k]
  return out
}

function finishClean(job, { head, base, review, repaired }, deps) {
  const { repoRoot, env = process.env, say } = deps
  let noted = false
  if (review.verdict === 'PASS') {
    const n = writePremergeReviewNote({ repo: repoRoot, head, base, env })
    noted = n.ok
    if (!n.ok) say(`[kovo-dispatch] PREFLIGHT_NOTE_SKIPPED job=${job.stream} ${n.reason}`)
  } else {
    say(
      `[kovo-dispatch] PREFLIGHT_NOTE_SKIPPED job=${job.stream} review=${review.verdict} (full merge review)`,
    )
  }
  say(
    `[kovo-dispatch] PREFLIGHT_REVIEW_PASS job=${job.stream} note=${noted ? 1 : 0} repaired=${repaired}`,
  )
  return { ok: true, head, base, noted, repaired }
}

/**
 * `--target-branch --auto-merge` fail-fast: `worker-gate.sh --preflight` (KOVO_GATE_BASE_REF = `gateRangeBase`: the
 * newest merge-base with the integration branch / origin/main / main) on the job worktree BEFORE landRowsOnTarget -> fastMergeOntoTarget. A narrow
 * 1–3 test-file or static-check FAIL gets ONE bounded repair round (`preflightAutoRepair`; off with `--no-preflight-repair`); a still
 * failing row is reported, never fast-merged. -> `{ ok, detail?, reason?, head?, base? }`.
 */
export function runTargetPreflightGate(job, deps) {
  const { repoRoot, env = process.env, say = () => {} } = deps
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const reviewBase = preflightReviewBase(job)
  let lastGate = null
  const fail = reason => {
    // The failed phase / test / check by name (a target-sync resolver's parent dispatch reads this line back).
    if (lastGate && !lastGate.ok && !lastGate.infra) {
      const output = lastGate.output ?? lastGate.tail ?? ''
      for (const line of preflightGateCauseLines({ stream: job.stream, output, env })) say(line)
    }
    say(`[kovo-dispatch] PREFLIGHT_GATE_FAILED job=${job.stream} base=${reviewBase} ${reason}`)
    return { ok: false, detail: PREFLIGHT_GATE_FAILED, reason }
  }
  if (!ensureWorktree(job, { repoRoot, env, spawnSync, exists: deps.exists ?? existsSync }))
    return fail('worktree re-attach failed')
  const range = resolveRange(repoRoot, job.branch, reviewBase)
  if (!range) return fail(`cannot resolve ${reviewBase}...${job.branch}`)
  const run = { ...defaultRunners(job, { ...deps, env, say }), ...pickRunners(deps) }
  const gateAt = r => {
    if (!r) return r
    lastGate = run.runGate(gateRange({ worktree: job.localWorktree, ...r }))
    return { range: r, gate: lastGate }
  }
  const regate = () => gateAt(resolveRange(repoRoot, job.branch, reviewBase))
  const at = preflightAutoRepair(job, gateAt(range), {
    repoRoot,
    say,
    runRepair: run.runRepair,
    regate,
  })
  if (at.kind === 'rejected') return fail(at.reason)
  const {
    gate,
    range: { head, base },
  } = at
  if (gate.infra) return infraFault(job, at.range, gate.infra, say)
  if (!gate.ok) return fail(`head=${head.slice(0, 12)} gate=FAIL\n${gate.tail || '(no output)'}`)
  say(
    `[kovo-dispatch] PREFLIGHT_GATE_PASS job=${job.stream} base=${reviewBase} head=${head.slice(0, 12)}`,
  )
  return { ok: true, head, base }
}

/** dispatch-target-manifest-regen.mts on the job worktree (re-attached when absent) for its landing ref. */
function regenJobTargetManifests(job, deps) {
  const { repoRoot, env = process.env, say = () => {} } = deps
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const exists = deps.exists ?? existsSync
  const attach = () =>
    ensureWorktree(job, { repoRoot, env, spawnSync, exists }) ? job.localWorktree : null
  return regenTargetManifests({ target: preflightReviewBase(job), attach, env, say })
}

/**
 * The pre-merge chain outcome (ADT): a passing chain ALWAYS names the one head every lane's gates + reviews ran on.
 *   { kind: 'ok', ok: true, head, base?, noted?, repaired?, kernelFiles? }
 *   { kind: 'skipped', ok: true }           no lane applies (no R3-05 lane, no preflight review / target gate)
 *   { kind: 'needs-review', ok: false, detail: PREMERGE_HEAD_UNATTESTED, head, reviewedHead, reason }
 *   { kind: 'failed', ok: false, detail, reason? }
 * `ok` mirrors `kind` for the job-done seam; landing consumers switch on `kind` (`preMergeLandingHead`).
 */
const unattested = (job, head, reviewedHead, why, say) => {
  const reason = `head=${short(head)} reviewed=${short(reviewedHead)}: ${why}`
  say(`[kovo-dispatch] PREMERGE_HEAD_UNATTESTED job=${job.stream} ${reason} (failing closed)`)
  return {
    kind: 'needs-review',
    ok: false,
    detail: PREMERGE_HEAD_UNATTESTED,
    head,
    reviewedHead,
    reason,
  }
}
const short = h => (typeof h === 'string' ? h.slice(0, 12) : String(h))
const failedOutcome = r => ({ ...r, kind: 'failed', ok: false })

/**
 * The job-done pre-merge seam (`runJobDone` deps.runKernelReview): R3-05 kernel lane first (it may add
 * Reviewed-by commits), then the preflight review binds its note to the final head, or (int-branch landings
 * without the review) the gate-only `runTargetPreflightGate` fails the row fast. A non-main landing first gets its
 * merge-regenerated manifests rebuilt by the host (`chains.regen`, dispatch-target-manifest-regen.mts). A head that moved past the
 * R3-05-passed head (preflight self-repair) gets the R3-05 lane re-run on it; a re-run that moves the head
 * again, or any branch tip no lane ran on, is `needs-review` (fail closed). `chains.head` reads the branch tip.
 */
export function runPreMergeChain(job, deps, chains = {}) {
  const say = deps.say ?? (() => {})
  const kernelLane = job.kernelLane ?? Boolean(job.kernelReview && !job.preflightReview)
  const next = job.preflightReview
    ? (chains.preflight ?? runPreflightReviewChain)
    : job.targetPreflight
      ? (chains.targetGate ?? runTargetPreflightGate)
      : null
  const kernel = chains.kernel ?? kernelLaneChain(job, runKernelReviewChain)
  const tip =
    chains.head ??
    (() =>
      gitIn(deps.repoRoot, [
        'rev-parse',
        '--verify',
        '--quiet',
        `refs/heads/${job.branch}^{commit}`,
      ]).out)
  /** A lane result -> ok on the branch tip it left (its own `head`, when it names one, must be that tip). */
  const bind = (r, reviewedHead) => {
    if (!r.ok) return failedOutcome(r)
    const head = tip()
    if (!SHA_RE.test(head))
      return failedOutcome({
        detail: PREMERGE_HEAD_UNATTESTED,
        reason: `cannot resolve ${job.branch}`,
      })
    if (r.head != null && r.head !== head)
      return unattested(job, head, reviewedHead ?? r.head, `lane passed on ${short(r.head)}`, say)
    return { ...r, kind: 'ok', ok: true, head }
  }
  if (next) {
    // A non-main target never passes through the merge train: the host regenerates its shared manifests first, so
    // the R3-05 lane and the gate's kernel guards judge an accurate manifest (main: `strict-main`, untouched).
    const regen = (chains.regen ?? regenJobTargetManifests)(job, deps)
    if (regen.kind === 'infra_fault')
      return failedOutcome({ detail: PREFLIGHT_INFRA_FAULT, reason: regen.reason })
    if (regen.kind === 'failed')
      return failedOutcome({
        detail: job.preflightReview ? PREFLIGHT_REVIEW_FAILED : PREFLIGHT_GATE_FAILED,
        reason: regen.reason,
      })
  }
  if (!kernelLane) return next ? bind(next(job, deps), null) : { kind: 'skipped', ok: true }
  const k = bind(kernel(job, deps), null)
  if (k.kind !== 'ok' || !next) return k
  const r = bind(next(job, deps), k.head)
  if (r.kind !== 'ok' || r.head === k.head) return r
  // The preflight (self-repair) moved the branch past the R3-05 head: the kernel lane re-runs on the new head.
  say(
    `[kovo-dispatch] PREMERGE_KERNEL_REREVIEW job=${job.stream} reviewed=${short(k.head)} head=${short(r.head)}`,
  )
  const again = bind(kernel(job, deps), r.head)
  if (again.kind !== 'ok') return again
  if (again.head !== r.head)
    return unattested(
      job,
      again.head,
      r.head,
      'the R3-05 re-review moved the head past the preflight head',
      say,
    )
  return { ...r, kernelFiles: again.kernelFiles }
}

/**
 * The job-done seam consumer (kovo-dispatch runJobDoneWithResume): `{ ok: true, head }` hands job-done the ONE sha
 * a landing may merge (the row's `attestedHead`); `{ ok: true }` (no lane) and `{ ok: false, ... }` never carry one.
 */
export function preMergeSeamResult(outcome) {
  switch (outcome.kind) {
    case 'ok':
      return { ok: true, head: outcome.head }
    case 'skipped':
      return { ok: true }
    case 'needs-review':
    case 'failed':
      return { ok: false, detail: outcome.detail, reason: outcome.reason }
    default:
      return assertNever(outcome)
  }
}
