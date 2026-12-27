#!/usr/bin/env node
/**
 * Claude Code worker dispatch bridge (coordinator Option 1 + 2 + 3).
 *
 * Hard no-silent-fallback bridge between the Antigravity coordinator and a
 * local Claude Code (`claude -p --model opus`) implementation worker:
 *
 *  - Option 2 (risk-tiered pre-router): `--tier security-adjacent` never
 *    spawns `claude`; it writes `<worktree>/.kovo-handoff.json` immediately and
 *    either exits 42 (sol-fast handoff) or runs OpenCode on the worktree.
 *  - Option 3 (pinned-model watchdog): `--tier standard` spawns `claude` with
 *    the three fallback kill-switch env vars, never passes `--fallback-model`,
 *    and inspects every `stream-json` / `json` frame live. Any model downgrade
 *    on a ROOT frame (assistant/init/modelUsage/canonicalModel not matching
 *    `--expected-model`), a non-Claude model on a subagent frame (`parent_tool_use_id`
 *    set; any `claude-*` model is allowed there and tracked in `subagentModels`),
 *    `safety_stops > 0` / `fallback_credit` on ANY frame, `is_error`, a refusal stop,
 *    `usage.fallback_credit != null`, or a non-clean exit kills the child,
 *    preserves the worktree untouched, writes `.kovo-handoff.json`, and
 *    escalates (`--fallback handoff` -> exit 42; `--fallback opencode` ->
 *    `opencode run --format json -m opencode-go/deepseek-v4.1-flash --auto --archived`).
 *    Transient CLI/network failures (`is_error:*` other than refusal/safety/policy/max-turns,
 *    `claude-no-result-frame`, `claude-spawn-error:*`, `claude-exit:*`, all with safety_stops = 0)
 *    are retried ONCE after a 5s backoff before escalating; safety stops / refusals never retry.
 *    A `<synthetic>` gateway frame never kills the child (scripts/lib/dispatch-frame-inspector.mts): the result
 *    frame / close handler classifies the session, and an unrecovered one takes the same single transient retry.
 *    AUTH_MISSING (scripts/lib/dispatch-claude-auth.mts) is typed FIRST: an unauthenticated claude (`is_error`
 *    result `Not logged in` / `Please run /login`, safety_stops = 0) exits 77 `status=auth-missing` — never a retry, exit-42 handoff,
 *    or safety-stop ledger row. A missing credential is warned about before claude spawns.
 *  - Auto-fallback (`--auto-fallback opencode`, default none): one OpenCode run on a genuine exit-42 stop
 *    (scripts/lib/dispatch-worker-handoff.mts).
 *
 *  - Read-only research (`--mode research`): same pinned-model watchdog and escalation
 *    ladder as `review` (`--safe-mode --tools "Read,Grep,Glob,Agent"`; built-in subagents inherit
 *    the same read-only tool pool, no write/Bash tools, no velocity preamble),
 *    but aimed at ANY repo directory (typically a main checkout, no scratch worktree).
 *    Its `.kovo-handoff.json` is written OUTSIDE the repo (`$KOVO_DISPATCH_RESEARCH_HANDOFF_DIR`,
 *    default `$TMPDIR/kovo-research-handoffs/`) so a refusal never dirties a tracked tree,
 *    its OpenCode fallback prompt is prefixed with a read-only directive, and its registry
 *    entry is keyed `research:<stream>:<pid>` ($KOVO_JOB_STREAM, else the dir) so it never shadows a writer row.
 *  - Live ops (`--mode ops`, scripts/lib/dispatch-ops-mode.mjs): `--tools "Bash,Read,Grep,Glob"` (no Edit/Write)
 *    in the given checkout for SSH / Docker / SQLite / VM diagnostics; no commits, research-style handoff + watchdog.
 *
 *  - Memory caps (scripts/lib/worker-memcap.mjs): every worker child (claude + the opencode fallback)
 *    runs in its own transient `systemd-run --user --scope` unit (`kovo-worker-<slug>-<ts>-<pid>`)
 *    under `kovo-workers.slice` with MemoryMax (default 18G on >= 56 GiB hosts, else 12G; `--mem-tier heavy`
 *    32G; slice total 48G local / 56G headless, worker-memcap SLICE_CAPS) and MemorySwapMax=0, so one runaway kills only its own scope — never the room pane's scope.
 *    A cap kill reports `status=oom exit=137` (no handoff/escalation; worktree preserved); every
 *    DONE line carries `mem_peak=<bytes|-> mem_cap=<size|off>` and the worker's CPU + self-check cost (lib/worker-cost.mts). No user bus -> warn once, run uncapped.
 *
 *  - Live status: real dispatches upsert `worker-registry.json` (running -> done |
 *    handoff | failed) and refresh the AUTO:LIVE block of `priorities.md` via
 *    `scripts/sync-priorities.mjs` (best-effort; never blocks or fails a dispatch).
 *
 * Siblings (re-exported here, none imports this file): lib/dispatch-worker-options.mts (constants, usage text, argv),
 * -invocation.mts (worker env, argv, velocity preamble, dry-run plan), -summary.mts (worker log, DONE summary) and
 * -handoff.mts (handoff record, auto-fallback). Children, the watchdog, the lifecycle and the CLI stay here.
 *
 * Zero dependencies. Pure helpers and `runDispatch(options, deps)` are exported
 * for hermetic tests; the CLI only runs when executed directly.
 *
 * Exit codes: 0 clean (or dry-run/help), 2 usage error, 42 handoff to the
 * sol-fast tier, 77 claude not logged in, otherwise the propagated OpenCode exit code.
 */

import { spawn as nodeSpawn, spawnSync } from 'node:child_process'
import { totalmem } from 'node:os'
import { basename, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createMemCap, HEAVY_WORKER_MEM_MAX, memCapToken, parseMemSize } from './lib/worker-memcap.mjs'
import { checkpointWorktree, WORKTREE_CHECKPOINT_EXCLUDES } from './lib/kovo-dispatch-timeout-rescue.mjs'
import { withoutJobEnv } from './lib/dispatch-job-env.mts'
import { checkpointBeforeOomRetry, planOomEscalation, resolveWorkerHeap, startDeadlineCheckpoint } from './lib/dispatch-safeguards.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { CYBER_ENV_MISSING_REASON, PROXY_MODEL_MISMATCH_REASON, cyberEnvFile, isCyberModel, loadCyberEnv } from './lib/dispatch-cyber-env.mts'
import {
  HANDOFF_EXIT_CODE,
  registerWorkerExit,
  registerWorkerModel,
  registerWorkerStart as registerWorkerStartImpl,
  upsertWorkerRegistry,
  workerStreamName,
} from './lib/worker-registry.mjs'
import { labelLogFields, normalizeLabels, resolveLabels } from './lib/dispatch-title-why.mjs'
import { appendSafetyStopLedger, buildSafetyStopEntry, withDefensiveQaBanner } from './check-worker-brief.mjs'
import { createSubagentInvocationCounter } from './lib/dispatch-subagent-velocity.mts'
import { workerCost } from './lib/worker-cost.mts'
import { isKovoWorktree } from './lib/dispatch-velocity-preamble.mts'
import { createOpencodeResultCollector } from './lib/opencode-json-events.mts'
import { deliverablePinnedPaths, preExitMechanicalLines } from './lib/pre-exit-mechanical-fixer.mts'
import { ensureNodeCompileCacheEnv, nodeCompileCacheNotice } from './lib/node-compile-cache.mts'
import { postCommitStop, startProgressHeartbeat, worktreeProgressFacts } from './lib/kovo-dispatch-timeout-rescue.mjs'
import {
  classifyDispatchOutcome, exitCodeForOutcome, isTransientViolation, makeViolation, SYNTHETIC_MODEL, violationSignal,
} from './lib/dispatch-outcome.mts'
import { AUTH_MISSING, AUTH_MISSING_EXIT_CODE, claudeAuthWarning, isClaudeAuthMissing } from './lib/dispatch-claude-auth.mts'
import { createFrameInspector as inspectorFor, createStreamParser as parserFor } from './lib/dispatch-frame-inspector.mts'
import { installHangupAsTerm } from './lib/dispatch-teardown.mts'
import { NODE_RUNTIME_MISMATCH, NODE_RUNTIME_MISMATCH_EXIT, resolveWorkerLauncher, resolveWorkerNodeBin } from './lib/node-runtime-pin.mts'
import {
  DEFAULT_EXPECTED_MODEL, DispatchUsageError, NEXT_TIER, OPENCODE_FORMAT_ARGS, OPENCODE_MODEL, parseArgs, resolveDispatchMemCapConfig,
  resolvePrompt, resolveTransientRetryDelayMs, resolveWorktree, SECURITY_ADJACENT_REASON, startModel, USAGE, USAGE_EXIT_CODE,
  validateOptions, CLEAN_FALLBACK_STATUS,
} from './lib/dispatch-worker-options.mts'
import {
  buildClaudeInvocation, buildOpencodeInvocation, buildPlan, claudeTarget, prepareWorkerPrompt,
} from './lib/dispatch-worker-invocation.mts'
import { createLogSink, formatDispatchSummary, resolveWorkerLogPath, teeStreams, writeLine } from './lib/dispatch-worker-summary.mts'
import {
  autoFallbackApplicability, buildAutoFallbackPrompt, buildHandoffRecord, gitDirtyLines, gitOut, resolveAutoFallback, resolveExecutable,
  resolveHandoffPath, verifyAutoFallbackOutcome, writeHandoff,
} from './lib/dispatch-worker-handoff.mts'

// The public surface (unchanged by the split into siblings).
export { isExpectedModel, SUBAGENT_MODEL_RE } from './lib/dispatch-frame-inspector.mts'
export { createSubagentInvocationCounter }
export { classifyDispatchOutcome, isTransientViolation }
export { HANDOFF_FILENAME } from './lib/dispatch-outcome.mts'
export { HANDOFF_EXIT_CODE }
/** Tier-1.5 cyber-verified Claude proxies (`--model opus-cyber|fable-cyber`): only those models read the cyber env file. */
export {
  CYBER_ENV_FILENAME, CYBER_ENV_MISSING_REASON, FABLE_CYBER_MODEL, OPUS_CYBER_MODEL, cyberEnvFile, cyberEnvPresent, loadCyberEnv,
} from './lib/dispatch-cyber-env.mts'
export { HIGH_RAM_HOST_BYTES, HIGH_RAM_WORKER_MEM_MAX, resolveDefaultWorkerMemMax } from './lib/worker-memcap.mjs'
export {
  AUTO_FALLBACK_ENV, AUTO_FALLBACKS, CLAUDE_MODELS, CLEAN_FALLBACK_STATUS, DEFAULT_EXPECTED_MODEL, DEFAULT_OPTIONS, DispatchUsageError,
  FALLBACKS, MODES, NEXT_TIER, OPENCODE_FORMAT_ARGS, OPENCODE_MODEL, parseArgs, PROMPT_CACHE_TTL_ENV, READ_ONLY_MODES,
  RESEARCH_HANDOFF_DIRNAME, RESEARCH_TOOLS, resolveDispatchMemCapConfig, resolvePrompt, resolveTransientRetryDelayMs, REVIEW_TOOLS,
  SECURITY_ADJACENT_REASON, startModel, SUMMARY_MAX_LINES, SUMMARY_RESULT_MAX_CHARS, SUMMARY_TRUNCATION_MARKER, TERTIARY_TIER, TIERS,
  TRANSIENT_RETRY_DELAY_MS, USAGE, USAGE_EXIT_CODE, validateOptions, WORKER_LOG_DIRNAME,
} from './lib/dispatch-worker-options.mts'
export {
  buildClaudeInvocation, buildMemCapPlan, buildOpencodeInvocation, buildPlan, CLAUDE_EFFORT_BY_MODE, CLAUDE_KILL_SWITCH_ENV,
  claudeWorkerLoadsHooks, prepareWorkerPrompt, RESEARCH_OPENCODE_DIRECTIVE, resolveWorkerEnv,
} from './lib/dispatch-worker-invocation.mts'
export {
  createLogSink, formatDispatchSummary, resolveWorkerLogPath, summaryStatus, truncateResultText,
} from './lib/dispatch-worker-summary.mts'
export {
  autoFallbackApplicability, buildAutoFallbackPrompt, buildHandoffRecord, gitDirtyLines, resolveAutoFallback, resolveExecutable,
  resolveHandoffPath, verifyAutoFallbackOutcome, writeHandoff,
} from './lib/dispatch-worker-handoff.mts'

export const DEFAULT_KILL_GRACE_MS = 3000

/** Typed dispatch-outcome builders the frame inspector (scripts/lib/dispatch-frame-inspector.mts) folds signals with. */
const FRAME_DEPS = Object.freeze({ syntheticModel: SYNTHETIC_MODEL, violationSignal, makeViolation, createSubagentInvocationCounter })
/** Stateful `stream-json` / `json` frame inspector pinned to `expectedModel`; `<synthetic>` frames are deferred. */
export const createFrameInspector = (expectedModel = DEFAULT_EXPECTED_MODEL) => inspectorFor({ ...FRAME_DEPS, expectedModel })
/** Line-buffered stdout parser feeding a frame inspector (`push`/`end` return the sticky violation or null). */
export const createStreamParser = (expectedModel = DEFAULT_EXPECTED_MODEL) => parserFor({ ...FRAME_DEPS, expectedModel })

/** Parse a full stdout capture (NDJSON or single JSON) into its final state. */
export function parseFrames(text, expectedModel = DEFAULT_EXPECTED_MODEL) {
  const parser = createStreamParser(expectedModel)
  parser.push(text)
  parser.end()
  return parser.state
}

/** SIGTERM now, SIGKILL after `graceMs` if the child has not exited. */
export function terminateChild(child, graceMs = DEFAULT_KILL_GRACE_MS) {
  if (!child || child.exitCode != null || child.signalCode != null) return
  try {
    child.kill('SIGTERM')
  } catch {
    return
  }
  const timer = setTimeout(() => {
    if (child.exitCode == null && child.signalCode == null) {
      try {
        child.kill('SIGKILL')
      } catch {
        // already gone
      }
    }
  }, graceMs)
  timer.unref?.()
  child.once?.('close', () => clearTimeout(timer))
}

function maxPeak(a, b) {
  const vals = [a, b].filter((v) => Number.isFinite(v))
  return vals.length ? Math.max(...vals) : null
}

function runOpencode({ worktree, prompt, mode, env, opencodeBin, spawnImpl, stderr, rawOut, rawErr, onOutput, signal, memCap }) {
  const launcher = resolveWorkerLauncher(opencodeBin, env)
  if (launcher.kind === 'unresolved') {
    writeLine(stderr, `[dispatch-worker] ${launcher.line}; falling back to ${NEXT_TIER} handoff`)
    return Promise.resolve({ exitCode: HANDOFF_EXIT_CODE, signal: null, scope: null })
  }
  const base = buildOpencodeInvocation({ worktree, prompt, mode, baseEnv: env, opencodeBin: launcher.bin })
  const { inv, scope } = memCap?.wrap(base, 'opencode') ?? { inv: base, scope: null }
  const formatArgs = OPENCODE_FORMAT_ARGS.join(' ')
  const scopeNote = scope ? `, scope ${scope.unit}` : ''
  writeLine(
    stderr,
    `[dispatch-worker] tertiary: ${base.command} run ${formatArgs} -m ${OPENCODE_MODEL} --auto --archived <prompt> (cwd ${worktree}${scopeNote})`,
  )
  return new Promise((resolvePromise) => {
    let settled = false
    const done = (code, sig = null) => {
      if (!settled) {
        settled = true
        resolvePromise({ exitCode: code, signal: sig, scope })
      }
    }
    let child
    try {
      child = spawnImpl(inv.command, inv.args, { cwd: inv.cwd, env: inv.env, stdio: ['ignore', 'pipe', 'pipe'] })
      scope?.tracker.start()
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] opencode spawn failed (${err?.code ?? err?.message}); falling back to ${NEXT_TIER} handoff`)
      done(HANDOFF_EXIT_CODE)
      return
    }
    const onAbort = () => terminateChild(child)
    signal?.addEventListener?.('abort', onAbort, { once: true })
    child.stdout?.on('data', (c) => {
      rawOut?.write?.(c)
      onOutput?.(c)
    })
    child.stderr?.on('data', (c) => rawErr?.write?.(c))
    child.on('error', (err) => {
      writeLine(stderr, `[dispatch-worker] opencode spawn failed (${err?.code ?? err?.message}); falling back to ${NEXT_TIER} handoff`)
      done(HANDOFF_EXIT_CODE)
    })
    child.on('close', (code, sig) => {
      signal?.removeEventListener?.('abort', onAbort)
      done(typeof code === 'number' ? code : sig ? 1 : 0, sig ?? null)
    })
  })
}

/** Sleep `ms` unless `signal` aborts first; resolves true when aborted. */
function sleepUnlessAborted(ms, signal) {
  if (signal?.aborted) return Promise.resolve(true)
  return new Promise((done) => {
    const onAbort = () => {
      clearTimeout(timer)
      done(true)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener?.('abort', onAbort)
      done(false)
    }, ms)
    signal?.addEventListener?.('abort', onAbort, { once: true })
  })
}

function runClaude({ worktree, prompt, opts, env, claudeBin, spawnImpl, stderr, rawOut, rawErr, killGraceMs, signal, memCap, role }) {
  const target = claudeTarget(opts)
  const base = buildClaudeInvocation({ mode: opts.mode, worktree, prompt, baseEnv: env, claudeBin, effort: opts.effort, ...target })
  const { inv, scope } = memCap?.wrap(base, role) ?? { inv: base, scope: null }
  const parser = createStreamParser(opts.expectedModel)
  return new Promise((resolvePromise) => {
    let settled = false
    let killed = false
    const finish = (result) => {
      if (!settled) {
        settled = true
        resolvePromise({ signal: null, ...result, state: parser.state, scope })
      }
    }
    let child
    try {
      child = spawnImpl(inv.command, inv.args, { cwd: inv.cwd, env: inv.env, stdio: ['pipe', 'pipe', 'pipe'] })
      scope?.tracker.start()
    } catch (err) {
      finish({ violation: makeViolation([violationSignal('spawn_error', { code: err?.code ?? err?.message })]), exitCode: null })
      return
    }
    let violation = null
    const kill = () => {
      if (!killed) {
        killed = true
        terminateChild(child, killGraceMs)
      }
    }
    const onAbort = () => {
      violation ??= makeViolation([violationSignal('aborted')])
      kill()
    }
    signal?.addEventListener?.('abort', onAbort, { once: true })

    child.stdin?.on?.('error', () => {})
    child.stdin?.end?.(prompt)
    child.stdout?.on('data', (chunk) => {
      if (killed) return
      rawOut?.write?.(chunk)
      const v = parser.push(chunk)
      if (v) {
        violation ??= v
        writeLine(stderr, `[dispatch-worker] violation: ${v.reason} — killing claude`)
        kill()
      }
    })
    child.stderr?.on('data', (chunk) => rawErr?.write?.(chunk))
    child.on('error', (err) => {
      violation ??= makeViolation([violationSignal('spawn_error', { code: err?.code ?? err?.message })])
      finish({ violation, exitCode: null })
    })
    child.on('close', (code, sig) => {
      signal?.removeEventListener?.('abort', onAbort)
      if (!killed) violation ??= parser.end()
      const st = parser.state
      if (!violation) {
        if (typeof code === 'number' && code !== 0 && !st.sawCleanResult) {
          violation = makeViolation([violationSignal('exit', { code })])
        } else if (code == null && sig) {
          violation = makeViolation([violationSignal('signal', { signal: sig })])
        } else if (!st.sawResult) {
          violation = makeViolation([violationSignal('no_result')])
        }
      }
      finish({ violation, exitCode: typeof code === 'number' ? code : null, signal: sig ?? null })
    })
  })
}

/**
 * Run a dispatch. Returns `{ exitCode, action, reason?, handoffPath? }`.
 * deps: { claudeBin, opencodeBin, spawnImpl, stdout, stderr, env, killGraceMs, signal, onWorkerStart,
 *         memCapRun, platform, memCapReadFile, cgroupRoot, nodeRuntime } (memCap* = scripts/lib/worker-memcap.mjs seams;
 *         nodeRuntime = `{ version, execPath }` checked against the mise.toml Node pin, default this process)
 * A memory-cap kill returns `{ exitCode: 137, action: 'oom', oom: true, oomUnit, memPeak }` (no handoff).
 * Returns also `{ logPath, summary }` for real (non-dry-run) dispatches; `summary` is what was
 * printed to stdout (quiet mode: the ONLY stdout output).
 * `onWorkerStart({ worktree, opts })` fires once a real (non-dry-run) worker lifecycle begins.
 */
export async function runDispatch(options, deps = {}) {
  const say = (line) => writeLine(deps.stderr ?? process.stderr, line)
  const hostTotalBytes = deps.totalMemBytes ?? totalmem()
  const heavy = { memMax: HEAVY_WORKER_MEM_MAX, bytes: parseMemSize(HEAVY_WORKER_MEM_MAX) }
  const aborted = () => Boolean(deps.signal?.aborted)
  const plan = (res, escalated) => planOomEscalation({ res, escalated, aborted: aborted(), hostTotalBytes, heavy })
  const first = await runDispatchOnce(options, deps)
  const step = plan(first, false)
  if (step.line) say(step.line)
  if (!step.retry) return first
  // Commit the OOM-killed worker's WIP so the heavy retry resumes from a clean, recoverable tree.
  if (first.mode === 'implement') {
    say(checkpointBeforeOomRetry({ worktree: first.worktree, stream: first.stream, checkpoint: checkpointWip }))
  }
  const retry = await runDispatchOnce(options, { ...deps, memTierOverride: 'heavy' })
  const last = plan(retry, true)
  if (last.line) say(last.line)
  return { ...retry, oomEscalatedFrom: first.memMax }
}

/** One dispatch attempt (runDispatch adds the single OOM -> `--mem-tier heavy` escalation around it). */
async function runDispatchOnce(options, deps) {
  const env = deps.env ?? process.env
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const spawnImpl = deps.spawnImpl ?? nodeSpawn
  let claudeBin = deps.claudeBin ?? env.KOVO_DISPATCH_CLAUDE_BIN ?? 'claude'
  const opencodeBin = deps.opencodeBin ?? env.KOVO_DISPATCH_OPENCODE_BIN ?? 'opencode'
  const killGraceMs = deps.killGraceMs ?? DEFAULT_KILL_GRACE_MS

  let opts
  let worktree
  let prompt
  let memConfig
  let retryDelayMs
  try {
    opts = Array.isArray(options) ? parseArgs(options) : validateOptions(options)
    if (opts.help) {
      stdout.write(USAGE)
      return { exitCode: 0, action: 'help' }
    }
    // Display-only title / why (ACT-TITLES): explicit flags win over KOVO_JOB_TITLE / KOVO_JOB_WHY.
    const labels = resolveLabels(normalizeLabels(opts, 'dispatch-worker', DispatchUsageError), env)
    opts = { ...opts, title: labels.title, why: labels.why, autoFallback: resolveAutoFallback(opts, env) }
    if (isCyberModel(opts.model)) {
      const cyber = (deps.loadCyberEnv ?? loadCyberEnv)(opts.model, env)
      if (!cyber.ok) {
        writeLine(stderr, `[dispatch-worker] ${cyber.reason} (${cyber.detail}): ${cyberEnvFile(env)}`)
        return { exitCode: 1, action: CYBER_ENV_MISSING_REASON, reason: cyber.reason }
      }
      if (opts.requiredModel !== undefined && cyber.model !== opts.requiredModel) {
        const pin = JSON.stringify(cyber.model.slice(0, 80))
        writeLine(stderr, `[dispatch-worker] ${PROXY_MODEL_MISMATCH_REASON}: proxy pins ${pin}, expected model is ${opts.requiredModel}`)
        return { exitCode: 1, action: PROXY_MODEL_MISMATCH_REASON, reason: PROXY_MODEL_MISMATCH_REASON }
      }
      opts = { ...opts, expectedModel: cyber.model, cyber: { model: cyber.model, authEnv: cyber.authEnv } }
    }
    worktree = resolveWorktree(opts.worktree)
    prompt = resolvePrompt(opts)
    retryDelayMs = deps.transientRetryDelayMs ?? resolveTransientRetryDelayMs(env)
    try {
      memConfig = resolveDispatchMemCapConfig({ memTier: deps.memTierOverride ?? opts.memTier }, env, { totalMemBytes: deps.totalMemBytes })
    } catch (err) {
      throw new DispatchUsageError(err.message) // invalid KOVO_WORKER_MEM_MAX / KOVO_WORKERS_MEM_MAX
    }
  } catch (err) {
    if (err instanceof DispatchUsageError) {
      writeLine(stderr, `[dispatch-worker] error: ${err.message}\n\n${USAGE}`)
      return { exitCode: USAGE_EXIT_CODE, action: 'usage-error', reason: err.message }
    }
    throw err
  }

  // Fail closed before any worker build: a host without the pinned Node never runs a worker on the system node.
  const nodeBin = resolveWorkerNodeBin(env, deps.nodeRuntime ?? process)
  if (nodeBin.kind === 'missing') {
    writeLine(stderr, `[dispatch-worker] ${nodeBin.line}`)
    return { exitCode: NODE_RUNTIME_MISMATCH_EXIT, action: NODE_RUNTIME_MISMATCH, reason: nodeBin.line }
  }
  if (opts.tier !== 'security-adjacent') {
    const launcher = resolveWorkerLauncher(claudeBin, env)
    if (launcher.kind === 'unresolved') {
      writeLine(stderr, `[dispatch-worker] ${launcher.line}`)
      // A dry run starts nothing: it still prints its plan after the line above.
      if (!opts.dryRun) return { exitCode: NODE_RUNTIME_MISMATCH_EXIT, action: NODE_RUNTIME_MISMATCH, reason: launcher.line }
    } else claudeBin = launcher.bin
  }
  const velocity = prepareWorkerPrompt(prompt, opts, { worktree, baseEnv: env })
  // Neutral defensive-QA context (implement/research, Kovo checkouts, same opt-out as the velocity preamble).
  const bannerOn = opts.preamble !== false && isKovoWorktree(worktree)
  const workerPrompt = withDefensiveQaBanner(velocity.prompt, { mode: opts.mode, enabled: bannerOn }).prompt
  if (velocity.preamble) writeLine(stderr, '[dispatch-worker] velocity preamble injected')

  const startedAt = Date.now()
  const branch = gitOut(worktree, ['rev-parse', '--abbrev-ref', 'HEAD'])
  const startHead = gitOut(worktree, ['rev-parse', 'HEAD']) // post-commit stop tag + PROGRESS commit counts
  const progress = () => worktreeProgressFacts({ worktree, startHead, gitOut, dirtyLines: gitDirtyLines })
  const memCap = createMemCap({
    config: memConfig,
    env,
    ...(deps.memCapRun ? { run: deps.memCapRun } : {}),
    ...(deps.platform ? { platform: deps.platform } : {}),
    ...(deps.memCapReadFile ? { readFile: deps.memCapReadFile } : {}),
    ...(deps.cgroupRoot ? { cgroupRoot: deps.cgroupRoot } : {}),
    branch,
    worktree,
    now: startedAt,
    apply: !opts.dryRun, // dry-run never mutates the shared slice
    warn: (text) => writeLine(stderr, text),
  })
  // Worker children get a cgroup-aware heap (scope/slice MemoryMax or this cgroup), never more than the cap allows.
  const readCgroupLimit = deps.readCgroupLimit ? { readCgroupLimit: deps.readCgroupLimit } : {}
  const heap = resolveWorkerHeap({ memCap, env, hostTotalBytes: deps.totalMemBytes ?? totalmem(), ...readCgroupLimit })
  // Persistent on-disk V8 compile cache for every worker / gate / test spawn (KOVO_NODE_COMPILE_CACHE=0 opts out).
  const compileCache = ensureNodeCompileCacheEnv({ ...env, ...heap.env })
  const compileCacheNotice = nodeCompileCacheNotice(compileCache.status)
  if (compileCacheNotice) writeLine(stderr, compileCacheNotice)
  const childEnv = withoutJobEnv(compileCache.env) // per-job KOVO_JOB_* vars never reach the worker (nested dispatches)
  const workerHeap = { heapMb: heap.heapMb, limitBytes: heap.limitBytes, source: heap.source }
  const stream = branch && branch !== 'HEAD' ? branch.replace(/^agents\//, '') : basename(worktree)

  if (opts.dryRun) {
    const opencodeAvailable = opts.autoFallback === 'opencode' ? Boolean(resolveExecutable(opencodeBin, env)) : null
    const plan = buildPlan(opts, {
      worktree, prompt, workerPrompt, velocity, claudeBin, opencodeBin, baseEnv: childEnv, memCap, opencodeAvailable,
    })
    const labelled = { ...plan, workerHeap, ...(opts.title ? { title: opts.title } : {}), ...(opts.why ? { why: opts.why } : {}) }
    stdout.write(`${JSON.stringify(labelled, null, 2)}\n`)
    return { exitCode: 0, action: 'dry-run', plan: labelled }
  }

  const quiet = !opts.stream
  const log = quiet || opts.log ? createLogSink(resolveWorkerLogPath({ opts, worktree, branch, env, now: startedAt })) : null
  const rawOut = quiet ? log : teeStreams(stdout, log)
  const rawErr = quiet ? log : teeStreams(stderr, log)
  // Progress notes: stderr in --stream mode; quiet mode keeps stderr to start/violation/handoff lines.
  const note = (text) => {
    if (!quiet) writeLine(stderr, text)
    log?.write(`${text}\n`)
  }
  writeLine(
    stderr,
    `[dispatch-worker] start tier=${opts.tier} mode=${opts.mode} model=${startModel(opts)} ` +
      `mem_cap=${memCapToken(memCap)} heap_mb=${heap.heapMb} log=${log?.path ?? '-'}${quiet ? '' : ' (stream)'}${labelLogFields(opts)}`,
  )

  // Raw JSONL stays untouched in the log; only the summary/verifier read the parsed assistant text.
  const opencodeResult = createOpencodeResultCollector()
  const captureOpencode = (chunk) => opencodeResult.push(chunk)
  let claudeState = null
  const selfCheckRuns = [] // over every claude attempt of this dispatch

  const handoffBase = {
    tier: opts.tier,
    worktree,
    mode: opts.mode,
    expectedModel: opts.expectedModel,
    fallback: opts.fallback,
    prompt,
    promptFile: opts.promptFile,
  }
  let memPeak = null
  let postCommit = null
  let stopKind = null // the escalated outcome's typed variant, recorded in safety-stop-ledger.jsonl
  const oomResult = (mem) => {
    writeLine(stderr, `[dispatch-worker] oom: scope ${mem.unit} hit MemoryMax=${memCap.config.memMax} (${mem.evidence}, peak ${mem.memPeak ?? '?'}B); worktree preserved, no handoff`)
    const exitCode = exitCodeForOutcome(classifyDispatchOutcome({ oom: true }))
    return { exitCode, oom: true, oomUnit: mem.unit, oomEvidence: mem.evidence, memPeak: maxPeak(memPeak, mem.memPeak) }
  }
  // A dispatcher abort (signal / operator stop) is inconclusive, never a verdict: exit 130 (`aborted`), retryable.
  const abortedResult = (reason, extra = {}) => {
    writeLine(stderr, `[dispatch-worker] aborted (${reason}); worktree preserved, not escalated`)
    return { exitCode: 130, action: 'aborted', reason, memPeak, ...extra }
  }
  // The ONE abort classification of both opencode rungs (auto-fallback and `--fallback opencode`; QA 36471066e,
  // 1fcb55c19): a dispatcher abort before or during opencode judged nothing, so the result is the inconclusive abort.
  const opencodeAborted = (extra = () => ({})) => (deps.signal?.aborted ? abortedResult('dispatcher-aborted', extra()) : null)
  // Single-job self-heal: opencode on the preserved worktree; anything short of a verified clean
  // result keeps the exit-42 handoff (annotated so the next tier knows opencode already ran).
  const runAutoFallback = async (record, handoffPath, stopClass) => {
    const annotate = (outcome, detail, extra = {}) => {
      const autoFallback = { tool: 'opencode', model: OPENCODE_MODEL, outcome, stopClass, detail, ...extra }
      writeHandoff(worktree, { ...record, autoFallback }, handoffPath)
      return autoFallback
    }
    const fail = (outcome, detail = null) => {
      const autoFallback = annotate(outcome, detail)
      writeLine(stderr, `[dispatch-worker] auto-fallback opencode ${outcome}${detail ? ` (${detail})` : ''}; worktree preserved, exit ${HANDOFF_EXIT_CODE}`)
      return { exitCode: HANDOFF_EXIT_CODE, action: 'handoff', reason: record.reason, handoffPath, memPeak, autoFallback }
    }
    const preAbort = opencodeAborted()
    if (preAbort) return preAbort
    if (!resolveExecutable(opencodeBin, env)) return fail('unavailable', 'opencode-binary-not-found')
    onWorkerModel(OPENCODE_MODEL)
    const beforeHead = gitOut(worktree, ['rev-parse', 'HEAD'])
    const beforeDirty = gitDirtyLines(worktree)
    writeLine(stderr, `[dispatch-worker] auto-fallback: ${stopClass} on ${opts.expectedModel}; running opencode on the preserved worktree (this job only)`)
    const oc = await runOpencode({
      worktree, prompt: buildAutoFallbackPrompt(workerPrompt, { mode: opts.mode, stopClass }), mode: opts.mode, env: childEnv,
      opencodeBin, spawnImpl, stderr, rawOut, rawErr, onOutput: captureOpencode, signal: deps.signal, memCap,
    })
    const mem = memCap.finish(oc.scope, oc)
    memPeak = maxPeak(memPeak, mem.memPeak)
    const aborted = opencodeAborted(() => ({ autoFallback: annotate('interrupted', 'dispatcher-aborted') }))
    if (aborted) return aborted
    if (mem.oom) return fail('failed', `oom-kill:${mem.unit}`)
    if (oc.exitCode !== 0) return fail('failed', `opencode-exit:${oc.exitCode}`)
    const check = verifyAutoFallbackOutcome({ mode: opts.mode, worktree, beforeHead, beforeDirty, resultText: opencodeResult.text() })
    if (!check.ok) return fail('rejected', check.why)
    const autoFallback = annotate(CLEAN_FALLBACK_STATUS, check.why, { head: check.head })
    note(`[dispatch-worker] auto-fallback opencode ${check.why}; exit 0`)
    return { exitCode: 0, action: 'auto-fallback', reason: record.reason, handoffPath, memPeak, autoFallback }
  }

  // Keep worker-registry.json's `model` truthful when the job switches to opencode mid-run.
  const onWorkerModel = (model) => {
    try {
      deps.onWorkerModel?.(model)
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] worker registry model hook failed: ${err?.message ?? err}`)
    }
  }
  const escalate = async (rawRecord, outcome) => {
    stopKind = outcome.stopKind
    const stopClass = outcome.stopClass
    postCommit = opts.mode === 'implement' ? postCommitStop({ startHead, facts: progress() }) : null
    const record = postCommit ? { ...rawRecord, postCommit } : rawRecord
    const handoffPath = writeHandoff(worktree, record, resolveHandoffPath({ mode: opts.mode, worktree, env }))
    writeLine(stderr, `[dispatch-worker] handoff written: ${handoffPath} (reason: ${record.reason})`)
    if (stopClass && autoFallbackApplicability(opts).applies) return runAutoFallback(record, handoffPath, stopClass)
    if (opts.fallback === 'opencode') {
      const preAbort = opencodeAborted()
      if (preAbort) return preAbort
      onWorkerModel(OPENCODE_MODEL)
      const oc = await runOpencode({
        worktree, prompt: workerPrompt, mode: opts.mode, env: childEnv,
        opencodeBin, spawnImpl, stderr, rawOut, rawErr, onOutput: captureOpencode, signal: deps.signal, memCap,
      })
      const mem = memCap.finish(oc.scope, oc)
      const aborted = opencodeAborted(() => ({ handoffPath, memPeak: maxPeak(memPeak, mem.memPeak) }))
      if (aborted) return aborted
      const out = { exitCode: oc.exitCode, action: 'handoff+opencode', reason: record.reason, handoffPath, memPeak: maxPeak(memPeak, mem.memPeak) }
      return mem.oom ? { ...out, ...oomResult(mem) } : out
    }
    note(`[dispatch-worker] exit ${HANDOFF_EXIT_CODE}: coordinator should spawn a ${NEXT_TIER} worker on the preserved worktree`)
    return { exitCode: exitCodeForOutcome(outcome), action: 'handoff', reason: record.reason, handoffPath, memPeak }
  }

  const lifecycle = async () => {
    // Real (non-dry-run) worker lifecycle starts here; the CLI records it in worker-registry.json.
    try {
      deps.onWorkerStart?.({ worktree, opts, ...(workerStreamName(env) ? { stream: workerStreamName(env) } : {}) })
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] worker registry start hook failed: ${err?.message ?? err}`)
    }

    if (opts.tier === 'security-adjacent') {
      const outcome = classifyDispatchOutcome({ preRouted: true })
      return escalate(buildHandoffRecord({ ...handoffBase, reason: SECURITY_ADJACENT_REASON, outcome }), outcome)
    }

    const authWarning = claudeAuthWarning(env)
    if (authWarning) writeLine(stderr, authWarning)
    // AUTH_MISSING is typed before the transient retry and the `<synthetic>` -> exit-42 outcome fold.
    const authMissing = (r) => !r.mem.oom && isClaudeAuthMissing(r)
    const authMissingResult = () => {
      writeLine(stderr, `[dispatch-worker] ${AUTH_MISSING}: claude is not logged in on this node (run \`claude /login\`); no retry, no handoff`)
      return { exitCode: AUTH_MISSING_EXIT_CODE, action: AUTH_MISSING, reason: AUTH_MISSING, memPeak }
    }
    const attempt = async (role) => {
      const r = await runClaude({
        memCap, worktree, prompt: workerPrompt, opts, env: childEnv,
        claudeBin, spawnImpl, stderr, rawOut, rawErr, killGraceMs, signal: deps.signal, role,
      })
      claudeState = r.state
      selfCheckRuns.push(...r.state.selfCheckRuns)
      const m = memCap.finish(r.scope, { exitCode: r.exitCode, signal: r.signal })
      memPeak = maxPeak(memPeak, m.memPeak)
      return { ...r, mem: m }
    }
    let run = await attempt(deps.memTierOverride ? 'oom-heavy' : undefined) // distinct scope unit for the OOM retry
    if (authMissing(run)) return authMissingResult()
    let retriedReason = null
    // Transient CLI/network failures (never safety stops / refusals) get ONE retry after a backoff
    // before escalating, so an API blip does not burn a fallback-tier handoff.
    if (!run.mem.oom && run.violation && isTransientViolation(run.violation, run.state) && !deps.signal?.aborted) {
      retriedReason = run.violation.reason
      writeLine(stderr, `[dispatch-worker] transient error (${retriedReason}); retrying once in ${Math.round(retryDelayMs / 1000)}s`)
      log?.write(`[dispatch-worker] transient retry after: ${retriedReason}\n`)
      if (await sleepUnlessAborted(retryDelayMs, deps.signal)) return abortedResult('dispatcher-aborted')
      run = await attempt('retry')
      if (authMissing(run)) return authMissingResult()
    }
    const { violation, exitCode, state, mem } = run
    if (mem.oom) return { action: 'oom', reason: `oom-kill:${mem.unit}`, ...oomResult(mem) }
    if (violation?.signals.some((s) => s.kind === 'aborted')) return abortedResult(violation.reason)
    const outcome = classifyDispatchOutcome({ ...state, signals: violation?.signals, retried: Boolean(retriedReason) })
    if (outcome.stopKind === 'clean') {
      const subagents = state.subagentModels.length > 0 ? `; subagents: ${state.subagentModels.join(', ')}` : ''
      const models = `${state.detectedModels.join(', ') || 'none'}${subagents}`
      note(`[dispatch-worker] clean ${opts.expectedModel} session (models: ${models})${retriedReason ? ' after a transient retry' : ''}`)
      return { exitCode: exitCodeForOutcome(outcome), action: 'claude', memPeak, ...(retriedReason ? { retriedReason } : {}) }
    }
    const escalated = await escalate(
      buildHandoffRecord({
        ...handoffBase,
        reason: retriedReason ? `${violation.reason} (after transient retry: ${retriedReason})` : violation.reason,
        detectedModels: state.detectedModels,
        subagentModels: state.subagentModels,
        safetyStops: state.safetyStops,
        fallbackCredit: state.fallbackCredit,
        claudeExitCode: exitCode,
        outcome,
      }),
      outcome,
    )
    return retriedReason ? { ...escalated, retriedReason } : escalated
  }

  let res
  const beat = { write: (l) => stdout.write(l), probe: progress, startedAt, intervalMs: deps.progressIntervalMs }
  const heartbeat = startProgressHeartbeat(beat)
  const deadlineArgs = { env, mode: opts.mode, worktree, stream, checkpoint: checkpointWip }
  const deadline = startDeadlineCheckpoint({ ...deadlineArgs, say: (l) => writeLine(stderr, l) })
  try {
    res = await lifecycle()
    // Mechanical pre-exit repairs (ticket-prefixed test rename) + unwired / contract-change summaries.
    if (opts.mode === 'implement' && res.exitCode === 0 && startHead && isKovoWorktree(worktree)) {
      const pinned = deliverablePinnedPaths(prompt)
      for (const line of preExitMechanicalLines(worktree, startHead, pinned)) writeLine(stderr, `[dispatch-worker] ${line}`)
    }
  } finally {
    heartbeat.stop()
    deadline.stop()
    log?.close()
  }
  if (postCommit && res.exitCode === HANDOFF_EXIT_CODE) res = { ...res, postCommit }
  if (res.exitCode === HANDOFF_EXIT_CODE && res.reason !== SECURITY_ADJACENT_REASON) {
    const node = env.KOVO_POOL_NODE || 'local'
    try {
      const entry = { stream, mode: opts.mode, model: startModel(opts), node, reason: res.reason, stopKind, prompt }
      deps.onSafetyStop?.(buildSafetyStopEntry(entry))
    } catch (err) {
      writeLine(stderr, `[dispatch-worker] safety-stop ledger hook failed: ${err?.message ?? err}`)
    }
  }
  const ranOpencode = res.action === 'handoff+opencode' || Boolean(res.autoFallback && res.autoFallback.outcome !== 'unavailable')
  const opencodeText = ranOpencode ? opencodeResult.text().trim() : ''
  const resultText = res.action === 'handoff+opencode' ? opencodeText : opencodeText || claudeState?.resultText
  const models = claudeState?.detectedModels ?? (res.action === 'handoff+opencode' ? [OPENCODE_MODEL] : [])
  const subagents = claudeState?.subagentInvocations ?? 0
  const summary = formatDispatchSummary({
    res,
    mode: opts.mode,
    models: res.autoFallback && ranOpencode ? [...models, OPENCODE_MODEL] : models,
    branch,
    head: gitOut(worktree, ['rev-parse', '--short', 'HEAD']),
    durationMs: Date.now() - startedAt,
    logPath: log?.path ?? null,
    resultText,
    memCap: memCapToken(memCap),
    subagents,
    cost: workerCost(memCap.cpuSec(), selfCheckRuns),
  })
  stdout.write(summary)
  const attempt = { mode: opts.mode, worktree, stream, memTier: memCap.config.memTier, memMax: memCap.config.memMax }
  return { ...res, ...attempt, logPath: log?.path ?? null, summary, subagents }
}

// Worker registry + live priorities sync live in scripts/lib/worker-registry.mjs (re-exported for callers).
const registerWorkerStart = (info, deps) => {
  const handle = registerWorkerStartImpl({ ...info, model: startModel(info.opts) }, deps)
  const labels = normalizeLabels(info.opts, 'worker registry')
  // Pino Activity panel labels; undefined clears a previous run's title/why on a reused registry key.
  if (handle) upsertWorkerRegistry(handle.path, handle.stream, { title: labels.title, why: labels.why })
  return handle
}
export { registerWorkerExit, registerWorkerModel, registerWorkerStart, upsertWorkerRegistry }
export { registryExitStatus, SYNC_PRIORITIES_SCRIPT, workerRegistryKey, workerRegistryPath } from './lib/worker-registry.mjs'

/** dispatch-safeguards CheckpointFn: the shared worktree checkpoint primitive (node_modules / .kovo* excluded). */
function checkpointWip(worktree, subject) {
  const git = (cwd, args) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 30_000 })
    return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim() }
  }
  return checkpointWorktree(worktree, { subject, git, excludes: WORKTREE_CHECKPOINT_EXCLUDES })
}

async function main() {
  // CLI entry: point TMPDIR (read live by os.tmpdir(): research handoffs, hermetic logs) and every worker /
  // tsx / test child at ~/.cache/kovo/tmp, never the inode-capped /tmp tmpfs.
  const scratch = resolveKovoTmpDir(process.env)
  process.env.TMPDIR = scratch
  process.env.KOVO_TMPDIR = scratch
  const controller = new AbortController()
  const onSignal = () => controller.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  let handle = null
  let exitCode = 1
  let oom = false
  let subagents
  try {
    ;({ exitCode, oom = false, subagents } = await runDispatch(process.argv.slice(2), {
      signal: controller.signal,
      onWorkerStart: (info) => {
        handle = registerWorkerStart(info)
      },
      onWorkerModel: (model) => registerWorkerModel(handle, model),
      onSafetyStop: (entry) => appendSafetyStopLedger(entry),
    }))
  } finally {
    registerWorkerExit(handle, exitCode, { oom, subagents })
  }
  process.exitCode = exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  installHangupAsTerm() // SIGHUP aborts like SIGTERM: the claude child is terminated, never left running detached
  main().catch((err) => {
    process.stderr.write(`[dispatch-worker] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
