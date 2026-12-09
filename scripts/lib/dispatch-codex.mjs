/**
 * Optional Codex CLI sub-agent backend for scripts/dispatch-worker.mjs + scripts/kovo-dispatch.mjs. Aliases
 * follow the 5-tier routing ladder (.agents/skills/room-manager/rules/routing-ladder.md owns the ladder):
 *
 *  - `--model sol` (alias `sol-62`, id `gpt-6.2-sol`, effort `high`, tier `ultrafast`): rush fast-lane Tier 1.
 *  - `--model sol-fast` (`gpt-6.2-sol`, effort `high`, tier `fast`): default-ladder Tier 2 (Opus fallback).
 *  - `--model sol-6` (`gpt-6-sol`, effort `high`, `daybreak=true`, tier `fast`; it rejects `ultrafast`): Tier 3.
 *  - `--model sol-61` (`gpt-6.1-sol`, tier `priority`; it rejects `ultrafast`): latency-sensitive quick research.
 *  - `--model astra` (`gpt-6.2-astra`, tier `priority`): an extra frontier council seat (`--mode research --out`).
 *  - Any other `gpt-6.<n>-<name>` id passes through with tier `priority`; `--service-tier <tier>` overrides.
 *
 * `~/.codex/config.toml` may pin global model settings, so every call passes tier, reasoning effort, and
 * `daybreak` explicitly with `-c` (including `daybreak=false`). Research uses `-s read-only` and
 * `-c approval_policy="never"`; implement and ops use `--yolo`. The prompt is piped on stdin (`-`).
 * `--json` events are folded by `createCodexEventCollector` into the final `agent_message` text + token usage,
 * which feeds the same `--out` / RESULT relay contract as Claude Code workers.
 *
 * `--mode review` is FORBIDDEN: R3-05 confirmation-kernel reviews stay pinned to a fresh Claude Opus session.
 * Placement (CODEX-LOCAL-ONLY): every codex job is pinned to the local machine (`codexLocalPin`), even under
 * `--pool auto|remote`; remote kovo-worker-N nodes only run Claude jobs (pool-scheduler never advertises `codex` on
 * them). The local placement REQUIRES the `codex` capability (pool-capabilities `localCodexAvailable`): a missing CLI
 * fails fast with `requires_codex` before any spawn. Implement jobs run in the local stream worktree, and the host
 * commits the worktree diff after a clean exit. A turn refused by the hardware-key attestation gate is classified
 * `codex-turn-failed:hardware_key_gate` (an operator/device fix, never a model or prompt problem).
 */

import { spawn as nodeSpawn } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { finished } from 'node:stream'
import { withDefensiveQaBanner } from '../check-worker-brief.mjs'
import { createLogSink, resolveWorkerLogPath } from '../dispatch-worker.mjs'
import { OPS_MODE, OPS_OPENCODE_DIRECTIVE } from './dispatch-ops-mode.mjs'
import { ABORT_EXIT_CODE, defaultGit } from './kovo-dispatch-results.mjs'
import { checkpointWorktree } from './kovo-dispatch-timeout-rescue.mjs'
import {
  CODEX_BIN_ENV,
  CODEX_CAPABILITY,
  CODEX_MISE_SHIM_REL,
  CODEX_MISE_WRAPPER_REL,
  localCodexAvailable,
} from './pool-capabilities.mts'

export const CODEX_BACKEND = 'codex'
export const CODEX_PASSTHROUGH_TIER = 'priority'
export const CODEX_DONE_PREFIX = '[dispatch-codex] DONE'

export const CODEX_REASONING_EFFORT = 'high'
const entry = (model, serviceTier, extra = {}) =>
  Object.freeze({ model, serviceTier, reasoningEffort: CODEX_REASONING_EFFORT, ...extra })
const NO_ULTRAFAST = Object.freeze(['ultrafast'])
const SOL_62 = entry('gpt-6.2-sol', 'ultrafast')
const SOL_62_FAST = entry('gpt-6.2-sol', 'fast')
const SOL_6 = entry('gpt-6-sol', 'fast', { daybreak: true, rejectsTiers: NO_ULTRAFAST })
const SOL_61 = entry('gpt-6.1-sol', 'priority', { rejectsTiers: NO_ULTRAFAST })
const ASTRA = entry('gpt-6.2-astra', 'priority')

/** Alias / exact id -> { model, default serviceTier, reasoningEffort, daybreak?, rejectsTiers? }. */
export const CODEX_MODELS = Object.freeze({
  sol: SOL_62,
  'sol-62': SOL_62,
  'sol-fast': SOL_62_FAST,
  'sol-6': SOL_6,
  'sol-61': SOL_61,
  astra: ASTRA,
  'gpt-6.2-sol': SOL_62,
  'gpt-6.1-sol': SOL_61,
  'gpt-6-sol': SOL_6,
  'gpt-6.2-astra': ASTRA,
})
export const CODEX_MODEL_ALIASES = Object.freeze(Object.keys(CODEX_MODELS))
const CODEX_PASSTHROUGH_RE = /^gpt-6\.\d+(?:-[a-z0-9]+)+$/
const SERVICE_TIER_RE = /^[a-z][a-z0-9_-]*$/

/** Sandbox reported in dispatch plans for each supported Codex mode. */
export const CODEX_SANDBOX_BY_MODE = Object.freeze({
  research: 'read-only',
  [OPS_MODE]: 'yolo',
  implement: 'yolo',
})

/** R3-05: review jobs (kernel / merge reviews) are pinned to a fresh Claude Opus session, never codex. */
export const CODEX_REVIEW_FORBIDDEN =
  'codex models cannot run --mode review: R3-05 reviews stay pinned to a fresh Claude Opus session ' +
  '(claude-opus-5-5, --model opus), even in rush mode'

/** Usage-error text when `mode` cannot run on the codex backend, else null. */
export function codexModeError(mode) {
  if (mode === 'review') return CODEX_REVIEW_FORBIDDEN
  return Object.hasOwn(CODEX_SANDBOX_BY_MODE, mode)
    ? null
    : `invalid --mode ${JSON.stringify(mode)}`
}

const READ_ONLY_DIRECTIVE =
  'READ-ONLY TASK: inspect files and run read-only commands as needed, but do not create, modify, delete, ' +
  'stage, or commit any file. Your final message is the deliverable.\n\n'
const IMPLEMENT_DIRECTIVE =
  'IMPLEMENT TASK: edit files inside this worktree only. Do not run git commit, git push, git checkout, or ' +
  'git reset: the dispatcher commits your worktree changes after you exit. End with a concise summary of what ' +
  'changed and how you validated it.\n\n'
const MODE_DIRECTIVES = Object.freeze({
  research: READ_ONLY_DIRECTIVE,
  [OPS_MODE]: OPS_OPENCODE_DIRECTIVE,
  implement: IMPLEMENT_DIRECTIVE,
})
/**
 * Worktree checkpoint excludes (`git add -A -- . :(exclude)<p>`). Every pattern STARTS with a wildcard: an exclude
 * whose literal prefix names a gitignored path (the `node_modules` symlinks, `/.kovo/`) makes `git add` exit 1 even
 * though it staged everything else. Covers node_modules at any depth plus every `.kovo*` run-state path (handoff
 * file, tsc buildinfo, scratch) at the repo root and in any subdirectory.
 */
export const WORKTREE_CHECKPOINT_EXCLUDES = Object.freeze([
  '*node_modules',
  '*node_modules/*',
  '[.]kovo*',
  '*/.kovo*',
])

export function isCodexModel(model) {
  return (
    typeof model === 'string' &&
    (Object.hasOwn(CODEX_MODELS, model) || CODEX_PASSTHROUGH_RE.test(model))
  )
}

/**
 * Resolve a codex alias / id + optional `--service-tier` override. Returns null for non-codex models; throws
 * `UsageError` on an invalid tier or a tier the model is known to reject (gpt-6.1-sol / gpt-6-sol + ultrafast).
 */
export function resolveCodexModel(model, serviceTier, { UsageError = Error } = {}) {
  if (!isCodexModel(model)) return null
  const known = Object.hasOwn(CODEX_MODELS, model) ? CODEX_MODELS[model] : null
  const id = known?.model ?? model
  if (
    serviceTier !== undefined &&
    serviceTier !== null &&
    !SERVICE_TIER_RE.test(String(serviceTier))
  ) {
    throw new UsageError(
      `--service-tier must match ${SERVICE_TIER_RE} (got ${JSON.stringify(serviceTier)})`,
    )
  }
  const tier = serviceTier ?? known?.serviceTier ?? CODEX_PASSTHROUGH_TIER
  if (known?.rejectsTiers?.includes(tier)) {
    throw new UsageError(`${id} does not support service tier ${tier} (use ${known.serviceTier})`)
  }
  return {
    model: id,
    serviceTier: tier,
    reasoningEffort: known?.reasoningEffort ?? CODEX_REASONING_EFFORT,
    daybreak: Boolean(known?.daybreak),
  }
}

/** `codex exec` argv with explicit model settings, per-mode permissions, and the prompt on stdin. */
export function buildCodexExecArgv({
  mode,
  model,
  serviceTier,
  reasoningEffort,
  daybreak = false,
  cwd,
}) {
  const modeError = codexModeError(mode)
  if (modeError) throw new Error(`codex backend: ${modeError}`)
  if (!model || !serviceTier || !reasoningEffort || !cwd)
    throw new Error('codex backend: model, serviceTier, reasoningEffort and cwd are required')
  return [
    'exec',
    '--ephemeral',
    '--skip-git-repo-check',
    '--json',
    '--color',
    'never',
    '-m',
    model,
    '-c',
    `service_tier="${serviceTier}"`,
    '-c',
    `model_reasoning_effort="${reasoningEffort}"`,
    '-c',
    `daybreak=${daybreak}`,
    ...(mode === 'research'
      ? ['-c', 'approval_policy="never"', '-s', CODEX_SANDBOX_BY_MODE[mode]]
      : ['--yolo']),
    '-C',
    cwd,
    '-',
  ]
}

/** buildCodexExecArgv for a resolved codex entry (resolveCodexModel output). */
const codexArgvFor = (mode, c, cwd) => buildCodexExecArgv({ mode, cwd, ...c })

/** The stdin prompt: per-mode directive + brief, behind the defensive-QA banner (same as Claude workers). */
export function codexPrompt(mode, prompt) {
  return withDefensiveQaBanner(`${MODE_DIRECTIVES[mode] ?? ''}${prompt}`, { mode }).prompt
}

/**
 * codex binary: `$KOVO_DISPATCH_CODEX_BIN`, else the mise command wrapper, else the mise shim, else `codex` on PATH
 * (the same candidates pool-capabilities `localCodexAvailable` probes for the node's `codex` capability).
 */
export function resolveCodexBin(env = process.env, { exists = existsSync, home = homedir() } = {}) {
  const fromEnv = env[CODEX_BIN_ENV]?.trim()
  if (fromEnv) return fromEnv
  const found = [CODEX_MISE_WRAPPER_REL, CODEX_MISE_SHIM_REL]
    .map(rel => join(home, rel))
    .find(p => exists(p))
  return found ?? 'codex'
}

const firstLine = v => String(v ?? '').split('\n')[0]

/**
 * Streaming fold over `codex exec --json` JSONL: keeps only the latest `agent_message` text, summed
 * `turn.completed` usage, the thread id, warning items, and the terminal error (`turn.failed` / last `error`).
 */
export function createCodexEventCollector() {
  const state = {
    text: null,
    usage: null,
    threadId: null,
    warnings: [],
    error: null,
    turnCompleted: false,
  }
  let pending = ''
  const onEvent = ev => {
    if (ev.type === 'thread.started') state.threadId = ev.thread_id ?? null
    else if (
      ev.type === 'item.completed' &&
      ev.item?.type === 'agent_message' &&
      typeof ev.item.text === 'string'
    ) {
      state.text = ev.item.text
    } else if (ev.type === 'item.completed' && ev.item?.type === 'error')
      state.warnings.push(firstLine(ev.item.message))
    else if (ev.type === 'turn.completed') {
      state.turnCompleted = true
      state.error = null
      const usage = { ...(state.usage ?? {}) }
      for (const [k, v] of Object.entries(ev.usage ?? {}))
        if (Number.isFinite(v)) usage[k] = (usage[k] ?? 0) + v
      state.usage = usage
    } else if (ev.type === 'turn.failed')
      state.error = firstLine(ev.error?.message ?? 'turn failed')
    else if (ev.type === 'error') state.error = firstLine(ev.message)
  }
  const onLine = line => {
    const t = line.trim()
    if (!t.startsWith('{')) return
    let ev
    try {
      ev = JSON.parse(t)
    } catch {
      state.warnings.push('unparseable codex event line')
      return
    }
    if (ev && typeof ev.type === 'string') onEvent(ev)
  }
  return {
    push(chunk) {
      pending += chunk
      const lines = pending.split('\n')
      pending = lines.pop()
      for (const l of lines) onLine(l)
    },
    finish() {
      if (pending) onLine(pending)
      pending = ''
      return { ...state, warnings: [...state.warnings] }
    },
  }
}

/** Parse a whole `codex exec --json` stream: `{ text, usage, threadId, warnings, error, turnCompleted }`. */
export function parseCodexJsonlOutput(jsonlText) {
  const c = createCodexEventCollector()
  c.push(String(jsonlText ?? ''))
  return c.finish()
}

/** CODEX-LOCAL-ONLY: codex backends run on the local machine only, never on a remote kovo-worker-* node. */
export const CODEX_LOCAL_ONLY_REASON =
  'codex backends run on the local machine only (never remote pool nodes, even under --pool auto|remote)'

/** kovo-dispatch placement: the local pin reason for a codex job (any --pool), null for Claude models. */
export function codexLocalPin(model) {
  return isCodexModel(model) ? CODEX_LOCAL_ONLY_REASON : null
}

/**
 * run-batch applies ONE pool mode per batch, so a `--pool remote` kovo-dispatch plan mixing codex (local-only) and
 * Claude jobs splits into a sibling `local` plan for the codex jobs; the Claude jobs keep their remote placement.
 */
export function splitLocalOnlyPlan(plan) {
  const local = plan.jobs.filter(j => j.backend === CODEX_BACKEND)
  if (plan.pool !== 'remote' || local.length === 0 || local.length === plan.jobs.length)
    return [plan]
  const rest = plan.jobs.filter(j => j.backend !== CODEX_BACKEND)
  return [
    { ...plan, pool: 'local', jobs: local },
    { ...plan, jobs: rest },
  ]
}

/** Extra kovo-dispatch job-plan fields (`--dry-run`) for a codex job; `{}` for Claude models. */
export function codexJobPlanFields(job, { cwd, env = process.env }) {
  const c = resolveCodexModel(job.model, job.serviceTier)
  if (!c) return {}
  const codexArgv = codexArgvFor(job.mode, c, cwd)
  return {
    backend: CODEX_BACKEND,
    claudeModel: null,
    expectedModel: c.model,
    serviceTier: c.serviceTier,
    reasoningEffort: c.reasoningEffort,
    daybreak: c.daybreak,
    codexArgv,
    worker: {
      script: 'scripts/lib/dispatch-codex.mjs runCodexWorker',
      bin: resolveCodexBin(env),
      argv: codexArgv,
      prompt: 'stdin',
      sandbox: CODEX_SANDBOX_BY_MODE[job.mode],
      ...(job.mode === 'implement' ? { commit: 'host checkpoint commit after a clean exit' } : {}),
    },
  }
}

function spawnCodex({ bin, argv, cwd, env, input, signal, spawnImpl, sink }) {
  return new Promise(settle => {
    const collector = createCodexEventCollector()
    let done = false
    let stdinError = null
    const finish = (code, spawnError = null) => {
      if (done) return
      done = true
      signal?.removeEventListener('abort', onAbort)
      settle({
        code,
        spawnError,
        stdinError,
        aborted: Boolean(signal?.aborted),
        events: collector.finish(),
      })
    }
    let child
    const onAbort = () => child?.kill('SIGTERM')
    try {
      child = spawnImpl(bin, argv, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] })
    } catch (err) {
      finish(null, err?.code ?? 'spawn-throw')
      return
    }
    signal?.addEventListener('abort', onAbort, { once: true })
    if (signal?.aborted) onAbort()
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', c => {
      sink.write(c)
      collector.push(c)
    })
    child.stderr.on('data', c => sink.write(c))
    child.on('error', err => finish(null, err?.code ?? 'spawn-error'))
    child.stdin.on('error', err => {
      stdinError = err?.code ?? err?.message ?? 'stdin-error'
    })
    // ChildProcess 'close' does not wait on stdin: settle only once the prompt flushed or failed (EPIPE).
    const stdinSettled = new Promise(res => finished(child.stdin, { readable: false }, () => res()))
    child.on('close', code => void stdinSettled.then(() => finish(code)))
    child.stdin.end(input)
  })
}

const noGc = git => (cwd, args) => git(cwd, ['-c', 'gc.auto=0', ...args])
const headOf = (wt, git) => {
  const r = git(wt, ['rev-parse', '--verify', '--quiet', 'HEAD'])
  return r.code === 0 ? r.stdout.trim() : null
}

/**
 * Host commit of a clean codex implement run (`gc.auto=0`, WORKTREE_CHECKPOINT_EXCLUDES). A failed `git add` is not
 * a failure when nothing outside the excludes is left uncommitted (the agent already committed / staged cleanly).
 * `committed` is true when this commit landed OR HEAD already moved past `startHead`.
 */
export function commitCodexWorktree(wt, { subject, git = defaultGit, startHead = null }) {
  const g = noGc(git)
  const ck = checkpointWorktree(wt, { subject, git: g, excludes: WORKTREE_CHECKPOINT_EXCLUDES })
  const moved = () => startHead !== null && headOf(wt, g) !== startHead
  if (ck.error !== 'git-add-failed')
    return { ...ck, committed: ck.committed || (!ck.error && moved()) }
  const pathspec = ['--', '.', ...WORKTREE_CHECKPOINT_EXCLUDES.map(p => `:(exclude)${p}`)]
  const st = g(wt, ['status', '--porcelain', '--untracked-files=all', ...pathspec])
  if (st.code !== 0 || st.stdout.trim() !== '') return ck
  return { committed: moved(), error: null }
}

/** Terminal codex error of a hardware-key attestation gate (device / operator fix, not a model failure). */
export const CODEX_HARDWARE_KEY_GATE_RE =
  /\bhardware[\s_-]*(?:backed[\s_-]*)?(?:security[\s_-]*)?keys?\b|\battestation\b/i
export const CODEX_HARDWARE_KEY_GATE_REASON = 'codex-turn-failed:hardware_key_gate'

function codexExit(r) {
  if (r.missingCap) return { exitCode: 1, reason: `requires_${r.missingCap}` }
  if (r.aborted) return { exitCode: ABORT_EXIT_CODE, reason: 'aborted' }
  if (r.spawnError) return { exitCode: 1, reason: `codex-spawn-error:${r.spawnError}` }
  // Checked before the exit code: codex exits non-zero on a failed turn, and the gate must stay distinguishable.
  if (r.events.error && !r.events.turnCompleted && CODEX_HARDWARE_KEY_GATE_RE.test(r.events.error))
    return { exitCode: r.code || 1, reason: CODEX_HARDWARE_KEY_GATE_REASON }
  // Before the exit code: codex may exit 0 on a truncated prompt (EPIPE), which must never read as clean / commit.
  if (r.stdinError) return { exitCode: r.code || 1, reason: `codex-stdin:${r.stdinError}` }
  if (r.code !== 0) return { exitCode: r.code || 1, reason: `codex-exit:${r.code}` }
  if (r.events.error && !r.events.turnCompleted) return { exitCode: 1, reason: 'codex-turn-failed' }
  if (!r.events.text) return { exitCode: 1, reason: 'codex-no-agent-message' }
  return { exitCode: 0, reason: null }
}

/**
 * Run one codex worker (any mode) and fold its result. Implement: a clean exit is checkpointed into ONE host
 * commit on the worktree branch. Returns `{ exitCode, reason, text, usage, warnings, logPath, committed, ... }`.
 */
export async function runCodexWorker(o) {
  const {
    mode,
    worktree,
    prompt,
    env = process.env,
    signal,
    spawnImpl = nodeSpawn,
    git = defaultGit,
  } = o
  const c = resolveCodexModel(o.model, o.serviceTier)
  if (!c) throw new Error(`not a codex model: ${JSON.stringify(o.model)}`)
  const argv = codexArgvFor(mode, c, worktree)
  const bin = resolveCodexBin(env)
  const logPath = o.logPath ?? resolveWorkerLogPath({ worktree, branch: o.stream ?? null, env })
  const startHead = mode === 'implement' ? headOf(worktree, git) : null
  const sink = createLogSink(logPath)
  let r
  try {
    // Local placement requires the `codex` capability: a missing CLI fails fast (no spawn, no host commit).
    if (!localCodexAvailable(env)) {
      sink.write(
        `[dispatch-codex] ${bin}: codex CLI not found on the local node (requires_${CODEX_CAPABILITY})\n`,
      )
      r = {
        code: null,
        spawnError: null,
        stdinError: null,
        aborted: false,
        missingCap: CODEX_CAPABILITY,
        events: parseCodexJsonlOutput(''),
      }
    } else
      r = await spawnCodex({
        bin,
        argv,
        cwd: worktree,
        env,
        input: codexPrompt(mode, prompt),
        signal,
        spawnImpl,
        sink,
      })
  } finally {
    sink.close()
  }
  const { exitCode, reason } = codexExit(r)
  let committed = false
  if (exitCode === 0 && mode === 'implement') {
    const subject = `chore(${o.stream ?? basename(worktree)}): codex ${c.model} implement`
    const ck = commitCodexWorktree(worktree, { subject, git, startHead })
    if (ck.error) return { ...result(), exitCode: 1, reason: `codex-commit:${ck.error}` }
    committed = ck.committed
  }
  return result()
  function result() {
    const { text, usage, warnings, threadId, error } = r.events
    const ex = { text, usage, warnings, threadId, error, stdinError: r.stdinError }
    return {
      exitCode,
      reason,
      ...ex,
      committed,
      logPath: sink.path,
      bin,
      argv,
      model: c.model,
      serviceTier: c.serviceTier,
      reasoningEffort: c.reasoningEffort,
      daybreak: c.daybreak,
    }
  }
}

/** One secret-free summary line (no prompt, no result text). */
export function formatCodexDone(res, { mode }) {
  const u = res.usage ?? {}
  const status =
    res.exitCode === 0 ? 'clean' : res.exitCode === ABORT_EXIT_CODE ? 'aborted' : 'error'
  return [
    `${CODEX_DONE_PREFIX} status=${status} exit=${res.exitCode} backend=${CODEX_BACKEND} mode=${mode}`,
    `model=${res.model} tier=${res.serviceTier} effort=${res.reasoningEffort ?? '-'} daybreak=${res.daybreak ? 1 : 0}`,
    `tokens_in=${u.input_tokens ?? '-'} tokens_cached=${u.cached_input_tokens ?? '-'} tokens_out=${u.output_tokens ?? '-'}`,
    ...(mode === 'implement' ? [`committed=${res.committed ? 1 : 0}`] : []),
    ...(res.reason ? [`reason=${res.reason}`] : []),
    `log=${res.logPath ?? '-'}`,
  ].join(' ')
}

const CLI_VALUE_FLAGS = new Map([
  ['--model', 'model'],
  ['--service-tier', 'serviceTier'],
  ['--mode', 'mode'],
  ['--worktree', 'worktree'],
  ['--prompt', 'prompt'],
  ['--prompt-file', 'promptFile'],
  ['--out', 'out'],
  ['--log', 'log'],
])

export class CodexUsageError extends Error {
  constructor(message) {
    super(message)
    this.name = 'CodexUsageError'
  }
}

/** Parse dispatch-worker's codex argv (`--model <codex>` selects this path). Pure. */
export function parseCodexWorkerArgs(argv, { cwd = process.cwd() } = {}) {
  const o = { mode: 'implement', dryRun: false }
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    if (raw === '--dry-run') {
      o.dryRun = true
      continue
    }
    const eq = raw.startsWith('--') ? raw.indexOf('=') : -1
    const flag = eq > 0 ? raw.slice(0, eq) : raw
    const key = CLI_VALUE_FLAGS.get(flag)
    if (!key)
      throw new CodexUsageError(
        `codex backend: unsupported option ${flag} (Claude-only flags do not apply)`,
      )
    if (eq < 0 && i + 1 >= argv.length) throw new CodexUsageError(`${flag} requires a value`)
    o[key] = eq > 0 ? raw.slice(eq + 1) : argv[++i]
  }
  const modeError = codexModeError(o.mode)
  if (modeError) throw new CodexUsageError(modeError)
  if (!isCodexModel(o.model))
    throw new CodexUsageError(`--model ${JSON.stringify(o.model)} is not a codex model`)
  if ((o.prompt === undefined) === (o.promptFile === undefined)) {
    throw new CodexUsageError('exactly one of --prompt / --prompt-file is required')
  }
  if (o.out !== undefined && o.mode === 'implement')
    throw new CodexUsageError('--out applies to research/ops')
  o.codex = resolveCodexModel(o.model, o.serviceTier, { UsageError: CodexUsageError })
  o.worktree = resolve(cwd, o.worktree ?? '.')
  return o
}

/** True when a dispatch-worker argv selects the codex backend (`--model <codex>`). */
export function argvSelectsCodex(argv) {
  const i = argv.findIndex(a => a === '--model' || a.startsWith('--model='))
  if (i < 0) return false
  return isCodexModel(argv[i].includes('=') ? argv[i].slice(argv[i].indexOf('=') + 1) : argv[i + 1])
}

/** dispatch-worker CLI path for codex models: dry-run plan, or run + DONE line (+ `--out` result). */
export async function runCodexWorkerCli(argv, deps = {}) {
  const stdout = deps.stdout ?? process.stdout
  const stderr = deps.stderr ?? process.stderr
  const env = deps.env ?? process.env
  let o
  try {
    o = parseCodexWorkerArgs(argv, { cwd: deps.cwd })
  } catch (err) {
    if (!(err instanceof CodexUsageError)) throw err
    stderr.write(`[dispatch-codex] error: ${err.message}\n`)
    return 2
  }
  const { model, serviceTier, reasoningEffort, daybreak } = o.codex
  if (o.dryRun) {
    const codexArgv = codexArgvFor(o.mode, o.codex, o.worktree)
    const plan = {
      backend: CODEX_BACKEND,
      mode: o.mode,
      model,
      serviceTier,
      reasoningEffort,
      daybreak,
      sandbox: CODEX_SANDBOX_BY_MODE[o.mode],
    }
    Object.assign(plan, {
      bin: resolveCodexBin(env),
      codexArgv,
      worktree: o.worktree,
      prompt: 'stdin',
      out: o.out ? resolve(o.out) : null,
    })
    stdout.write(`${JSON.stringify(plan, null, 2)}\n`)
    return 0
  }
  const prompt = o.prompt ?? readFileSync(resolve(o.promptFile), 'utf8')
  const res = await runCodexWorker({
    ...o,
    prompt,
    env,
    signal: deps.signal,
    spawnImpl: deps.spawnImpl,
    logPath: o.log,
  })
  for (const w of res.warnings) stderr.write(`[dispatch-codex] WARN ${w}\n`)
  stdout.write(`${formatCodexDone(res, { mode: o.mode })}\n`)
  if (res.exitCode === 0 && o.out) writeFileSync(resolve(o.out), res.text)
  else if (res.exitCode === 0 && res.text) stdout.write(`${res.text}\n`)
  return res.exitCode
}
