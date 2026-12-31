/**
 * Optional Codex CLI sub-agent backend for scripts/kovo-dispatch.mjs. Aliases
 * follow the 5-tier routing ladder (.agents/room-skills/room-manager/rules/routing-ladder.md owns the ladder):
 *
 *  - `--model sol` (alias `sol-62`, id `gpt-6.2-sol`, effort `high`): rush fast-lane Tier 1.
 *  - `--model sol-fast`: backward-compatible alias of `sol` (`gpt-6.2-sol`, standard tier like every alias).
 *  - `--model sol-6` (`gpt-6-sol`, effort `high`, `daybreak=true`): Tier 3.
 *  - `--model sol-61` (`gpt-6.1-sol`): latency-sensitive quick research.
 *  - `--model astra` (`gpt-6.3-astra`): an extra frontier council seat (`--mode research --out`).
 *    The legacy `gpt-6.2-astra` ID is available by explicit request.
 *  - Any other `gpt-6.<n>-<name>` id passes through.
 *
 * Service tier: every model runs on the standard (non-fast) tier by default — no `-c service_tier` is passed.
 * Only an explicit `--service-tier <tier>` (e.g. `fast`, `priority`, `flex`) adds `-c service_tier="<tier>"`;
 * the removed `ultrafast` tier is a usage error. Note: a `service_tier` pinned in `~/.codex/config.toml` still
 * applies when the flag is omitted. Reasoning effort and `daybreak` are always passed explicitly with `-c`
 * (including `daybreak=false`) because `~/.codex/config.toml` may pin them globally. Research uses `-s read-only` and
 * `-c approval_policy="never"`; implement and ops use `--yolo`. The prompt is piped on stdin (`-`).
 * `--json` events are folded by `createCodexEventCollector` into the final `agent_message` text + token usage,
 * which feeds the same `--out` / RESULT relay contract as Claude Code workers.
 *
 * `--mode review` is FORBIDDEN: R3-05 confirmation-kernel reviews stay pinned to a fresh Claude Opus session.
 * Placement (`placeCodexJob`, per-node `codexAttested` from the pool registry via pool-capabilities `isCodexAttested`):
 * a codex job runs on the local machine whenever the local node is attested (unset = attested: CODEX-LOCAL-ONLY,
 * `codexLocalPin`), even under `--pool auto|remote`. From an unattested control plane (`local` declares
 * `codexAttested: false`) it routes over SSH to the attested remote node(s) as its own node-restricted `remote` batch
 * (`splitCodexRemotePlan` + `codexBatchPoolNodes`); with no attested node at all it fails closed with
 * `CODEX_AUTH_MISSING` before any spawn. The Codex sign-in never leaves its node (pool-sync-creds refuses
 * `~/.codex/**`). The executing node REQUIRES the `codex` capability (pool-capabilities `localCodexAvailable`): a
 * missing CLI fails fast with `requires_codex` before any spawn. Implement jobs run in the placed node's stream
 * worktree, and the host commits the worktree diff after a clean exit. A turn refused by the hardware-key attestation
 * gate is classified `codex-turn-failed:hardware_key_gate` (an operator/device fix, never a model or prompt problem).
 * Workstation headroom (FIX-LOCAL-CODEX-INNER-CPU b): the local spawn runs under `nice -n 10` (inherited by every
 * tsc / node --test child), the child env carries the worker `KOVO_FAST_TEST_JOBS` cap + a default
 * `UV_THREADPOOL_SIZE=4`, and the prompt asks for `node --test --test-concurrency=4` (Node rejects that flag in
 * NODE_OPTIONS). Each session and all it starts also run under the worker memory cap (child-mem-cap.mts); a kill by it
 * exits 137 with reason `codex-oom:...`. Remote Claude workers never pass through this module; the number of concurrent
 * codex workers is not capped.
 */

import { spawn as nodeSpawn } from 'node:child_process'
import { accessSync, constants as fsConstants, existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, delimiter, join } from 'node:path'
import { finished } from 'node:stream'
import { withDefensiveQaBanner } from '../check-worker-brief.mjs'
import { createLogSink, resolveWorkerEnv, resolveWorkerLogPath } from '../dispatch-worker.mjs'
import { OPS_MODE, OPS_OPENCODE_DIRECTIVE } from './dispatch-ops-mode.mjs'
import { ABORT_EXIT_CODE, defaultGit } from './kovo-dispatch-results.mjs'
import { withoutJobEnv } from './dispatch-job-env.mts'
import { capInvocation } from './child-mem-cap.mts'
import { OOM_EXIT_CODE } from './worker-memcap.mjs'
import { resolveWorkerLauncher } from './node-runtime-pin.mts'
import { isKovoWorktree } from './dispatch-velocity-preamble.mts'
import { deliverablePinnedPaths, preExitMechanicalLines } from './pre-exit-mechanical-fixer.mts'
import { excludeBrokerNodes } from './pool-registry.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import { codexInboxHookArgs } from './worker-inbox-hook.mts'
import {
  checkpointWorktree,
  WORKTREE_CHECKPOINT_EXCLUDES,
} from './kovo-dispatch-timeout-rescue.mjs'
import {
  CODEX_CAPABILITY,
  codexEligibleNodes,
  isCodexAttested,
  localCodexAvailable,
  resolveCodexBin,
} from './pool-capabilities.mts'

export { WORKTREE_CHECKPOINT_EXCLUDES }
export const CODEX_BACKEND = 'codex'
export const CODEX_DONE_PREFIX = '[dispatch-codex] DONE'

export const CODEX_REASONING_EFFORT = 'high'
/** Service tiers no longer offered by the dispatcher (`--service-tier ultrafast` is a usage error). */
const CODEX_REMOVED_TIERS = Object.freeze(['ultrafast'])
const entry = (model, extra = {}) =>
  Object.freeze({ model, reasoningEffort: CODEX_REASONING_EFFORT, ...extra })
const SOL_62 = entry('gpt-6.2-sol')
const SOL_6 = entry('gpt-6-sol', { daybreak: true })
const SOL_61 = entry('gpt-6.1-sol')
const ASTRA = entry('gpt-6.3-astra')

/** Alias / exact id -> { model, reasoningEffort, daybreak? }; every entry runs on the standard tier by default. */
export const CODEX_MODELS = Object.freeze({
  sol: SOL_62,
  'sol-62': SOL_62,
  'sol-fast': SOL_62,
  'sol-6': SOL_6,
  'sol-61': SOL_61,
  astra: ASTRA,
  'gpt-6.2-sol': SOL_62,
  'gpt-6.1-sol': SOL_61,
  'gpt-6-sol': SOL_6,
  'gpt-6.3-astra': ASTRA,
  'gpt-6.2-astra': entry('gpt-6.2-astra'),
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
  '(claude-opus-5-6, --model opus), even in rush mode'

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

export function isCodexModel(model) {
  return (
    typeof model === 'string' &&
    (Object.hasOwn(CODEX_MODELS, model) || CODEX_PASSTHROUGH_RE.test(model))
  )
}

/**
 * Resolve a codex alias / id + optional `--service-tier`. Returns null for non-codex models. `serviceTier` is null
 * (standard tier, no `-c service_tier`) unless the caller passed one explicitly; throws `UsageError` on a malformed
 * tier or a removed one (`ultrafast`).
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
  const tier = serviceTier ?? null
  if (tier !== null && CODEX_REMOVED_TIERS.includes(tier)) {
    throw new UsageError(
      `--service-tier ${tier} was removed: omit --service-tier for the standard tier (or pass fast|priority)`,
    )
  }
  return {
    model: id,
    serviceTier: tier,
    reasoningEffort: known?.reasoningEffort ?? CODEX_REASONING_EFFORT,
    daybreak: Boolean(known?.daybreak),
  }
}

/**
 * `codex exec` argv with explicit model settings, per-mode permissions, the per-session worker-inbox hooks
 * (worker-inbox-hook.mts), and the prompt on stdin. A null / omitted
 * `serviceTier` means the standard tier: no `-c service_tier` is passed.
 */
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
  if (!model || !reasoningEffort || !cwd)
    throw new Error('codex backend: model, reasoningEffort and cwd are required')
  return [
    'exec',
    '--skip-git-repo-check',
    '--json',
    '--color',
    'never',
    // WORKER-STEER-3: operator-inbox hooks; the session persists (no --ephemeral) so `codex queue` / resume reach it.
    ...codexInboxHookArgs(cwd),
    '-m',
    model,
    ...(serviceTier ? ['-c', `service_tier="${serviceTier}"`] : []),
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

export const CODEX_NICE_LEVEL = 10
export const CODEX_TEST_CONCURRENCY = 4
export const CODEX_LOCAL_RUNTIME_NOTE =
  `LOCAL RUNTIME: shared workstation (nice ${CODEX_NICE_LEVEL}); run tests as \`node --test ` +
  `--test-concurrency=${CODEX_TEST_CONCURRENCY} <files>\`, never an unbounded \`node --test\`.\n\n`

const canExec = p => {
  try {
    accessSync(p, fsConstants.X_OK)
    return true
  } catch {
    return false // absent / not executable: this PATH entry does not provide `nice`
  }
}

/** `nice` on PATH (Linux only), else null: codex then runs at the default priority (logged by runCodexWorker). */
export function resolveNiceBin(
  env = process.env,
  { platform = process.platform, exec = canExec } = {},
) {
  if (platform !== 'linux') return null
  const dirs = String(env.PATH ?? '').split(delimiter)
  return dirs.map(d => (d ? join(d, 'nice') : '')).find(p => p && exec(p)) ?? null
}

/** The local spawn: `nice -n 10 <codex> <argv>` when `nice` resolved, else the bare codex command. */
export function codexSpawnCommand(bin, argv, niceBin) {
  if (!niceBin) return { cmd: bin, args: argv }
  return { cmd: niceBin, args: ['-n', String(CODEX_NICE_LEVEL), bin, ...argv] }
}

/**
 * Codex child env: the shared worker fast-test cap (`resolveWorkerEnv`) + a default libuv pool of 4, minus every
 * per-job `KOVO_JOB_*` var (dispatch-job-env.mts) so a nested dispatch never inherits this job's facts.
 */
export function codexLocalEnv(env) {
  const uv = env.UV_THREADPOOL_SIZE || String(CODEX_TEST_CONCURRENCY)
  return { ...withoutJobEnv(env), ...resolveWorkerEnv(env), UV_THREADPOOL_SIZE: uv }
}

/** buildCodexExecArgv for a resolved codex entry (resolveCodexModel output). */
const codexArgvFor = (mode, c, cwd) => buildCodexExecArgv({ mode, cwd, ...c })

/** The stdin prompt: per-mode directive + brief, behind the defensive-QA banner (same as Claude workers). */
export function codexPrompt(mode, prompt) {
  const directive = `${CODEX_LOCAL_RUNTIME_NOTE}${MODE_DIRECTIVES[mode] ?? ''}`
  return withDefensiveQaBanner(`${directive}${prompt}`, { mode }).prompt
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

/** CODEX-LOCAL-ONLY: an attested local node runs every codex job itself, never a remote kovo-worker-* node. */
export const CODEX_LOCAL_ONLY_REASON =
  'codex backends run on the local machine only (never remote pool nodes, even under --pool auto|remote)'

/** kovo-dispatch placement: the local pin reason for a codex job (any --pool), null for Claude models. */
export function codexLocalPin(model) {
  return isCodexModel(model) ? CODEX_LOCAL_ONLY_REASON : null
}

/** Fail-closed placement code: no pool node may run codex (no `codexAttested` node reachable for this job). */
export const CODEX_AUTH_MISSING = 'CODEX_AUTH_MISSING'
/** Fail-closed placement code: the registry parks `local` (`disabled: true`) and no attested remote node remains. */
export const CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE = 'CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE'

/**
 * Codex placement over the pool registry (pool-registry `loadPoolConfig` nodes, `brokerNode` entries excluded even
 * when the registry is injected), null for non-codex models:
 * `{ kind: 'local' }` when the local node is attested (a registry without a `local` entry keeps the implicit local
 * machine attested only while `local` is not parked: CODEX-LOCAL-ONLY), `{ kind: 'remote', nodes }` (the attested
 * remote node names) from an unattested or parked (`local.disabled: true`, post-job-remote-offload
 * `isLocalNodeDisabled` under `env`) control plane, `{ kind: 'refused', code }` when no node qualifies or `--pool
 * local` names an unattested / parked local node: CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE when `local` is parked,
 * CODEX_AUTH_MISSING otherwise. A parked `local` never runs codex.
 */
export function placeCodexJob(model, { pool, registry, env }) {
  if (!isCodexModel(model)) return null
  const nodes = excludeBrokerNodes(registry())
  const localNode = nodes.find(n => n.local === true)
  const localDisabled = isLocalNodeDisabled(undefined, env)
  if (!localDisabled && (!localNode || isCodexAttested(localNode)))
    return { kind: 'local', reason: CODEX_LOCAL_ONLY_REASON }
  const code = localDisabled ? CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE : CODEX_AUTH_MISSING
  const refused = why => ({ kind: 'refused', code, reason: `${code}: ${why}` })
  const localWhy = localDisabled
    ? 'the compute-pool registry parks local (local.disabled: true)'
    : 'the local node is not codexAttested (attestation never leaves its host)'
  if (pool === 'local') return refused(`--pool local, but ${localWhy}`)
  const remote = codexEligibleNodes(nodes.filter(n => n.local !== true)).map(n => n.name)
  if (remote.length === 0)
    return refused(
      `${localWhy} and no remote pool node is codexAttested (set codexAttested: true on the node holding the Codex sign-in)`,
    )
  return {
    kind: 'remote',
    nodes: remote,
    reason: localDisabled
      ? 'local node is disabled in the compute pool: attested remote node(s) only'
      : 'local node is not codexAttested: attested remote node(s) only',
  }
}

/** A plan job's codex placement (kovo-dispatch `placement.codex`), or null for other jobs / malformed plans. */
const codexPlacementOf = j => {
  const p = j?.placement?.codex
  return p && (p.kind === 'local' || p.kind === 'remote') ? p : null
}
const isRemoteCodex = j => codexPlacementOf(j)?.kind === 'remote'

/**
 * executePlan split: every attested-remote codex job runs as its own `remote` batch (restricted to its attested nodes
 * by `codexBatchPoolNodes`); the rest goes through `splitRest` (dispatch-agy `splitLocalCliPlan`). Idempotent.
 */
export function splitCodexRemotePlan(plan, splitRest) {
  const remote = plan.jobs.filter(isRemoteCodex)
  if (remote.length === 0) return splitRest(plan)
  if (remote.length === 1 && plan.jobs.length === 1 && plan.pool === 'remote') return [plan]
  const rest = plan.jobs.filter(j => !isRemoteCodex(j))
  const own = remote.map(j => ({ ...plan, pool: 'remote', jobs: [j] }))
  return [...(rest.length ? splitRest({ ...plan, jobs: rest }) : []), ...own]
}

/**
 * run-batch node set of a split batch: an attested-remote codex batch runs only on its attested registry nodes,
 * re-checked against the run-time registry (null = none left: kovo-dispatch fails closed). Other batches keep
 * `poolNodes`.
 */
export function codexBatchPoolNodes(jobs, poolNodes, registry) {
  const placement = jobs.length === 1 ? codexPlacementOf(jobs[0]) : null
  if (placement?.kind !== 'remote') return poolNodes
  const names = new Set(placement.nodes)
  const nodes = excludeBrokerNodes(registry()).filter(
    n => names.has(n.name) && n.local !== true && isCodexAttested(n),
  )
  return nodes.length ? nodes : null
}

/** kovo-dispatch placement log line of an attested-remote codex job, else null. */
export function codexPlacementLine(job, requestedPool) {
  const p = codexPlacementOf(job)
  if (p?.kind !== 'remote') return null
  return `[kovo-dispatch] CODEX_ATTESTED_REMOTE job=${job.stream} model=${job.model} requested_pool=${requestedPool} nodes=${p.nodes.join(',')}`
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

/** One codex process under the worker memory cap: whatever its session starts shares the cap. */
function spawnCodex({ cmd, args, cwd, env, input, signal, spawnImpl, sink }) {
  const capped = capInvocation(
    { command: cmd, args, env },
    { role: 'codex', cwd, hostEnv: env, capKills: 'scope' },
  )
  return new Promise(settle => {
    const collector = createCodexEventCollector()
    let done = false
    let stdinError = null
    const finish = (code, exitSignal, spawnError = null) => {
      if (done) return
      done = true
      signal?.removeEventListener('abort', onAbort)
      settle({
        code,
        spawnError,
        memKill: capped.finish({ exitCode: code, signal: exitSignal }),
        stdinError,
        aborted: Boolean(signal?.aborted),
        events: collector.finish(),
      })
    }
    let child
    const onAbort = () => child?.kill('SIGTERM')
    try {
      child = spawnImpl(capped.command, capped.args, {
        cwd,
        env: capped.env,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch (err) {
      finish(null, null, err?.code ?? 'spawn-throw')
      return
    }
    capped.track()
    signal?.addEventListener('abort', onAbort, { once: true })
    if (signal?.aborted) onAbort()
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', c => {
      sink.write(c)
      collector.push(c)
    })
    child.stderr.on('data', c => sink.write(c))
    child.on('error', err => finish(null, null, err?.code ?? 'spawn-error'))
    child.stdin.on('error', err => {
      stdinError = err?.code ?? err?.message ?? 'stdin-error'
    })
    // ChildProcess 'close' does not wait on stdin: settle only once the prompt flushed or failed (EPIPE).
    const stdinSettled = new Promise(res => finished(child.stdin, { readable: false }, () => res()))
    child.on('close', (code, exitSignal) => void stdinSettled.then(() => finish(code, exitSignal)))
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
  return { committed: moved(), error: null, detail: null }
}

/** Terminal codex error of a hardware-key attestation gate (device / operator fix, not a model failure). */
export const CODEX_HARDWARE_KEY_GATE_RE =
  /\bhardware[\s_-]*(?:backed[\s_-]*)?(?:security[\s_-]*)?keys?\b|\battestation\b/i
export const CODEX_HARDWARE_KEY_GATE_REASON = 'codex-turn-failed:hardware_key_gate'

function codexExit(r) {
  if (r.missingCap) return { exitCode: 1, reason: `requires_${r.missingCap}` }
  if (r.aborted) return { exitCode: ABORT_EXIT_CODE, reason: 'aborted' }
  if (r.spawnError) return { exitCode: 1, reason: `codex-spawn-error:${r.spawnError}` }
  // Before the stdin check: a session killed mid-prompt also breaks its pipe, and the cap is the cause.
  if (r.code !== 0 && r.memKill)
    return { exitCode: OOM_EXIT_CODE, reason: `codex-${r.memKill}`, oom: true }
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
  const launcher = resolveWorkerLauncher(resolveCodexBin(env), env)
  const bin = launcher.kind === 'direct' ? launcher.bin : resolveCodexBin(env)
  const logPath = o.logPath ?? resolveWorkerLogPath({ worktree, branch: o.stream ?? null, env })
  const startHead = mode === 'implement' ? headOf(worktree, git) : null
  const sink = createLogSink(logPath)
  let r
  try {
    // Local placement requires the `codex` capability: a missing CLI fails fast (no spawn, no host commit).
    if (launcher.kind === 'unresolved' || !localCodexAvailable(env)) {
      const why =
        launcher.kind === 'unresolved'
          ? launcher.line
          : `${bin}: codex CLI not found on the local node`
      sink.write(`[dispatch-codex] ${why} (requires_${CODEX_CAPABILITY})\n`)
      r = {
        code: null,
        spawnError: null,
        memKill: null,
        stdinError: null,
        aborted: false,
        missingCap: CODEX_CAPABILITY,
        events: parseCodexJsonlOutput(''),
      }
    } else {
      const niceBin = resolveNiceBin(env)
      if (!niceBin)
        sink.write('[dispatch-codex] nice not on PATH (or not Linux): default CPU priority\n')
      r = await spawnCodex({
        ...codexSpawnCommand(bin, argv, niceBin),
        cwd: worktree,
        env: codexLocalEnv(env),
        input: codexPrompt(mode, prompt),
        signal,
        spawnImpl,
        sink,
      })
    }
  } finally {
    sink.close()
  }
  const { exitCode, reason, oom = false } = codexExit(r)
  let committed = false
  let preExitMech = []
  if (exitCode === 0 && mode === 'implement') {
    const subject = `chore(${o.stream ?? basename(worktree)}): codex ${c.model} implement`
    const ck = commitCodexWorktree(worktree, { subject, git, startHead })
    if (ck.error) return { ...result(), exitCode: 1, reason: `codex-commit:${ck.error}` }
    committed = ck.committed
  }
  // Same pre-exit mechanical pass as dispatch-worker: after the host commit, before pull-back / teardown.
  if (exitCode === 0 && startHead && isKovoWorktree(worktree))
    preExitMech = preExitMechanicalLines(worktree, startHead, deliverablePinnedPaths(prompt))
  return result()
  function result() {
    const { text, usage, warnings, threadId, error } = r.events
    const ex = { text, usage, warnings, threadId, error, stdinError: r.stdinError }
    return {
      exitCode,
      reason,
      oom,
      ...ex,
      committed,
      preExitMech,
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
  const done = [
    `${CODEX_DONE_PREFIX} status=${status} exit=${res.exitCode} backend=${CODEX_BACKEND} mode=${mode}`,
    `model=${res.model} tier=${res.serviceTier ?? 'default'} effort=${res.reasoningEffort ?? '-'} daybreak=${res.daybreak ? 1 : 0}`,
    `tokens_in=${u.input_tokens ?? '-'} tokens_cached=${u.cached_input_tokens ?? '-'} tokens_out=${u.output_tokens ?? '-'}`,
    ...(mode === 'implement' ? [`committed=${res.committed ? 1 : 0}`] : []),
    ...(res.reason ? [`reason=${res.reason}`] : []),
    `log=${res.logPath ?? '-'}`,
  ].join(' ')
  // PRE_EXIT_MECH_FIX telemetry (implement + host commit only; injected test results may omit it).
  return [done, ...(res.preExitMech ?? []).map(l => `[dispatch-codex] ${l}`)].join('\n')
}
