/**
 * dispatch-worker invocations: the env, argv and prompt a worker child (claude or opencode) starts with, and the
 * `--dry-run` plan built from them, for `scripts/dispatch-worker.mjs` (which re-exports the public names).
 *
 * Worker velocity (VELOCITY: c): every worker child gets `KOVO_FAST_TEST_JOBS=4` (override:
 * `KOVO_DISPATCH_FAST_TEST_JOBS`) so worker-side test runs never starve the main merge gate, and implement-mode prompts
 * dispatched into a Kovo checkout are prefixed with a Worker Velocity & Headroom preamble (incremental tsc, no full
 * `worker-gate.sh`, subagent and validation discipline). Disable with `--no-preamble`.
 */
import { existsSync } from 'node:fs'
import { WORKER_GUARD_ENV } from './claude-hooks.mts'
import { ATTACHMENTS_DIR_ENV } from './dispatch-attachments.mts'
import { CYBER_SHADOWING_ENV } from './dispatch-cyber-env.mts'
import { resolveGateBaseEnv } from './dispatch-gate-base.mts'
import { HEADLESS_CLAUDE_ARGS, HEADLESS_CLAUDE_ENV } from './dispatch-headless-claude.mts'
import {
  OPS_MODE,
  OPS_OPENCODE_DIRECTIVE,
  OPS_TOOLS,
  opsClaudeModeArgs,
} from './dispatch-ops-mode.mjs'
import { classifyDispatchOutcome } from './dispatch-outcome.mts'
import { formatPreExitChecklist } from './dispatch-preflight.mts'
import {
  buildVelocityPreamble,
  CLAUDE_EFFORT_LEVELS,
  isKovoWorktree,
  WORKER_FAST_TEST_JOBS,
} from './dispatch-velocity-preamble.mts'
import {
  autoFallbackApplicability,
  buildHandoffRecord,
  gitOut,
  resolveHandoffPath,
} from './dispatch-worker-handoff.mts'
import {
  assertChoice,
  CLEAN_FALLBACK_STATUS,
  type DispatchOptions,
  type Env,
  MODES,
  OPENCODE_FORMAT_ARGS,
  OPENCODE_MODEL,
  PROMPT_CACHE_TTL_ENV,
  READ_ONLY_MODES,
  RESEARCH_TOOLS,
  REVIEW_TOOLS,
  SECURITY_ADJACENT_REASON,
} from './dispatch-worker-options.mts'
import { NODE_RUNTIME_MISMATCH, resolveWorkerNodeBin, workerPath } from './node-runtime-pin.mts'
import { withoutBusOverrides } from './session-bus-env.mts'
import { claudeInboxHookArgs } from './worker-inbox-hook.mts'
import { buildScopeArgs, type MemCap } from './worker-memcap.mjs'
import { HANDOFF_EXIT_CODE } from './worker-registry.mjs'

type WorkerEnv = { KOVO_FAST_TEST_JOBS: string; PATH: string } & Record<string, string>
type GateEnv = ReturnType<typeof resolveGateBaseEnv>

/** What starts one worker child. */
export interface WorkerInvocation {
  command: string
  args: string[]
  env: Record<string, string | undefined>
  envOverrides: Record<string, string>
  workerEnv: WorkerEnv
  gateEnv: GateEnv
  cwd: string
  stdin?: string
}

/** Prefix for the OpenCode fallback prompt of a read-only research dispatch. */
export const RESEARCH_OPENCODE_DIRECTIVE =
  'READ-ONLY RESEARCH TASK: do not create, modify, delete, stage, or commit any file and do not run ' +
  'state-changing commands; report findings as text only.\n\n'

/** Env vars always injected into the Claude Code child (never overridable). */
export const CLAUDE_KILL_SWITCH_ENV: Readonly<Record<string, string>> = Object.freeze({
  CLAUDE_CODE_NO_MODEL_FALLBACK: '1',
  CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK: '1',
  CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK: '1',
  ...HEADLESS_CLAUDE_ENV,
})

/**
 * Env forced into every worker child (claude + opencode). The coordinator's own
 * `KOVO_FAST_TEST_JOBS` (sized for the merge gate) is deliberately NOT inherited;
 * `KOVO_DISPATCH_FAST_TEST_JOBS` (positive integer) overrides the worker cap.
 * PATH starts with the `mise.toml`-pinned Node bin dir (`resolveWorkerNodeBin`), so a worker's ad-hoc
 * `node --test` runs the gate's runtime; a host without it throws NODE_RUNTIME_MISMATCH (runDispatchOnce
 * refuses the worker before any build), never a silent system-node fallback. The CLI itself starts through
 * `resolveWorkerLauncher`: a mise wrapper or shim would rebuild this PATH before it execs the real binary.
 * No session bus: a browser the worker starts stays in the worker's scope (session-bus-env.mts).
 */
export function resolveWorkerEnv(
  baseEnv: Env = process.env,
  runtime: { version: string; execPath: string } = process,
): WorkerEnv {
  const raw = baseEnv?.KOVO_DISPATCH_FAST_TEST_JOBS
  const jobs =
    typeof raw === 'string' && /^[1-9]\d{0,2}$/.test(raw.trim())
      ? raw.trim()
      : WORKER_FAST_TEST_JOBS
  const node = resolveWorkerNodeBin(baseEnv, runtime)
  if (node.kind === 'missing')
    throw Object.assign(new Error(node.line), { code: NODE_RUNTIME_MISMATCH })
  return {
    KOVO_FAST_TEST_JOBS: jobs,
    PATH: workerPath(node.binDir, baseEnv ?? {}),
    ...withoutBusOverrides(baseEnv ?? {}),
  }
}

/** Explicit Claude reasoning effort per mode (`--effort` overrides); never inherit a host default. */
export const CLAUDE_EFFORT_BY_MODE: Readonly<Record<string, string>> = Object.freeze({
  implement: 'medium',
  review: 'medium',
  research: 'medium',
  [OPS_MODE]: 'medium',
})

/** True when the mode's Claude worker loads hooks (research / read-only modes run `--safe-mode`, which loads none). */
export function claudeWorkerLoadsHooks(mode: string): boolean {
  return mode === OPS_MODE || !(mode === 'research' || READ_ONLY_MODES.includes(mode))
}

/**
 * Build the `claude -p` invocation. The prompt is written to stdin. `--strict-mcp-config` (no `--mcp-config`)
 * keeps unversioned host MCP servers out of every worker; `--model opus` stays the alias kovo-dispatch rewrites.
 */
export function buildClaudeInvocation({
  mode = 'implement',
  worktree,
  prompt,
  baseEnv = process.env,
  claudeBin = 'claude',
  gateEnv = resolveGateBaseEnv(worktree, baseEnv, gitOut),
  effort = CLAUDE_EFFORT_BY_MODE[mode],
  claudeModel = 'opus',
  authEnv = null,
  promptCacheTtl = 'auto',
}: {
  mode?: string
  worktree: string
  prompt: string
  baseEnv?: Env
  claudeBin?: string
  gateEnv?: GateEnv
  effort?: string | undefined
  claudeModel?: string
  authEnv?: Readonly<Record<string, string>> | null
  promptCacheTtl?: string
}): WorkerInvocation {
  assertChoice('--mode', mode, MODES)
  assertChoice('--effort', effort, CLAUDE_EFFORT_LEVELS)
  // The shipped attachments lie outside the worktree, where a `--safe-mode` worker is refused every read.
  const attachments = baseEnv[ATTACHMENTS_DIR_ENV]?.trim()
  const safeMode = ['--safe-mode', ...(attachments ? ['--add-dir', attachments] : [])]
  const modeArgs =
    mode === OPS_MODE
      ? opsClaudeModeArgs()
      : mode === 'research'
        ? [...safeMode, '--tools', RESEARCH_TOOLS]
        : READ_ONLY_MODES.includes(mode)
          ? [...safeMode, '--tools', REVIEW_TOOLS]
          : ['--permission-mode', 'bypassPermissions']
  const args = [
    '-p',
    ...modeArgs,
    '--strict-mcp-config',
    '--no-session-persistence',
    '--model',
    claudeModel,
    '--effort',
    effort,
  ]
  args.push(...HEADLESS_CLAUDE_ARGS)
  // WORKER-STEER-3: per-session operator-inbox hooks (worker-inbox-hook.mts); `--safe-mode` loads no hooks at all.
  if (claudeWorkerLoadsHooks(mode)) args.push(...claudeInboxHookArgs(worktree))
  args.push('--output-format', 'stream-json', '--verbose')
  assertChoice('--prompt-cache-ttl', promptCacheTtl, Object.keys(PROMPT_CACHE_TTL_ENV))
  const envOverrides = { ...CLAUDE_KILL_SWITCH_ENV, ...PROMPT_CACHE_TTL_ENV[promptCacheTtl] }
  const workerEnv = resolveWorkerEnv(baseEnv)
  // Arms the tracked PreToolUse worker guard even outside a linked worktree (`--mode ops` Bash in the main checkout).
  const env: Record<string, string | undefined> = {
    ...baseEnv,
    ...workerEnv,
    ...gateEnv,
    [WORKER_GUARD_ENV]: '1',
    ...envOverrides,
  }
  // cyber-tier custody: the proxy credentials ride this child env only (never envOverrides, which plans print).
  if (authEnv) for (const k of CYBER_SHADOWING_ENV) delete env[k]
  Object.assign(env, authEnv)
  return {
    command: claudeBin,
    args,
    env,
    envOverrides,
    workerEnv,
    gateEnv,
    cwd: worktree,
    stdin: prompt,
  }
}

/**
 * Build the tertiary OpenCode invocation on the exact same worktree. OpenCode has no
 * read-only tool flag, so `--mode research` prefixes the prompt with a read-only directive.
 */
export function buildOpencodeInvocation({
  worktree,
  prompt,
  mode = 'implement',
  baseEnv = process.env,
  opencodeBin = 'opencode',
  gateEnv = resolveGateBaseEnv(worktree, baseEnv, gitOut),
}: {
  worktree: string
  prompt: string
  mode?: string
  baseEnv?: Env
  opencodeBin?: string
  gateEnv?: GateEnv
}): WorkerInvocation {
  const workerEnv = resolveWorkerEnv(baseEnv)
  const directive =
    mode === 'research'
      ? RESEARCH_OPENCODE_DIRECTIVE
      : mode === OPS_MODE
        ? OPS_OPENCODE_DIRECTIVE
        : ''
  const text = `${directive}${prompt}`
  return {
    command: opencodeBin,
    args: ['run', ...OPENCODE_FORMAT_ARGS, '-m', OPENCODE_MODEL, '--auto', '--archived', text],
    env: { ...baseEnv, ...workerEnv, ...gateEnv },
    envOverrides: {},
    workerEnv,
    gateEnv,
    cwd: worktree,
  }
}

/**
 * The prompt actually sent to the worker: preamble + task for implement-mode
 * dispatches into a Kovo checkout; the raw task otherwise. Handoff records keep
 * hashing the ORIGINAL task prompt.
 */
export function prepareWorkerPrompt(
  prompt: string,
  opts: Pick<DispatchOptions, 'preamble' | 'mode'>,
  {
    worktree,
    exists = existsSync,
    readFile,
    baseEnv = process.env,
  }: {
    worktree: string
    exists?: (path: string) => boolean
    readFile?: (path: string) => string
    baseEnv?: Env
  },
): { prompt: string; preamble: string | null } {
  if (opts.preamble === false || opts.mode !== 'implement' || !isKovoWorktree(worktree, exists)) {
    return { prompt, preamble: null }
  }
  const { text } = buildVelocityPreamble({
    worktree,
    ...(readFile ? { readFile } : {}),
    workerEnv: resolveWorkerEnv(baseEnv),
  })
  const preamble = `${text}${formatPreExitChecklist()}\n---\n` // pre-exit unwired checklist
  return { prompt: `${preamble}${prompt}`, preamble }
}

/**
 * buildClaudeInvocation model + auth fields for `opts`. Plain opus passes the full expected model id, never the `opus`
 * alias: a CLI update re-points the alias at a newer model and every job then stops on model-mismatch:init.
 */
export const claudeTarget = (
  opts: Pick<DispatchOptions, 'promptCacheTtl' | 'cyber' | 'expectedModel'>,
): { promptCacheTtl: string; claudeModel: string; authEnv?: Readonly<Record<string, string>> } => ({
  promptCacheTtl: opts.promptCacheTtl,
  ...(opts.cyber
    ? { claudeModel: opts.cyber.model, authEnv: opts.cyber.authEnv }
    : { claudeModel: opts.expectedModel }),
})

/** The plan fields every action shares. */
type PlanCommon = Record<string, unknown> & { gateEnv: GateEnv; effort: string }

/** Build the structured `--dry-run` plan (pure). */
export function buildPlan(
  opts: DispatchOptions,
  {
    worktree,
    prompt,
    workerPrompt = prompt,
    velocity = null,
    claudeBin = 'claude',
    opencodeBin = 'opencode',
    baseEnv = process.env,
    memCap = null,
    opencodeAvailable = null,
  }: {
    worktree: string
    prompt: string
    workerPrompt?: string
    velocity?: { readonly preamble: string | null } | null
    claudeBin?: string
    opencodeBin?: string
    baseEnv?: Env
    memCap?: MemCap | null
    opencodeAvailable?: boolean | null
  },
): Record<string, unknown> {
  const auto = autoFallbackApplicability(opts)
  const common: PlanCommon = {
    tier: opts.tier,
    mode: opts.mode,
    worktree,
    readOnly: READ_ONLY_MODES.includes(opts.mode),
    ...(opts.mode === OPS_MODE ? { tools: OPS_TOOLS, worktreeCreated: false } : {}),
    handoffPath: resolveHandoffPath({ mode: opts.mode, worktree, env: baseEnv }),
    expectedModel: opts.expectedModel,
    fallback: opts.fallback,
    autoFallback: {
      ...auto,
      sticky: false,
      ...(auto.mode === 'opencode'
        ? {
            command: opencodeBin,
            binAvailable: opencodeAvailable,
            args: [
              'run',
              ...OPENCODE_FORMAT_ARGS,
              '-m',
              OPENCODE_MODEL,
              '--auto',
              '--archived',
              '<handoff note + prompt>',
            ],
            onClean: { exitCode: 0, status: CLEAN_FALLBACK_STATUS },
            onFailure: { exitCode: HANDOFF_EXIT_CODE, status: 'handoff' },
          }
        : {}),
    },
    workerEnv: resolveWorkerEnv(baseEnv),
    effort: opts.effort ?? CLAUDE_EFFORT_BY_MODE[opts.mode],
    gateEnv: resolveGateBaseEnv(worktree, baseEnv, gitOut), // dispatch base env (remote job $BASE_SHA) wins
    velocity: velocity
      ? { preambleChars: velocity.preamble ? velocity.preamble.length : 0 }
      : { preambleChars: 0 },
  }
  const { gateEnv } = common
  const opencode = buildOpencodeInvocation({
    worktree,
    prompt: workerPrompt,
    mode: opts.mode,
    baseEnv,
    opencodeBin,
    gateEnv,
  })
  const claudeArgs = {
    mode: opts.mode,
    worktree,
    prompt: workerPrompt,
    baseEnv,
    claudeBin,
    gateEnv,
    effort: common.effort,
    ...claudeTarget(opts),
  }
  const claudeInv = opts.tier === 'security-adjacent' ? null : buildClaudeInvocation(claudeArgs)
  common.memCap = buildMemCapPlan(memCap, claudeInv ?? opencode, claudeInv ? null : 'opencode')
  const handoffBase = {
    tier: opts.tier,
    worktree,
    mode: opts.mode,
    expectedModel: opts.expectedModel,
    fallback: opts.fallback,
    prompt,
    promptFile: opts.promptFile,
  }
  if (claudeInv === null) {
    const outcome = classifyDispatchOutcome({ preRouted: true })
    const handoffPreview = buildHandoffRecord({
      ...handoffBase,
      reason: SECURITY_ADJACENT_REASON,
      outcome,
    })
    if (opts.fallback === 'opencode') {
      return {
        ...common,
        action: 'handoff+opencode',
        command: opencode.command,
        args: opencode.args,
        envOverrides: {},
        handoffPreview,
        exitCode: 'opencode',
      }
    }
    return {
      ...common,
      action: 'handoff',
      command: null,
      args: [],
      envOverrides: {},
      handoffPreview,
      exitCode: HANDOFF_EXIT_CODE,
    }
  }
  const claude = claudeInv
  return {
    ...common,
    action: 'spawn-claude',
    command: claude.command,
    args: claude.args,
    envOverrides: claude.envOverrides,
    promptVia: 'stdin',
    promptChars: workerPrompt.length,
    handoffPreview: buildHandoffRecord({ ...handoffBase, reason: '<violation reason>' }),
    onViolation:
      opts.fallback === 'opencode'
        ? { action: 'handoff+opencode', command: opencode.command, args: opencode.args }
        : { action: 'handoff', exitCode: HANDOFF_EXIT_CODE },
  }
}

/** `plan.memCap`: the exact `systemd-run` wrapper argv for the first worker child (or why it is uncapped). */
export function buildMemCapPlan(
  memCap: MemCap | null | undefined,
  inv: Pick<WorkerInvocation, 'command' | 'args'>,
  role: string | null = null,
): Record<string, unknown> {
  if (!memCap) return { enabled: false, reason: 'not-resolved' }
  const { config } = memCap
  const base = {
    memMax: config.memMax,
    memMaxBytes: config.memMaxBytes,
    source: config.source,
    memTier: config.memTier,
    slice: config.slice,
    sliceMax: config.sliceMax,
  }
  if (!memCap.enabled) return { enabled: false, reason: memCap.reason, ...base }
  const unit = memCap.unitFor(role ?? undefined)
  return {
    enabled: true,
    ...base,
    unit,
    sliceNeedsSet: Boolean(memCap.probe?.sliceNeedsSet),
    command: 'systemd-run',
    args: buildScopeArgs({ unit, config, command: inv.command, args: inv.args }),
  }
}
