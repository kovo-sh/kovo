/**
 * AgY (Gemini) CLI sub-agent backend for the kovo-dispatch CLI, mirroring scripts/lib/dispatch-codex.mjs so
 * Claude-hosted rooms reach Gemini through the ONE dispatch path (worktree, brief lint, gate, merge train).
 *
 *  - `--model neon` (id `gemini-4-neon`, effort `high`), `--model neon-xhigh` (`gemini-4-neon`, effort `xhigh`),
 *    `--model neon-medium` / `--model neon-low` (`gemini-4-neon`, effort `medium` / `low`),
 *    `--model carbon` (`gemini-4-carbon`, effort `high`); any other `gemini-<ver>-<name>` id passes through (`high`).
 *  - argv: `agy --model <id> --effort <e> [--mode auto --dangerously-skip-permissions | --settings <json>]
 *    --disable-slash-commands --output-format json --print-timeout <n>s --print=<prompt>`. agy's `-p`/`--print`
 *    TAKES the prompt as its value (`agy -p --model x` exits 2: "-p took "--model" as its prompt"), so every flag
 *    precedes it and the prompt is attached with `=` as the LAST element (a prompt starting with `-` stays a value).
 *    An over-long prompt fails closed at spawn (`agy-spawn-error:E2BIG`); dry-run plans show `--print=<prompt>`.
 *    `--print-timeout` is the job's remaining deadline (`KOVO_JOB_DEADLINE_EPOCH_SEC`), else the dispatcher's
 *    MAX_JOB_TIMEOUT_SEC ceiling, so agy never undercuts the host job timeout that actually governs the run.
 *  - `--mode research`: agy's default mode + session-scoped read-only `--settings` permissions (buildAgyArgv);
 *    `--mode ops` / `--mode implement` / `--mode review`: `--mode auto --dangerously-skip-permissions` (an R3-05 reviewer writes + commits its own FP pin; GEMINI-QUOTA-SPILLOVER b).
 *    The kernel review chain runs it through the `review` CLI below (`node scripts/lib/dispatch-agy.mts review`).
 *  - GEMINI LADDER GUARDRAIL (geminiDispatchRefusal): `--mode implement` is GEMINI_LADDER_SKIP_REFUSED unless (a) it is
 *    an agent-docs-only Neon stream (`--allow-gemini-implement` / DAG `"allowGeminiImplement": true` AND a DAG lease
 *    strictly within AGENTS.md / CLAUDE.md / .agents/**), or (b) the stream worktree holds a valid exit-42
 *    `.kovo-handoff.json` whose `codexAttempts` record FAILED sol-fast (Tier 2) + sol-6 (Tier 3) runs (written by the
 *    kovo-dispatch-escalation.mts ladder walk). `--mode research` / `--mode ops` need `--allow-gemini-research` /
 *    `--allow-gemini-ops` (DAG `"allowGeminiResearch"` / `"allowGeminiOps"`): GEMINI_RESEARCH_OPT_IN_REQUIRED /
 *    GEMINI_OPS_OPT_IN_REQUIRED otherwise (routine research / ops stay on opus / fable / sol; council seats opt in).
 *  - AGY-MULTI-NODE: unlike CODEX-LOCAL-ONLY, an agy job may run on a remote pool node with agy installed + signed in
 *    (scripts/lib/agy-node-registry.mts: session pin > GEMINI-SPEND spare quota per account > local fallback). The
 *    Gemini guardrail runs before placement, identically for every node. Local agy jobs split off a mixed
 *    `--pool remote` plan into a sibling local batch; each remote agy job runs as its own node-restricted batch.
 * Implement runs commit the worktree diff on the host after a clean exit (the same checkpoint as codex); a Neon
 * agent-docs author's checkpoint carries `Agent-docs-author: gemini-4-neon` (agent-docs authorship attestation).
 */

import { spawn as nodeSpawn } from 'node:child_process'
import type { ChildProcessByStdio, SpawnOptions } from 'node:child_process'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { homedir } from 'node:os'
import { basename, join } from 'node:path'
import type { Readable } from 'node:stream'
import { isAgentDocPath, isAgentDocsAuthorModel } from './agent-docs-dispatch.mts'
import {
  AGY_LOCAL_ONLY_REASON,
  agyPlacementLine as agyPlacementLineOf,
} from './agy-node-registry.mts'
import { agyPlacementOf, placeAgyJob } from './agy-node-registry.mts'
import { withAgyLocalLease } from './agy-local-lease.mts'
import type { AgyLocalLeasePort } from './agy-local-lease.mts'
import type { AgyNodeStore, AgyPlacement } from './agy-node-registry.mts'
import { parseHandoffRecord } from './dispatch-outcome.mts'
import { withoutJobEnv } from './dispatch-job-env.mts'
import { withoutBusOverrides } from './session-bus-env.mts'
import { withAgyInboxHooks } from './worker-inbox-hook.mts'
import { DEADLINE_ENV } from './dispatch-safeguards.mts'

type Env = Record<string, string | undefined>
type GitResult = { code: number; stdout: string; stderr?: string }
type Git = (cwd: string, args: string[]) => GitResult
type LogSink = { path: string | null; write(chunk: string): unknown; close(): void }
type PlanJob = { backend?: string; [k: string]: unknown }
type Plan = { pool: string; jobs: PlanJob[]; [k: string]: unknown }
type AgyChild = ChildProcessByStdio<null, Readable, Readable>
type SpawnImpl = (bin: string, argv: string[], opts: SpawnOptions) => AgyChild
type CodexLib = {
  CODEX_BACKEND: string
  isCodexModel(model: unknown): boolean
  codexLocalPin(model: unknown): string | null
  codexModeError(mode: string): string | null
  codexPrompt(mode: string, prompt: string): string
  commitCodexWorktree(
    wt: string,
    o: { subject: string; git: Git; startHead: string | null },
  ): { committed: boolean; error: string | null; detail: string | null }
}
type WorkerLib = {
  HANDOFF_FILENAME: string
  createLogSink(path: string): LogSink
  resolveWorkerLogPath(o: { worktree: string; branch: string | null; env: Env }): string
}
type ResultsLib = { ABORT_EXIT_CODE: number; defaultGit: Git }
type OpsLib = { OPS_MODE: string }
type RescueLib = {
  AGENT_DOCS_AUTHOR_TRAILER: string
  checkpointCommitMessage(subject: string, authorsAgentDocs: boolean): string
}
type RunBatchLib = { MAX_JOB_TIMEOUT_SEC: number }

// The .mjs siblings ship no typings (tsconfig has no allowJs): load them through typed dynamic imports. Keep the
// namespaces and dereference members only at call time: kovo-dispatch-dag.mjs imports this module from inside an
// import cycle with kovo-dispatch-results.mjs, whose bindings are still in TDZ while this module evaluates.
const lib = (rel: string) => import(new URL(rel, import.meta.url).href)
const codex = (await lib('./dispatch-codex.mjs')) as CodexLib
const worker = (await lib('../dispatch-worker.mjs')) as WorkerLib
const results = (await lib('./kovo-dispatch-results.mjs')) as ResultsLib
const ops = (await lib('./dispatch-ops-mode.mjs')) as OpsLib
const rescue = (await lib('./kovo-dispatch-timeout-rescue.mjs')) as RescueLib
/** Shared host checkpoint trailer (kovo-dispatch-timeout-rescue.mjs owns it; re-exported for callers/tests). */
export const AGENT_DOCS_AUTHOR_TRAILER: string = rescue.AGENT_DOCS_AUTHOR_TRAILER
const runBatch = (await lib('../run-batch.mjs')) as RunBatchLib

export const AGY_BACKEND = 'agy'
export const AGY_DONE_PREFIX = '[dispatch-agy] DONE'
export const AGY_BIN_ENV = 'KOVO_DISPATCH_AGY_BIN'
export const AGY_MISE_SHIM_REL = '.local/share/mise/shims/agy'
export const AGY_DEFAULT_EFFORT = 'high'
export const GEMINI_IMPLEMENT_FLAG = '--allow-gemini-implement'
export const GEMINI_RESEARCH_FLAG = '--allow-gemini-research'
export const GEMINI_OPS_FLAG = '--allow-gemini-ops'
/** CLI opt-in flag -> the job / DAG key it sets on every agy job of the dispatch. */
export const GEMINI_OPT_IN_KEYS = Object.freeze({
  [GEMINI_IMPLEMENT_FLAG]: 'allowGeminiImplement',
  [GEMINI_RESEARCH_FLAG]: 'allowGeminiResearch',
  [GEMINI_OPS_FLAG]: 'allowGeminiOps',
} as const)
export const GEMINI_LADDER_SKIP_REFUSED = 'GEMINI_LADDER_SKIP_REFUSED'
export const GEMINI_RESEARCH_OPT_IN_REQUIRED = 'GEMINI_RESEARCH_OPT_IN_REQUIRED'
export const GEMINI_OPS_OPT_IN_REQUIRED = 'GEMINI_OPS_OPT_IN_REQUIRED'
/** Routing-ladder Codex rungs (Tier 2, Tier 3) that must have run and failed before Gemini may implement. */
export const GEMINI_PREREQ_CODEX_RUNGS = Object.freeze(['sol-fast', 'sol-6'] as const)
/** `.kovo-handoff.json` field the escalation walker appends one CodexAttempt to per failed Codex rung. */
export const CODEX_ATTEMPTS_KEY = 'codexAttempts'
/** Stand-in for the brief in plan / result argv (the real prompt only ever reaches the spawned process). */
export const AGY_PROMPT_PLACEHOLDER = '<prompt>'

type AgyEntry = Readonly<{ model: string; effort: string }>
const entry = (model: string, effort: string): AgyEntry => Object.freeze({ model, effort })
const NEON = entry('gemini-4-neon', AGY_DEFAULT_EFFORT)
const NEON_XHIGH = entry('gemini-4-neon', 'xhigh')
const NEON_MEDIUM = entry('gemini-4-neon', 'medium')
const NEON_LOW = entry('gemini-4-neon', 'low')
const CARBON = entry('gemini-4-carbon', AGY_DEFAULT_EFFORT)

/** Alias / exact id -> { model, effort }. */
export const AGY_MODELS: Readonly<Record<string, AgyEntry>> = Object.freeze({
  neon: NEON,
  'neon-xhigh': NEON_XHIGH,
  'neon-medium': NEON_MEDIUM,
  'neon-low': NEON_LOW,
  carbon: CARBON,
  'gemini-4-neon': NEON,
  'gemini-4-carbon': CARBON,
})
export const AGY_MODEL_ALIASES = Object.freeze(Object.keys(AGY_MODELS))
const AGY_PASSTHROUGH_RE = /^gemini-\d+(?:\.\d+)?(?:-[a-z0-9]+)+$/

/** agy's default permission mode: no `--mode` flag, so headless agy auto-denies every non-allow-listed tool. */
const AGY_DEFAULT_MODE = 'default'

/** agy mode per dispatch mode (research: default mode + read-only `--settings`; the rest run unattended). */
export function agyModeFor(mode: string): string | null {
  if (mode === 'research') return AGY_DEFAULT_MODE
  return mode === 'implement' || mode === 'review' || mode === ops.OPS_MODE ? 'auto' : null
}

export function isAgyModel(model: unknown): model is string {
  return (
    typeof model === 'string' &&
    (Object.hasOwn(AGY_MODELS, model) || AGY_PASSTHROUGH_RE.test(model))
  )
}

/** Resolve an agy alias / id; null for non-agy models. */
export function resolveAgyModel(model: unknown): AgyEntry | null {
  if (!isAgyModel(model)) return null
  return Object.hasOwn(AGY_MODELS, model) ? AGY_MODELS[model] : entry(model, AGY_DEFAULT_EFFORT)
}

export function agyModeError(mode: string): string | null {
  return agyModeFor(mode) ? null : `invalid --mode ${JSON.stringify(mode)}`
}

// ---------------------------------------------------------------------------------------------
// Local-CLI backends (codex + agy): the kovo-dispatch seams that treat every non-Claude CLI alike.
// ---------------------------------------------------------------------------------------------

export const LOCAL_CLI_BACKENDS = Object.freeze([codex.CODEX_BACKEND, AGY_BACKEND])
export { AGY_LOCAL_ONLY_REASON }

/** True for a codex or agy model (no Claude quota, no Claude effort, no Claude brief classifier, local only). */
export function isLocalCliModel(model: unknown): boolean {
  return codex.isCodexModel(model) || isAgyModel(model)
}

export type LocalCliPlacement = Readonly<{
  pool: 'local' | 'remote'
  pin: string | null
  agy: AgyPlacement | null
}>

/**
 * kovo-dispatch placement of a codex / agy job, null for Claude models. Codex: CODEX-LOCAL-ONLY (any --pool). agy:
 * agy-node-registry placeAgyJob; `localPin` is the job's state pin (ops mode, dirty resume...), read lazily. Store /
 * pin failures (AGY_PINNED_NODE_UNAVAILABLE, a corrupt registry) surface as `ErrorClass`.
 */
export function localCliPlacement<E extends Error>(
  job: { stream: string; model: string },
  o: {
    pool: string
    /** `--agy-move-session`: re-place a pinned session (explicit, logged with moved_from). */
    moveSession: boolean
    localPin: () => string | null
    store: AgyNodeStore | null
    ErrorClass: new (m: string) => E
  },
): LocalCliPlacement | null {
  const codexPin = codex.codexLocalPin(job.model)
  if (codexPin) return { pool: 'local', pin: codexPin, agy: null }
  if (!isAgyModel(job.model)) return null
  let agy: AgyPlacement
  try {
    agy = placeAgyJob({
      key: job.stream,
      pool: o.pool,
      localPin: o.pool === 'local' ? null : o.localPin(),
      store: o.store,
      moveSession: o.moveSession,
      ErrorClass: o.ErrorClass,
    })
  } catch (err) {
    if (err instanceof o.ErrorClass) throw err
    throw new o.ErrorClass(`${job.stream}: agy placement failed: ${(err as Error).message}`)
  }
  return agy.kind === 'remote'
    ? { pool: 'remote', pin: null, agy }
    : { pool: 'local', pin: agy.reason, agy }
}

/** Usage-error text when `mode` cannot run on the model's CLI backend, else null (Claude models: null). */
export function localCliModeError(model: unknown, mode: string): string | null {
  if (codex.isCodexModel(model)) return codex.codexModeError(mode)
  return isAgyModel(model) ? agyModeError(mode) : null
}

const isRemoteAgy = (j: PlanJob) => agyPlacementOf(j)?.kind === 'remote'

/**
 * run-batch applies ONE pool mode (and one node set) per batch: a `--pool remote` plan mixing local-CLI (codex /
 * local agy) and Claude jobs splits into a sibling `local` plan for the CLI jobs (the Claude jobs keep their remote
 * placement), and every remote agy job becomes its own `remote` batch (restricted to its node at job start).
 * Idempotent: a part re-split returns itself.
 */
export function splitLocalCliPlan(plan: Plan): Plan[] {
  const agyRemote = plan.jobs.filter(isRemoteAgy)
  if (agyRemote.length === plan.jobs.length && agyRemote.length === 1 && plan.pool === 'remote')
    return [plan]
  const rest = plan.jobs.filter(j => !isRemoteAgy(j))
  const isLocal = (j: PlanJob) => LOCAL_CLI_BACKENDS.includes(String(j.backend))
  const local = rest.filter(isLocal)
  const own = agyRemote.map(j => ({ ...plan, pool: 'remote', jobs: [j] }))
  const base = agyRemote.length ? { ...plan, jobs: rest } : plan
  const parts =
    plan.pool !== 'remote' || local.length === 0 || local.length === rest.length
      ? [base]
      : [
          { ...plan, pool: 'local', jobs: local },
          { ...plan, jobs: rest.filter(j => !isLocal(j)) },
        ]
  return [...(rest.length ? parts : []), ...own]
}

/** kovo-dispatch placement log line of a local-CLI plan job, or null when there is nothing to report. */
export function localCliPlacementLine(
  job: { stream: string; model: string; backend?: string },
  requestedPool: string,
): string | null {
  const agy = agyPlacementOf(job)
  if (agy?.kind === 'remote' || (agy && agy.movedFrom))
    return agyPlacementLineOf(job, requestedPool)
  if (requestedPool === 'local' || !LOCAL_CLI_BACKENDS.includes(String(job.backend))) return null
  if (agy) return agyPlacementLineOf(job, requestedPool)
  return `[kovo-dispatch] ${String(job.backend).toUpperCase()}_LOCAL_ONLY job=${job.stream} model=${job.model} requested_pool=${requestedPool} node=local`
}

type GeminiOptInKey = (typeof GEMINI_OPT_IN_KEYS)[keyof typeof GEMINI_OPT_IN_KEYS]
type GeminiJob = { stream: string; mode: string; model: string } & {
  [K in GeminiOptInKey]?: boolean
}
export type CodexAttempt = Readonly<{ model: string; exit: number; reason: string; ts: string }>

/** The defined Gemini opt-in keys of a raw job / DAG entry (normalizeJob passthrough). */
export function pickGeminiOptIns(
  raw: Record<string, unknown>,
): Partial<Record<GeminiOptInKey, unknown>> {
  return Object.fromEntries(
    Object.values(GEMINI_OPT_IN_KEYS)
      .filter(k => raw[k] !== undefined)
      .map(k => [k, raw[k]]),
  )
}

/** Each CLI opt-in flag set on `opts` rides every agy job (the DAG repair redispatch reads it back from the job). */
export function applyGeminiOptIns(opts: Record<string, unknown> & { jobs: GeminiJob[] }): void {
  for (const key of Object.values(GEMINI_OPT_IN_KEYS))
    for (const j of opts[key] === true ? opts.jobs : []) if (isAgyModel(j.model)) j[key] = true
}

/** A Gemini model allowed to author agent docs (agent-docs-dispatch.mts NEON_AUTHORS), by alias or id. */
export function isGeminiAgentDocsAuthor(model: string): boolean {
  return isAgentDocsAuthorModel(resolveAgyModel(model)?.model ?? '')
}

/** Host checkpoint commit message of an agy implement run: Neon agent-docs authors carry the attestation trailer. */
export function agyCheckpointMessage(model: string, stream: string): string {
  const a = resolveAgyModel(model)
  if (!a) throw new Error(`not an agy model: ${JSON.stringify(model)}`)
  const subject = `chore(${stream}): agy ${a.model} implement`
  return rescue.checkpointCommitMessage(subject, isGeminiAgentDocsAuthor(model))
}

/** Well-formed `codexAttempts` entries of a handoff record (malformed entries are dropped, never trusted). */
export function parseCodexAttempts(value: unknown): CodexAttempt[] {
  if (!Array.isArray(value)) return []
  return value.filter(
    (a): a is CodexAttempt =>
      Boolean(a) &&
      typeof a.model === 'string' &&
      Number.isInteger(a.exit) &&
      typeof a.reason === 'string' &&
      typeof a.ts === 'string',
  )
}

/** Exit-42 handoff in `worktree` whose codexAttempts show every GEMINI_PREREQ_CODEX_RUNGS rung ran and failed. */
export function codexLadderProof(worktree: string): { ok: true } | { ok: false; why: string } {
  const path = join(worktree, worker.HANDOFF_FILENAME)
  const handoff = parseHandoffRecord(existsSync(path) ? readFileSync(path, 'utf8') : null)
  if (!handoff.ok) return { ok: false, why: handoff.why }
  const attempts = parseCodexAttempts(handoff.record[CODEX_ATTEMPTS_KEY])
  const missing = GEMINI_PREREQ_CODEX_RUNGS.filter(
    m => !attempts.some(a => a.model === m && a.exit !== 0),
  )
  return missing.length
    ? { ok: false, why: `codex-attempts-missing:${missing.join(',')}` }
    : { ok: true }
}

const OPT_IN_GATES: Readonly<Record<string, { key: GeminiOptInKey; flag: string; code: string }>> =
  Object.freeze({
    research: {
      key: GEMINI_OPT_IN_KEYS[GEMINI_RESEARCH_FLAG],
      flag: GEMINI_RESEARCH_FLAG,
      code: GEMINI_RESEARCH_OPT_IN_REQUIRED,
    },
    [ops.OPS_MODE]: {
      key: GEMINI_OPT_IN_KEYS[GEMINI_OPS_FLAG],
      flag: GEMINI_OPS_FLAG,
      code: GEMINI_OPS_OPT_IN_REQUIRED,
    },
  })

/**
 * True when an agy implement job is admitted by its lease SHAPE alone (the agent-docs-only Neon exemption: opt-in,
 * a DAG lease strictly within AGENTS.md / CLAUDE.md / .agents/**, a Neon agent-docs author). That lease is then the
 * only bound on what the job may land, so admission (geminiDispatchRefusal) and the DAG lease-overrun gate
 * (kovo-dispatch-dag-lease.mjs: DAG_LEASE_OVERRUN_REFUSED reason=admission_bound_lease) share this one rule.
 */
export function leaseBoundAdmission(
  job: GeminiJob,
  lease: readonly string[] | null | undefined,
): boolean {
  if (!isAgyModel(job.model) || job.mode !== 'implement' || job.allowGeminiImplement !== true)
    return false
  const docsOnly = Boolean(lease?.length) && (lease ?? []).every(isAgentDocPath)
  return docsOnly && isGeminiAgentDocsAuthor(job.model)
}

/**
 * GEMINI LADDER GUARDRAIL (routine work stays Opus -> Codex first): the refusal for an agy job, or null. `worktree` is
 * the stream worktree (implement proof); `lease` is the job's DAG lease (null for a single CLI job).
 */
export function geminiDispatchRefusal(
  job: GeminiJob,
  worktree: string,
  lease: readonly string[] | null,
): string | null {
  if (!isAgyModel(job.model)) return null
  const gate = Object.hasOwn(OPT_IN_GATES, job.mode) ? OPT_IN_GATES[job.mode] : null
  if (gate) {
    if (job[gate.key] === true) return null
    return (
      `${gate.code}: ${job.stream}: --mode ${job.mode} --model ${job.model} needs ${gate.flag} ` +
      `(DAG: "${gate.key}": true); route routine ${job.mode} to --model opus | fable | sol ` +
      '(council seats such as council-plan / trajectory-audit pass the explicit opt-in)'
    )
  }
  if (job.mode !== 'implement') return null // review: an independent fresh-session reviewer, never the author
  if (leaseBoundAdmission(job, lease)) return null
  const proof = codexLadderProof(worktree)
  if (proof.ok) return null
  return (
    `${GEMINI_LADDER_SKIP_REFUSED}: ${job.stream}: --mode implement --model ${job.model} needs either ` +
    `${GEMINI_IMPLEMENT_FLAG} on a Neon stream whose DAG lease stays strictly within AGENTS.md / CLAUDE.md / ` +
    `.agents/** (lease=${lease?.join(',') || '-'}), or an exit-42 ${worker.HANDOFF_FILENAME} in ${worktree} ` +
    `recording failed ${GEMINI_PREREQ_CODEX_RUNGS.join(' + ')} ${CODEX_ATTEMPTS_KEY} (${proof.why}); ` +
    'routine coding walks opus -> sol-fast -> sol-6 before Gemini'
  )
}

// ---------------------------------------------------------------------------------------------
// agy invocation
// ---------------------------------------------------------------------------------------------

/** Seconds agy may print for: the job's remaining deadline, else the dispatcher's job-timeout ceiling. */
export function agyPrintTimeoutSec(env: Env, nowMs = Date.now()): number {
  const deadline = Number(env[DEADLINE_ENV])
  if (!env[DEADLINE_ENV] || !Number.isInteger(deadline)) return runBatch.MAX_JOB_TIMEOUT_SEC
  return Math.max(1, deadline - Math.floor(nowMs / 1000))
}

/**
 * `--mode research` permissions, passed as inline `--settings` JSON (session-scoped, never written to a settings.json).
 * Research runs WITHOUT `--dangerously-skip-permissions` in agy's default mode (`--mode plan` is a no-op under
 * `--disable-slash-commands`), so headless agy auto-denies any tool not allow-listed here: `allow` names the read-only
 * file / search tools, `deny` pins the write / edit / shell tools (deny wins). A denial surfaces as
 * `agy-permission-denied:<actions>` (parseAgyJsonOutput), never an opaque `agy-no-result`.
 */
const AGY_RESEARCH_SETTINGS = JSON.stringify({
  permissions: {
    allow: [
      ...['read_file', 'read_many_files', 'view_file', 'view_file_outline', 'list_dir'],
      ...['list_directory', 'grep_search', 'search_file_content', 'find_by_name', 'glob'],
      'codebase_search',
    ],
    deny: [
      ...['write_file', 'write_to_file', 'edit_file', 'replace', 'replace_file_content'],
      ...['multi_replace_file_content', 'run_command', 'run_shell_command'],
      ...['send_command_input', 'save_memory'],
    ],
  },
})

/** agy print-mode argv: model + effort, per-mode permissions, JSON output, then `--print=<prompt>` LAST. */
export function buildAgyArgv(o: {
  mode: string
  model: string
  effort: string
  printTimeoutSec: number
  prompt: string
}) {
  const modeError = agyModeError(o.mode)
  if (modeError) throw new Error(`agy backend: ${modeError}`)
  if (!o.model || !o.effort || !(o.printTimeoutSec > 0))
    throw new Error('agy backend: model, effort and printTimeoutSec are required')
  if (!o.prompt) throw new Error('agy backend: an empty prompt cannot run in print mode')
  const permissions =
    agyModeFor(o.mode) === AGY_DEFAULT_MODE
      ? ['--settings', AGY_RESEARCH_SETTINGS]
      : ['--mode', String(agyModeFor(o.mode)), '--dangerously-skip-permissions']
  return [
    '--model',
    o.model,
    '--effort',
    o.effort,
    ...permissions,
    '--disable-slash-commands',
    '--output-format',
    'json',
    '--print-timeout',
    `${o.printTimeoutSec}s`,
    `--print=${o.prompt}`,
  ]
}

/** agy binary: `$KOVO_DISPATCH_AGY_BIN`, else the mise shim, else `agy` on PATH. */
export function resolveAgyBin(env: Env = process.env, home = homedir()): string {
  const fromEnv = env[AGY_BIN_ENV]?.trim()
  if (fromEnv) return fromEnv
  const shim = join(home, AGY_MISE_SHIM_REL)
  return existsSync(shim) ? shim : 'agy'
}

/** Extra kovo-dispatch job-plan fields (`--dry-run`) for an agy job; `{}` for other models. */
export function agyJobPlanFields(
  job: { model: string; mode: string },
  { env = process.env }: { env?: Env } = {},
) {
  const a = resolveAgyModel(job.model)
  if (!a) return {}
  const printTimeoutSec = agyPrintTimeoutSec(env)
  const agyArgv = buildAgyArgv({
    mode: job.mode,
    ...a,
    printTimeoutSec,
    prompt: AGY_PROMPT_PLACEHOLDER,
  })
  return {
    backend: AGY_BACKEND,
    claudeModel: null,
    expectedModel: a.model,
    reasoningEffort: a.effort,
    agyArgv,
    worker: {
      script: 'scripts/lib/dispatch-agy.mts runAgyWorker',
      bin: resolveAgyBin(env),
      argv: agyArgv,
      prompt: 'argv --print=<prompt>',
      agyMode: agyModeFor(job.mode),
      ...(job.mode === 'implement' ? { commit: 'host checkpoint commit after a clean exit' } : {}),
    },
  }
}

export type AgyTokens = { in: number | null; out: number | null }
export type AgyOutput = {
  text: string | null
  tokens: AgyTokens
  error: string | null
}

const NO_TOKENS: AgyTokens = Object.freeze({ in: null, out: null })
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object'
const count = (v: unknown) => (Number.isInteger(v) && Number(v) >= 0 ? Number(v) : null)
const sum = (xs: Array<number | null>) =>
  xs.some(x => x !== null) ? xs.reduce<number>((a, x) => a + (x ?? 0), 0) : null

/**
 * Token counts of one agy result document, from whichever usage block the CLI emitted: `usage` (input_tokens /
 * output_tokens), Gemini `usageMetadata` (promptTokenCount / candidatesTokenCount), or per-model
 * `stats.models.<id>.tokens` (prompt / candidates, summed). Absent counts stay null (`-` in the DONE line).
 */
export function agyTokenUsage(doc: Record<string, unknown>): AgyTokens {
  const u = isObj(doc.usage) ? doc.usage : null
  if (u && (count(u.input_tokens) !== null || count(u.output_tokens) !== null))
    return { in: count(u.input_tokens), out: count(u.output_tokens) }
  const m = isObj(doc.usageMetadata) ? doc.usageMetadata : null
  if (m) return { in: count(m.promptTokenCount), out: count(m.candidatesTokenCount) }
  const models = isObj(doc.stats) && isObj(doc.stats.models) ? Object.values(doc.stats.models) : []
  const tokens = models.map(x => (isObj(x) && isObj(x.tokens) ? x.tokens : {}))
  if (!tokens.length) return NO_TOKENS
  return {
    in: sum(tokens.map(t => count(t.prompt))),
    out: sum(tokens.map(t => count(t.candidates))),
  }
}

/** Comma-joined tool names headless agy auto-denied (`denied_actions[].action`, else display_name), or null. */
function deniedActions(v: unknown): string | null {
  const name = (a: unknown) => (isObj(a) ? (a.action ?? a.display_name) : null)
  const names = (Array.isArray(v) ? v : []).map(a => String(name(a) ?? 'unknown'))
  const safe = [...new Set(names.map(n => n.replace(/[^\w.-]/g, '_')))]
  return safe.length ? safe.join(',') : null
}

/**
 * Parse `agy -p --output-format json` stdout: one JSON result document (`{ result, is_error, usage }`; an event array
 * folds to its last element). Unparseable output is an error, never an empty success; an empty response with
 * `denied_actions` is `agy-permission-denied:<actions>`.
 */
export function parseAgyJsonOutput(stdout: string): AgyOutput {
  const raw = String(stdout ?? '').trim()
  const fail = (error: string): AgyOutput => ({ text: null, tokens: NO_TOKENS, error })
  if (!raw) return fail('agy-empty-output')
  let doc: unknown
  try {
    doc = JSON.parse(raw)
  } catch {
    return fail('agy-unparseable-output')
  }
  const last = Array.isArray(doc) ? doc.at(-1) : doc
  if (!last || typeof last !== 'object') return fail('agy-unparseable-output')
  const r = last as Record<string, unknown>
  const text =
    typeof r.result === 'string' ? r.result : typeof r.response === 'string' ? r.response : null
  const denied = text ? null : deniedActions(r.denied_actions)
  const error =
    r.is_error === true
      ? String(text ?? r.error ?? 'agy-turn-failed').split('\n')[0]
      : denied && `agy-permission-denied:${denied}`
  return { text: error ? null : text, tokens: agyTokenUsage(r), error }
}

type SpawnResult = {
  code: number | null
  spawnError: string | null
  aborted: boolean
  out: AgyOutput
}

function spawnAgy(o: {
  bin: string
  argv: string[]
  cwd: string
  env: Env
  signal?: AbortSignal
  spawnImpl: SpawnImpl
  sink: LogSink
}): Promise<SpawnResult> {
  return new Promise(settle => {
    let stdout = ''
    let done = false
    let child: AgyChild | undefined
    const onAbort = () => child?.kill('SIGTERM')
    const finish = (code: number | null, spawnError: string | null = null) => {
      if (done) return
      done = true
      o.signal?.removeEventListener('abort', onAbort)
      const aborted = Boolean(o.signal?.aborted)
      settle({ code, spawnError, aborted, out: parseAgyJsonOutput(stdout) })
    }
    const errCode = (e: unknown, d: string) => String((e as { code?: string })?.code ?? d)
    try {
      child = o.spawnImpl(o.bin, o.argv, {
        cwd: o.cwd,
        env: o.env,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    } catch (err) {
      finish(null, errCode(err, 'spawn-throw'))
      return
    }
    const c = child
    o.signal?.addEventListener('abort', onAbort, { once: true })
    if (o.signal?.aborted) onAbort()
    c.stdout.setEncoding('utf8')
    c.stdout.on('data', (chunk: string) => {
      o.sink.write(chunk)
      stdout += chunk
    })
    c.stderr.on('data', (chunk: Buffer) => o.sink.write(String(chunk)))
    c.on('error', err => finish(null, errCode(err, 'spawn-error')))
    c.on('close', code => finish(code))
  })
}

function agyExit(r: SpawnResult): { exitCode: number; reason: string | null } {
  if (r.aborted) return { exitCode: results.ABORT_EXIT_CODE, reason: 'aborted' }
  if (r.spawnError) return { exitCode: 1, reason: `agy-spawn-error:${r.spawnError}` }
  if (r.code !== 0) return { exitCode: r.code || 1, reason: `agy-exit:${r.code}` }
  if (r.out.error)
    return { exitCode: 1, reason: r.out.error.startsWith('agy-') ? r.out.error : 'agy-turn-failed' }
  if (!r.out.text) return { exitCode: 1, reason: 'agy-no-result' }
  return { exitCode: 0, reason: null }
}

const headOf = (wt: string, git: Git) => {
  const r = git(wt, ['rev-parse', '--verify', '--quiet', 'HEAD'])
  return r.code === 0 ? r.stdout.trim() : null
}

export type AgyWorkerOpts = {
  mode: string
  model: string
  worktree: string
  prompt: string
  stream?: string
  env?: Env
  signal?: AbortSignal
  spawnImpl?: SpawnImpl
  git?: Git
  /** AGY-LOCAL-LEASE seam (agy-local-lease.mts); undefined = the production pool-leases port. */
  localLease?: AgyLocalLeasePort | null
}

/** Run one agy worker (any mode). Implement: a clean exit is checkpointed into ONE host commit on the branch. */
export async function runAgyWorker(o: AgyWorkerOpts) {
  const env = o.env ?? process.env
  const git = o.git ?? results.defaultGit
  const a = resolveAgyModel(o.model)
  if (!a) throw new Error(`not an agy model: ${JSON.stringify(o.model)}`)
  const printTimeoutSec = agyPrintTimeoutSec(env)
  const argvFor = (prompt: string) => buildAgyArgv({ mode: o.mode, ...a, printTimeoutSec, prompt })
  const argv = argvFor(AGY_PROMPT_PLACEHOLDER)
  const bin = resolveAgyBin(env)
  const logPath = worker.resolveWorkerLogPath({
    worktree: o.worktree,
    branch: o.stream ?? null,
    env,
  })
  const startHead = o.mode === 'implement' ? headOf(o.worktree, git) : null
  const stream = o.stream ?? basename(o.worktree)
  const lease = { stream, mode: o.mode, env, signal: o.signal, port: o.localLease }
  const sink = worker.createLogSink(logPath)
  let r: SpawnResult | null
  try {
    r = await withAgyLocalLease(lease, () =>
      withAgyInboxHooks(o.worktree, env, hookArgs =>
        spawnAgy({
          bin,
          argv: [...hookArgs, ...argvFor(codex.codexPrompt(o.mode, o.prompt))],
          cwd: o.worktree,
          // Per-job KOVO_JOB_* vars never reach the worker (nested dispatches), nor does the session bus.
          env: { ...withoutJobEnv(env), ...withoutBusOverrides(env) },
          signal: o.signal,
          spawnImpl: o.spawnImpl ?? (nodeSpawn as SpawnImpl),
          sink,
        }),
      ),
    )
  } finally {
    sink.close()
  }
  r ??= { code: null, spawnError: null, aborted: true, out: parseAgyJsonOutput('') } // lease wait aborted
  let { exitCode, reason } = agyExit(r)
  let committed = false
  if (exitCode === 0 && o.mode === 'implement') {
    const subject = agyCheckpointMessage(o.model, stream)
    const ck = codex.commitCodexWorktree(o.worktree, { subject, git, startHead })
    if (ck.error)
      ({ exitCode, reason } = { exitCode: 1, reason: `agy-commit:${ck.error}:${ck.detail}` })
    else committed = ck.committed
  }
  const { text, tokens, error } = r.out
  return {
    exitCode,
    reason,
    text,
    tokens,
    error,
    committed,
    logPath: sink.path,
    bin,
    argv,
    model: a.model,
    reasoningEffort: a.effort,
  }
}

/** One secret-free summary line (no prompt, no result text). */
export function formatAgyDone(
  res: Awaited<ReturnType<typeof runAgyWorker>>,
  { mode }: { mode: string },
) {
  const status =
    res.exitCode === 0 ? 'clean' : res.exitCode === results.ABORT_EXIT_CODE ? 'aborted' : 'error'
  const tok = (n: number | null) => (n === null ? '-' : String(n))
  return [
    `${AGY_DONE_PREFIX} status=${status} exit=${res.exitCode} backend=${AGY_BACKEND} mode=${mode}`,
    `model=${res.model} effort=${res.reasoningEffort}`,
    `tokens_in=${tok(res.tokens.in)} tokens_out=${tok(res.tokens.out)}`,
    ...(mode === 'implement' ? [`committed=${res.committed ? 1 : 0}`] : []),
    ...(res.reason ? [`reason=${res.reason}`] : []),
    `log=${res.logPath ?? '-'}`,
  ].join(' ')
}

// ---------------------------------------------------------------------------------------------
// `review` CLI: the R3-05 reviewer session (kovo-dispatch-kernel-review.mjs buildReviewerArgv, local or remote-exec)
// ---------------------------------------------------------------------------------------------

/** Concrete versioned reviewer ID an agy model attests (`Author-model:` / `Reviewed-by:`): `<id>-<effort>`. */
export function agyReviewerModelId(model: string): string | null {
  const a = resolveAgyModel(model)
  return a ? `${a.model}-${a.effort}` : null
}

/**
 * `node scripts/lib/dispatch-agy.mts review --model <agy> --expected-model <reviewer-id> --worktree <wt>
 * --prompt-file <f>`: one agy `--mode review` turn in the branch worktree (the reviewer commits its own work; no
 * host checkpoint). The final message goes to stdout (the host reads the verdict line there), the DONE line to
 * stderr. A model that does not attest `--expected-model` fails closed before any spawn (exit 2).
 */
export async function runAgyReviewCli(
  argv: readonly string[],
  io: { out(s: string): void; err(s: string): void; env: Env; signal: AbortSignal | undefined },
): Promise<number> {
  const flag = (name: string) => {
    const i = argv.indexOf(name)
    return i > 0 ? argv[i + 1] : undefined
  }
  const [model, expected, worktree, promptFile] = [
    '--model',
    '--expected-model',
    '--worktree',
    '--prompt-file',
  ].map(flag)
  if (argv[0] !== 'review' || !model || !expected || !worktree || !promptFile) {
    io.err(
      'usage: dispatch-agy.mts review --model <agy> --expected-model <id> --worktree <wt> --prompt-file <f>\n',
    )
    return 2
  }
  const attests = agyReviewerModelId(model)
  if (attests !== expected) {
    io.err(
      `[dispatch-agy] REVIEW_MODEL_MISMATCH model=${model} attests=${attests ?? '-'} expected=${expected}\n`,
    )
    return 2
  }
  const prompt = readFileSync(promptFile, 'utf8')
  const job = { mode: 'review', model, worktree, prompt }
  const res = await runAgyWorker({ ...job, env: io.env, signal: io.signal })
  if (res.text) io.out(`${res.text}\n`)
  io.err(`${formatAgyDone(res, { mode: 'review' })} reviewer=${attests}\n`)
  return res.exitCode
}

const invoked = process.argv[1]
if (
  invoked &&
  existsSync(invoked) &&
  realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url))
) {
  const ac = new AbortController() // SIGTERM / SIGINT: stop the lease wait or the agy child; finally releases
  for (const sig of ['SIGTERM', 'SIGINT'] as const) process.once(sig, () => ac.abort())
  const io = {
    out: (t: string) => process.stdout.write(t),
    err: (t: string) => process.stderr.write(t),
    env: process.env,
    signal: ac.signal,
  }
  process.exitCode = await runAgyReviewCli(process.argv.slice(2), io)
}
