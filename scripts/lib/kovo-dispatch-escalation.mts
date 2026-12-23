/**
 * kovo-dispatch auto-escalation: walk the 5-tier routing ladder (.agents/room-skills/room-manager/rules/routing-ladder.md)
 * for an `implement` job instead of stalling the council on a provider-side stop. ONE wrapper around the shared
 * per-plan executor of the kovo-dispatch CLI, so a single job and every `--dag` node escalate identically (a DAG
 * node reports `exit=0` the moment any tier lands, so its dependents run; only an exhausted ladder fails it).
 *
 * Ladder: opus-56 -> opus -> sol-fast -> sol-6 -> neon -> opencode. A job starts at its own model's rung (a non-kernel
 * implement job with no model starts at opus-56, claude-opus-5-6; OPUS56-NONCYBER-PHASE-IN); an off-ladder model
 * (fable, sol, carbon, ...) never escalates (bar fable's Tier-1.5 cyber hop below). Each retry reuses the same
 * `--stream` (the preserved agents/<stream> worktree + `.kovo-handoff.json`). Every failed sol-fast / sol-6 rung is
 * appended to that handoff's `codexAttempts` ({ model, exit, reason, ts }); `neon` is admitted only by that proof
 * (dispatch-agy geminiDispatchRefusal: exit-42 handoff + failed Tier 2 + Tier 3), `opencode` runs local through
 * dispatch-worker `--tier security-adjacent --fallback opencode`.
 *
 * Triggers (structured producer codes only; anything else is an ordinary failure left to --auto-repair):
 *  - exit 42 handoff (genuine safety stop, fallback credit = provider capacity, unrecovered synthetic) -> next tier;
 *  - exit 3 `quota-gated:<tier>` (Claude usage lanes) -> next tier;
 *  - a local-CLI DONE line whose turn never completed (`codex-turn-failed`, `codex-exit:<n>`, `agy-turn-failed`, ...,
 *    `requires_<cap>`) -> next tier; `codex-turn-failed:hardware_key_gate` also emits CODEX_HW_KEY_ALERT;
 *  - exit 77 AUTH_MISSING -> AUTH_MISSING_ALERT, the node is cooled for the rest of this dispatch run, the SAME tier
 *    retries on the healthy sibling nodes `--pool` allows; only when none is left does the job fall forward.
 * Tier 1.5 (`opus-cyber` / `fable-cyber`, the cyber-verified Claude proxy): ONLY an `opus` / `fable` genuine safety
 * stop (exit 42) while the coordinator's cyber env file is provisioned hops opus -> opus-cyber / fable -> fable-cyber;
 * quota-gated, capacity, AUTH_MISSING and every other trigger skip it. Any cyber-tier trigger (429 / capacity
 * handoff, quota, safety stop, `cyber-env-missing`, a rejected proxy key) falls through to its base model's next rung
 * (opus-cyber -> sol-fast; fable is off-ladder, so fable-cyber stops) and never cools the node. `--mode review`
 * takes that single cyber hop and stops there: Codex / Neon / OpenCode never review.
 * Never: `--mode research|ops`, exit 0, `--no-auto-escalate`, or a job with `"autoEscalate": false`.
 */
import { readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { formatAuthMissingAlert, isAuthMissingExit } from './dispatch-claude-auth.mts'
import {
  AGY_DONE_PREFIX,
  CODEX_ATTEMPTS_KEY,
  GEMINI_PREREQ_CODEX_RUNGS,
  isLocalCliModel,
  parseCodexAttempts,
} from './dispatch-agy.mts'
import type { CodexAttempt } from './dispatch-agy.mts'
import {
  classifySyntheticHandoff,
  parseHandoffRecord,
  readFreshHandoff,
} from './dispatch-outcome.mts'
import {
  CYBER_REFUSAL_REASONS,
  cyberBaseModel,
  cyberHopTier,
  cyberTierFor,
  isCyberModel,
} from './dispatch-cyber-env.mts'

type Row = {
  stream: string
  model?: string
  node?: string | null
  exit: number
  detail?: string | null
  log?: string | null
  tail?: string
  [k: string]: unknown
}
type Job = {
  stream: string
  model: string
  mode: string
  autoEscalate?: boolean
  [k: string]: unknown
}
type Opts = {
  jobs: Job[]
  pool: string
  noAutoEscalate?: boolean
  effort?: string
  [k: string]: unknown
}
type PlanJob = { stream: string; placement?: { pinnedLocal?: string | null }; [k: string]: unknown }
type Plan = { jobs: PlanJob[]; [k: string]: unknown }
type Deps = { poolNodes?: PoolNode[]; [k: string]: unknown }
type PoolNode = { name: string; local?: boolean; interactive?: boolean }
type Result = { exitCode: number; rows: Row[] }
type Execute = (plan: Plan, opts: Opts, deps: Deps) => Promise<Result>

type CodexLib = { CODEX_DONE_PREFIX: string; CODEX_HARDWARE_KEY_GATE_REASON: string }
type RunBatchLib = { HANDOFF_EXIT_CODE: number; POOL_UNAVAILABLE_EXIT_CODE: number }
type SchedulerLib = { WAIT_EXIT_CODE: number }
type ResultsLib = {
  DONE_PREFIX: string
  KovoDispatchUsageError: new (...a: never[]) => Error
  finalExitCode(exits: number[]): number
  readOr(path: string | null | undefined, fallback: string): string
}
// The .mjs siblings ship no typings (no allowJs): typed dynamic imports, dereferenced only at call time (import cycle).
const lib = (rel: string) => import(new URL(rel, import.meta.url).href)
const codex = (await lib('./dispatch-codex.mjs')) as CodexLib
const runBatch = (await lib('../run-batch.mjs')) as RunBatchLib
const scheduler = (await lib('../pool-scheduler.mjs')) as SchedulerLib
const results = (await lib('./kovo-dispatch-results.mjs')) as ResultsLib

/** Tier 5: OpenCode via dispatch-worker (never spawns claude). */
export const OPENCODE_TIER = 'opencode'
export const OPENCODE_WORKER_TIER_ARGS = Object.freeze([
  '--tier',
  'security-adjacent',
  '--fallback',
  'opencode',
])
/**
 * OPUS56-NONCYBER-PHASE-IN: the plain (non-cyber) claude-opus-5-6 alias, the default of a non-kernel implement job.
 * It has no cyber tier (`cyberTierFor` is null), so any trigger on it (exit 42, quota) falls straight to `opus`.
 */
export const OPUS56_MODEL = 'opus-56'
/** The default implement ladder, in escalation order. */
export const AUTO_ESCALATE_LADDER: readonly string[] = Object.freeze([
  OPUS56_MODEL,
  'opus',
  ...GEMINI_PREREQ_CODEX_RUNGS,
  'neon',
  OPENCODE_TIER,
])
export const NO_AUTO_ESCALATE_FLAG = '--no-auto-escalate'
/** Local-CLI DONE `reason=` codes (dispatch-codex.mjs / dispatch-agy.mts) of a turn the provider never completed. */
const PROVIDER_TURN_CODES = Object.freeze([
  'codex-turn-failed',
  'codex-exit',
  'codex-no-agent-message',
  'agy-turn-failed',
  'agy-exit',
  'agy-no-result',
])
const CAPABILITY_CODE_PREFIX = 'requires_'

export type EscalationTrigger =
  | { readonly kind: 'none' }
  | { readonly kind: 'auth-missing'; readonly reason: 'auth-missing' }
  | { readonly kind: 'hardware-key-gate'; readonly reason: 'hardware-key-gate' }
  | { readonly kind: 'fall-forward'; readonly reason: string }

const NONE: EscalationTrigger = Object.freeze({ kind: 'none' })

/** `--model opencode` is the Tier-5 implement fallback only (null when the pair is fine). */
export function opencodeModeError(model: string, mode: string): string | null {
  if (model !== OPENCODE_TIER || mode === 'implement') return null
  return `--model ${OPENCODE_TIER} is the Tier-5 implement fallback (got --mode ${mode})`
}

/** Next ladder model after `model`, null at the end of the ladder or for an off-ladder model. */
export function nextLadderModel(model: string): string | null {
  const i = AUTO_ESCALATE_LADDER.indexOf(model)
  return i < 0 ? null : (AUTO_ESCALATE_LADDER[i + 1] ?? null)
}

/**
 * The model a `trigger.reason` on `model` escalates to (null = stop). `--mode review` only ever takes the Tier-1.5
 * hop; `cyberReady` is consulted only for that hop (an opus / fable genuine safety stop).
 */
export function nextEscalationModel(
  model: string,
  reason: string,
  { mode, cyberReady }: { mode: string; cyberReady(): boolean },
): string | null {
  // Tier 1.5 (`--model opus-cyber|fable-cyber`) stays off AUTO_ESCALATE_LADDER: the shared safety-stop hop only.
  const cyber = cyberHopTier(model, reason, cyberReady)
  if (cyber) return cyber
  if (mode !== 'implement') return null
  return nextLadderModel(cyberBaseModel(model) ?? model)
}

/** The typed cyber refusal (custody miss / proxy model mismatch) on the last kovo-dispatch DONE line, else null. */
function cyberRefusal(logText: string): string | null {
  const done = String(logText ?? '')
    .split('\n')
    .findLast(l => l.startsWith(results.DONE_PREFIX))
  const words = done?.split(/\s+/) ?? []
  return CYBER_REFUSAL_REASONS.find(r => words.includes(`reason=${r}`)) ?? null
}

/** The `reason=` code of the last local-CLI DONE line in a job log whose status is not clean, else null. */
export function localCliFailureCode(logText: string): string | null {
  const prefixes = [codex.CODEX_DONE_PREFIX, AGY_DONE_PREFIX]
  const done = String(logText ?? '')
    .split('\n')
    .findLast(l => prefixes.some(p => l.startsWith(p)))
  if (!done || /\bstatus=clean\b/.test(done)) return null
  return /\breason=(\S+)/.exec(done)?.[1] ?? null
}

/**
 * Classify one settled row. `handoffVerdict(row)` names an exit-42 handoff (dispatch-outcome.mts
 * classifySyntheticHandoff verdict); `logText(row)` is the job log (the local-CLI DONE line lives there).
 */
export function classifyEscalationTrigger(
  row: Row,
  { handoffVerdict, logText }: { handoffVerdict(row: Row): string; logText(row: Row): string },
): EscalationTrigger {
  if (row.exit === 0) return NONE
  if (isCyberModel(row.model ?? '')) {
    // A rejected proxy key says nothing about the node's own Claude login: fall through, never cool the node.
    if (isAuthMissingExit(row.exit)) return { kind: 'fall-forward', reason: 'cyber-auth-missing' }
    const refusal = cyberRefusal(logText(row))
    if (refusal) return { kind: 'fall-forward', reason: refusal }
  }
  if (isAuthMissingExit(row.exit)) return { kind: 'auth-missing', reason: 'auth-missing' }
  if (row.exit === runBatch.HANDOFF_EXIT_CODE) {
    const verdict = handoffVerdict(row)
    return {
      kind: 'fall-forward',
      reason: verdict === 'fallback-credit' ? 'provider-capacity' : verdict,
    }
  }
  if (
    row.exit === scheduler.WAIT_EXIT_CODE &&
    String(row.detail ?? '').startsWith('quota-gated:')
  ) {
    return { kind: 'fall-forward', reason: 'quota-gated' }
  }
  const code = localCliFailureCode(logText(row))
  if (!code) return NONE
  if (code === codex.CODEX_HARDWARE_KEY_GATE_REASON)
    return { kind: 'hardware-key-gate', reason: 'hardware-key-gate' }
  if (code.startsWith(CAPABILITY_CODE_PREFIX))
    return { kind: 'fall-forward', reason: `capability-missing:${code}` }
  const family = code.split(':')[0]
  return PROVIDER_TURN_CODES.includes(family)
    ? { kind: 'fall-forward', reason: `provider-turn-failed:${code}` }
    : NONE
}

/**
 * Same-tier retry placements after an AUTH_MISSING, honoring `--pool` and skipping every cooled node: healthy
 * headless siblings first (`remote`), then `local` (pool auto). `--pool local` has no sibling once local is cooled.
 */
export function authSiblingSteps(pool: string, registry: PoolNode[], cooled: ReadonlySet<string>) {
  const localName = registry.find(n => n.local)?.name ?? 'local'
  const headless = registry
    .filter(n => !n.local && !n.interactive && !cooled.has(n.name))
    .map(n => n.name)
  const remote = headless.length > 0 ? [{ pool: 'remote', nodes: headless }] : []
  const local = cooled.has(localName) ? [] : [{ pool: 'local', nodes: [localName] }]
  if (pool === 'local') return local
  return pool === 'remote' ? remote : [...remote, ...local]
}

/**
 * The job re-targeted at ladder model `to` (no Claude effort / codex tier carried across backends). Never grants a
 * Gemini opt-in: the neon rung is admitted by the recorded codexAttempts proof (appendCodexAttempt).
 */
export function escalatedJob(job: Job, to: string): Job {
  const { effort, serviceTier, ...rest } = job
  const claudeTier = !isLocalCliModel(to) && to !== OPENCODE_TIER
  return { ...rest, model: to, ...(claudeTier && effort !== undefined ? { effort } : {}) }
}

/** dispatch-worker.mjs's atomic handoff writer (temp file + rename): the one write path for `.kovo-handoff.json`. */
type HandoffWriterLib = {
  writeHandoff(worktree: string, record: Record<string, unknown>, target: string): string
}
// Typed dynamic import (the .mjs ships no typings); dispatch-agy.mts above already loaded it, so this never cycles.
const handoffWriter = (await import(
  new URL('../dispatch-worker.mjs', import.meta.url).href
)) as HandoffWriterLib

/**
 * Append one failed Codex rung to the stream's exit-42 handoff record (`path`, from host.handoffPath). Fail closed:
 * no / invalid handoff -> nothing written, `{ recorded: false, why }` (geminiDispatchRefusal then refuses neon).
 */
export function appendCodexAttempt(
  path: string | null,
  attempt: CodexAttempt,
): { recorded: true } | { recorded: false; why: string } {
  if (!path) return { recorded: false, why: 'no-handoff-path' }
  let raw: string
  try {
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    const code = (err as { code?: string }).code
    return {
      recorded: false,
      why: code === 'ENOENT' ? 'handoff-missing' : `handoff-unreadable:${code}`,
    }
  }
  const handoff = parseHandoffRecord(raw)
  if (!handoff.ok) return { recorded: false, why: handoff.why }
  const attempts = [...parseCodexAttempts(handoff.record[CODEX_ATTEMPTS_KEY]), attempt]
  const record = { ...handoff.record, [CODEX_ATTEMPTS_KEY]: attempts }
  handoffWriter.writeHandoff(dirname(path), record, path) // a reader never sees a torn record
  return { recorded: true }
}

const isCodexRung = (model: string) => GEMINI_PREREQ_CODEX_RUNGS.some(m => m === model)

/** implement jobs walk the ladder; an Opus / Fable review job may only take the Tier-1.5 cyber hop. */
const escalates = (job: Job) =>
  job.mode === 'implement' || (job.mode === 'review' && cyberTierFor(job.model) !== null)

export type EscalationHost = {
  /** Quota gate + run + synthetic retry + landing for one plan (kovo-dispatch executeDispatch). */
  execute: Execute
  /** Plan builder at the current repo state (throws KovoDispatchUsageError on an unplannable job). */
  planFor(opts: Opts): Plan
  /** Pool registry (deps.poolNodes override, else compute-pool config). */
  registry(): PoolNode[]
  /** Local path of the job's exit-42 handoff record (null when none was relayed). */
  handoffPath(planJob: PlanJob, row: Row): string | null
  /** The coordinator's cyber env file is provisioned (gates the Tier-1.5 opus/fable -> *-cyber hop). */
  cyberReady(): boolean
  say(line: string): void
}

/**
 * Wrap `host.execute` with the ladder walk. The returned executor keeps ONE cooled-node set for the whole dispatch
 * run (every DAG node shares it): later Claude placements avoid a node that reported AUTH_MISSING.
 */
export function createAutoEscalation(host: EscalationHost): Execute {
  const cooled = new Set<string>()
  const say = host.say
  const logText = (row: Row) => `${results.readOr(row.log, '')}\n${row.tail ?? ''}`

  const healthyDeps = (plan: Plan, deps: Deps): Deps => {
    if (cooled.size === 0 || deps.poolNodes) return deps
    // Local-pinned jobs (codex / agy / dirty resumes) keep their placement: an empty view would read as pool-unavailable.
    if (plan.jobs.some(j => j.placement?.pinnedLocal)) return deps
    const nodes = host.registry().filter(n => !cooled.has(n.name))
    return nodes.length > 0 ? { ...deps, poolNodes: nodes } : deps
  }

  const runOne = async (opts: Opts, deps: Deps) => {
    const plan = host.planFor(opts)
    const res = await host.execute(plan, opts, healthyDeps(plan, deps))
    const row = res.rows[0] ?? { stream: opts.jobs[0].stream, exit: 1, detail: 'no-result' }
    return { plan, row }
  }

  const verdictOf = (plan: Plan) => (row: Row) => {
    const pj = plan.jobs.find(j => j.stream === row.stream)
    const record = pj ? readFreshHandoff(host.handoffPath(pj, row)) : null
    return classifySyntheticHandoff(record).verdict
  }

  /** Same-tier AUTH_MISSING retry on healthy siblings; null when no sibling could run the job. */
  const retryOnSibling = async (job: Job, opts: Opts, deps: Deps) => {
    if (isLocalCliModel(job.model)) return null // local-only backends have no sibling node
    const registry = host.registry()
    for (const step of authSiblingSteps(opts.pool, registry, cooled)) {
      const o = { ...opts, jobs: [job], pool: step.pool }
      const nodes =
        step.pool === 'remote' ? registry.filter(n => step.nodes.includes(n.name)) : undefined
      say(
        `[kovo-dispatch] AUTH_MISSING_SIBLING_RETRY job=${job.stream} model=${job.model} pool=${step.pool} ` +
          `nodes=${step.nodes.join(',')}`,
      )
      let attempt
      try {
        attempt = await runOne(o, nodes ? { ...deps, poolNodes: nodes } : deps)
      } catch (err) {
        if (!(err instanceof results.KovoDispatchUsageError)) throw err
        say(
          `[kovo-dispatch] AUTH_MISSING_SIBLING_SKIPPED job=${job.stream} pool=${step.pool} reason=${err.message}`,
        )
        continue
      }
      if (attempt.row.exit !== runBatch.POOL_UNAVAILABLE_EXIT_CODE) return attempt
      say(
        `[kovo-dispatch] AUTH_MISSING_SIBLING_SKIPPED job=${job.stream} pool=${step.pool} reason=pool-unavailable`,
      )
    }
    say(
      `[kovo-dispatch] AUTH_MISSING_NO_SIBLING job=${job.stream} model=${job.model} cooled=${[...cooled].join(',')}`,
    )
    return null
  }

  /** Tier 2 / 3 ran and failed: persist it as Gemini-ladder proof in the stream's handoff record. */
  const recordCodexAttempt = (tier: Job, row: Row, plan: Plan, trigger: EscalationTrigger) => {
    const pj = plan.jobs.find(j => j.stream === row.stream)
    const reason = trigger.kind === 'none' ? `exit:${row.exit}` : trigger.reason
    const attempt = { model: tier.model, exit: row.exit, reason, ts: new Date().toISOString() }
    const res = appendCodexAttempt(pj ? host.handoffPath(pj, row) : null, attempt)
    const head = `job=${row.stream} model=${tier.model} exit=${row.exit} reason=${reason}`
    say(
      res.recorded
        ? `[kovo-dispatch] CODEX_ATTEMPT_RECORDED ${head}`
        : `[kovo-dispatch] CODEX_ATTEMPT_UNRECORDED ${head} why=${res.why}`,
    )
  }

  const walk = async (row: Row, job: Job, plan: Plan, opts: Opts, deps: Deps): Promise<Row> => {
    let current = row
    let currentPlan = plan
    let tier = job
    const hops: string[] = []
    for (;;) {
      const trigger = classifyEscalationTrigger(current, {
        handoffVerdict: verdictOf(currentPlan),
        logText,
      })
      if (isCodexRung(tier.model) && current.exit !== 0)
        recordCodexAttempt(tier, current, currentPlan, trigger)
      if (trigger.kind === 'none') break
      if (job.mode !== 'implement' && trigger.kind !== 'fall-forward') break // review: the cyber hop only
      if (trigger.kind === 'auth-missing') {
        const node = String(current.node ?? 'local')
        say(formatAuthMissingAlert({ node, model: tier.model }))
        cooled.add(node)
        const sibling = await retryOnSibling(tier, opts, deps)
        if (sibling) {
          ;({ row: current, plan: currentPlan } = sibling)
          continue // re-classify: a sibling may be logged out too (cooled in turn) or hit another trigger
        }
      }
      if (trigger.kind === 'hardware-key-gate') {
        say(`[kovo-dispatch] CODEX_HW_KEY_ALERT node=local model=${tier.model} action=reauth_local`)
      }
      const to = nextEscalationModel(tier.model, trigger.reason, {
        mode: job.mode,
        cyberReady: host.cyberReady,
      })
      if (!to) {
        const why =
          job.mode !== 'implement'
            ? 'review-opus-only'
            : AUTO_ESCALATE_LADDER.includes(tier.model)
              ? 'ladder-exhausted'
              : 'off-ladder-model'
        say(
          `[kovo-dispatch] AUTO_ESCALATE_STOP job=${job.stream} model=${tier.model} reason=${trigger.reason} (${why})`,
        )
        break
      }
      say(
        `[kovo-dispatch] AUTO_ESCALATE job=${job.stream} from=${tier.model} to=${to} reason=${trigger.reason}`,
      )
      hops.push(`${tier.model}->${to}:${trigger.reason}`)
      tier = escalatedJob(tier, to)
      // Tier 5 runs on this host: the opencode CLI custody is local, and the rescued worktree already is.
      const o = {
        ...opts,
        jobs: [tier],
        pool: to === OPENCODE_TIER ? 'local' : opts.pool,
        effort: undefined,
      }
      try {
        ;({ row: current, plan: currentPlan } = await runOne(o, deps))
      } catch (err) {
        if (!(err instanceof results.KovoDispatchUsageError)) throw err
        say(
          `[kovo-dispatch] AUTO_ESCALATE_STOP job=${job.stream} model=${to} reason=plan-failed (${err.message})`,
        )
        break
      }
    }
    return hops.length ? { ...current, escalated: hops.join(' ') } : current
  }

  return async (plan, opts, deps) => {
    const res = await host.execute(plan, opts, healthyDeps(plan, deps))
    if (opts.noAutoEscalate) return res
    const rows = [...res.rows]
    let changed = false
    for (const [i, row] of rows.entries()) {
      const job = opts.jobs.find(j => j.stream === row.stream)
      if (!job || job.autoEscalate === false || !escalates(job)) continue
      const next = await walk(row, job, plan, opts, deps)
      if (next !== row) {
        rows[i] = next
        changed = true
      }
    }
    return changed ? { exitCode: results.finalExitCode(rows.map(r => r.exit)), rows } : res
  }
}
