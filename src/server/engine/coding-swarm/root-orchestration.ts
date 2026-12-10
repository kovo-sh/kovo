/**
 * Universal Root Agent orchestration port (C47-MWPI W0-S5): the Turn-0 Root's control-tool semantics over the run's
 * ONE `SwarmBoard`, consumed by the Root session of the worker loop (`worker-loop.ts` via `root-session.ts`, W1-S4).
 * Host-owned facts only; the Root (an LLM) owns every decision about what to spawn, message, or finish.
 *
 *   - `spawn_worker({ mode, area, brief })`: `audit` (egress-denied code audit) or `verify` (live verification
 *     through the broker barrier) on a canonical path-prefix lease. When the topology grants no free sub-worker slot
 *     (`max_children === 0` included: the tool stays in the run-constant schema) or the area overlaps a held lease,
 *     the call is refused with ONE raw `[host facts]` line, never an error.
 *   - `wait_for_workers` / `message_worker`: the Coordinator's wire names; a message is a targeted board note the
 *     recipient reads through `SwarmBoard.readScopedDeltaFor` (O(N) delivery, never a full-board fan-out).
 *   - `finish_scan({ disposition, summary })`: the FIRST call gets ONE raw-fact reflection (never a loop or a cage)
 *     when `proves_run === 0` with budget and time left, or (`SAAS-EARLY-STOP-REFLECTION`) when `confirmed === 0`
 *     with untouched surface (`tier0_open > 0` or uninspected source modules) and more than half of both the spend
 *     budget and the run window left; any later call with an explicit `TerminalDisposition` is accepted at once.
 *     The reflection inlines raw frontier facts (the first `ROOT_REFLECTION_TIER0_LEADS` open tier-0 obligations and
 *     the first `ROOT_REFLECTION_SINK_LEADS` unprobed `$0` sink leads, in the ledger's frontier order) and states that
 *     the next explicit-disposition call is accepted, with no nudge either way (C49 Move 6A).
 *   - `hostFacts()`: the raw per-turn footer facts (children, proves and `confirmed` each split
 *     `(authz=<n> non_authz=<n>)` by the shared non-AuthZ oracle classifier, `tier0_open`,
 *     `source_modules=<inspected>/<total>`), appended to the Root's turn (never a prefix rewrite).
 *   - `narrationOnly()`: a tool-less Root turn is NEVER terminal: it yields one `[host notice]` fact line to append.
 *
 * Canonical lease areas live here because the Root's `spawn_worker` area IS the lease: `SwarmBoard.leaseConflict`
 * applies the same segment-prefix rule.
 */
import {
  resolveMaxSubWorkers,
  type ResolvedMaxSubWorkers,
} from '../../core/budgets/run-safety-budgets-workload.ts'
import type { KovoEngineConfig, TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-prompts.ts'
import {
  ROOT_FINISH_SCAN_PI_TOOL,
  ROOT_SPAWN_WORKER_PI_TOOL,
  ROOT_SWARM_TOOLS,
  ROOT_TERMINAL_DISPOSITIONS,
  ROOT_WORKER_MODES,
  type RootWorkerMode,
} from './root-tool-surface.ts'
import { MESSAGE_WORKER_PI_TOOL, WAIT_FOR_WORKERS_PI_TOOL } from './coordinator-tool-surface.ts'
import type { SwarmBoard } from './swarm-board.ts'
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'

// ---- Canonical path-prefix leases ----

/**
 * Canonical lease area: trimmed, `\` folded to `/`, empty and `.` segments dropped (`./src//api/` -> `src/api`).
 * `null` for an empty area or one that climbs out of the repo (`..`): such an area can never be leased.
 */
export function canonicalLeaseArea(raw: string): string | null {
  const segments = raw
    .trim()
    .replaceAll('\\', '/')
    .split('/')
    .filter(s => s !== '' && s !== '.')
  if (segments.length === 0 || segments.includes('..')) return null
  return segments.join('/')
}

/**
 * Two lease areas conflict when one is a whole-segment prefix of the other (`src/api` vs `src/api/users`, never
 * `src/api` vs `src/apiv2`). A non-canonical (legacy label) area compares by its trimmed text.
 */
export function leaseAreasOverlap(a: string, b: string): boolean {
  const sa = (canonicalLeaseArea(a) ?? a.trim()).split('/')
  const sb = (canonicalLeaseArea(b) ?? b.trim()).split('/')
  const shared = Math.min(sa.length, sb.length)
  for (let i = 0; i < shared; i += 1) if (sa[i] !== sb[i]) return false
  return true
}

// ---- Root orchestration port ----

/** One sub-worker the Root launched (the host binds `mode` to egress: `audit` never reaches the target). */
export interface RootWorkerSpec {
  readonly workerId: string
  readonly mode: RootWorkerMode
  /** Canonical lease area (held on the board until the worker stops). */
  readonly area: string
  readonly brief: string
}

/** Host capabilities behind the Root's control tools (bound by `coordinator-engine.ts` over the worker pool). */
export interface RootOrchestrationHost {
  /** Start one sub-worker session; a throw releases its lease and propagates (never swallowed). */
  launch(spec: RootWorkerSpec): void
  isRunning(workerId: string): boolean
  /** Running + queued sub-workers. */
  activeChildren(): number
  /** Next worker report / board event or a bounded host heartbeat, rendered as raw JSON facts. */
  waitForWorkers(waitSec: number | undefined): Promise<string>
  /** Kernel prove calls the run has made so far (any worker, any verdict). */
  provesRun(): OracleClassSplit
  /** Kernel-confirmed findings on the run board so far (floor + Root + sub-workers). */
  confirmed(): OracleClassSplit
  /** Coverage obligations still owed an attempt (`open` / `transient_error`), in the ledger's frontier order. */
  openFrontier(): RootOpenFrontier
  /** White-box source modules the run has inspected out of the seeded total (`0/0` when none are seeded). */
  sourceModulesProgress(): SourceModulesProgress
  spendUsd(): number
  elapsedSec(): number
  counter(name: string): void
}

/** A kernel tally split by the shared non-AuthZ oracle classifier (`isSwarmNonAuthzOracle`). */
export interface OracleClassSplit {
  readonly authz: number
  readonly nonAuthz: number
}

const splitTotal = (s: OracleClassSplit): number => s.authz + s.nonAuthz

/** `N (authz=A non_authz=B)`: the raw footer rendering of one split tally. */
const renderSplit = (s: OracleClassSplit): string =>
  `${splitTotal(s)} (authz=${s.authz} non_authz=${s.nonAuthz})`

/** One open coverage obligation as raw facts (a structural subset of the host ledger's obligation). */
export interface RootFrontierLead {
  readonly method: string
  readonly pathTemplate: string
  readonly oracleFamily: string
  /** Repo-relative handler / entrypoint file (`null` for black-box surfaces). */
  readonly handlerRef: string | null
}

/** The open frontier the Root's facts read (both lists complete, best tier first). */
export interface RootOpenFrontier {
  /** Tier-0 obligations still owed an attempt. */
  readonly tier0Open: readonly RootFrontierLead[]
  /** `$0` static sink-hypothesis obligations no worker has attempted yet. */
  readonly unprobedSinkLeads: readonly RootFrontierLead[]
}

/** Inspected vs seeded source modules (the white-box untouched-surface fact). */
export interface SourceModulesProgress {
  readonly inspected: number
  readonly total: number
}

/**
 * `SAAS-EARLY-STOP-REFLECTION (a)`: the `confirmed === 0` reflection needs MORE than this share of both the spend
 * budget and the run window still left (owner-approved policy share, not a scan ceiling).
 */
const ZERO_CONFIRMED_REFLECTION_MIN_LEFT_SHARE = 0.5

// kovo-cap: render:lane=root_reflection — leads inlined in the one-shot reflection; the rest render as `(+N more)`
// and count `root.reflection.<list>_truncated` (the full frontier stays on the host ledger).
const ROOT_REFLECTION_TIER0_LEADS = 10
// kovo-cap: render:lane=root_reflection
const ROOT_REFLECTION_SINK_LEADS = 3

const renderLead = (l: RootFrontierLead): string =>
  `${l.method} ${l.pathTemplate} oracle=${l.oracleFamily}` +
  (l.handlerRef === null ? '' : ` handler=${l.handlerRef}`)

export interface RootOrchestratorOptions {
  readonly cfg: Pick<KovoEngineConfig, 'budgetUsd' | 'deadlineMs' | 'concurrencyTopology'>
  /** The run's one board (leases, lifecycle, targeted messages). */
  readonly board: SwarmBoard
  readonly host: RootOrchestrationHost
  /** Board id the Root posts under. */
  readonly rootId: string
  readonly now: () => number
}

/** A Root control-tool result: text to append as the tool message, or the accepted terminal finish. */
export type RootToolOutcome =
  | { readonly kind: 'output'; readonly text: string }
  | {
      readonly kind: 'finished'
      readonly disposition: TerminalDisposition
      readonly summary: string
    }

/** A narration-only Root turn: always `continue`, with the one fact line to append. */
export interface RootNarrationOutcome {
  readonly kind: 'continue'
  readonly notice: string
}

type ToolArgs = Readonly<Record<string, unknown>>

const output = (text: string): RootToolOutcome => ({ kind: 'output', text })

/** Raw call arguments as an object (blank = zero-parameter call); a string is the usage error text. */
function rootToolArgs(call: SwarmLlmToolCall): ToolArgs | string {
  const { name, arguments: raw } = call.function
  if (raw.trim() === '') return {}
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch (err) {
    return `${name}: arguments are not valid JSON (${err instanceof Error ? err.message : String(err)})`
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return `${name}: arguments must be a JSON object`
  return Object.fromEntries(Object.entries(value))
}

const nonEmpty = (v: unknown): string | null =>
  typeof v === 'string' && v.trim() !== '' ? v.trim() : null

const isWorkerMode = (v: unknown): v is RootWorkerMode => ROOT_WORKER_MODES.some(m => m === v)
const isDisposition = (v: unknown): v is TerminalDisposition =>
  ROOT_TERMINAL_DISPOSITIONS.some(d => d === v)

/** The Root Agent's control-tool state machine (one per run; holds counters only, no per-worker buffers). */
export class RootOrchestrator {
  private readonly o: RootOrchestratorOptions
  private readonly topologyResolved: ResolvedMaxSubWorkers
  private spawned = 0
  private reflections = 0
  private finished: TerminalDisposition | null = null

  constructor(o: RootOrchestratorOptions) {
    this.o = o
    const { cfg } = o
    const remainingSec =
      cfg.deadlineMs === undefined ? undefined : Math.max(0, (cfg.deadlineMs - o.now()) / 1000)
    this.topologyResolved = resolveMaxSubWorkers(
      cfg.concurrencyTopology,
      cfg.budgetUsd,
      remainingSec,
      {
        RUN_WORKER_CONCURRENCY_DEFAULTS,
        RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
      },
    )
  }

  /** Resolved sub-worker topology (`maxChildren === 0` = solo Root; `spawn_worker` stays offered and refuses). */
  get topology(): ResolvedMaxSubWorkers {
    return this.topologyResolved
  }

  /** Accepted terminal disposition (`null` while the scan is still running). */
  get disposition(): TerminalDisposition | null {
    return this.finished
  }

  /** Dispatch one Root control-tool call (`bash` and every other tool stay with the caller's tool surface). */
  async dispatch(call: SwarmLlmToolCall): Promise<RootToolOutcome> {
    const name = call.function.name
    this.o.host.counter(`root.tool.${name}`)
    if (this.finished !== null)
      return output(`[host facts] finish_scan already accepted (disposition=${this.finished})`)
    const args = rootToolArgs(call)
    if (typeof args === 'string') return output(args)
    switch (name) {
      case ROOT_SPAWN_WORKER_PI_TOOL.name:
        return output(this.spawn(args))
      case WAIT_FOR_WORKERS_PI_TOOL.name:
        return output(await this.wait(args))
      case MESSAGE_WORKER_PI_TOOL.name:
        return output(this.message(args))
      case ROOT_FINISH_SCAN_PI_TOOL.name:
        return this.finishScan(args)
      default:
        return output(
          `unknown tool '${name}' (root tools: ${ROOT_SWARM_TOOLS.map(t => t.name).join(', ')})`,
        )
    }
  }

  /** Raw sub-worker, prove and coverage facts the Root's `[host progress]` line carries every turn (never a gate). */
  hostFacts(): string {
    const { host } = this.o
    const { maxChildren } = this.topologyResolved
    const modules = host.sourceModulesProgress()
    return [
      `active_children=${host.activeChildren()} max_children=${maxChildren}`,
      `proves_run=${renderSplit(host.provesRun())} confirmed=${renderSplit(host.confirmed())}`,
      `tier0_open=${host.openFrontier().tier0Open.length}`,
      `source_modules=${modules.inspected}/${modules.total}`,
    ].join(' ')
  }

  /** A tool-less (narration-only) Root turn is never a finish: append the returned notice and keep looping. */
  narrationOnly(): RootNarrationOutcome {
    const { o } = this
    o.host.counter('root.narration_only')
    const active = o.host.activeChildren()
    const elapsedSec = o.host.elapsedSec()
    const notice = renderNarrationOnlyNotice(
      {
        activeWorkers: active,
        idleSlots: Math.max(0, this.topologyResolved.maxChildren - active),
        spendUsd: o.host.spendUsd(),
        budgetUsd: o.cfg.budgetUsd,
        elapsedSec,
        windowSec: coordinatorWindowSec(elapsedSec, o.cfg.deadlineMs ?? null, o.now()),
      },
      {
        spawn: ROOT_SPAWN_WORKER_PI_TOOL.name,
        wait: WAIT_FOR_WORKERS_PI_TOOL.name,
        message: MESSAGE_WORKER_PI_TOOL.name,
        finish: ROOT_FINISH_SCAN_PI_TOOL.name,
      },
    )
    return { kind: 'continue', notice }
  }

  private spawn(args: ToolArgs): string {
    const { board, host } = this.o
    const brief = nonEmpty(args.brief)
    const rawArea = nonEmpty(args.area)
    if (!isWorkerMode(args.mode) || rawArea === null || brief === null)
      return `spawn_worker: mode (${ROOT_WORKER_MODES.join(' | ')}), area and brief are required non-empty strings`
    const area = canonicalLeaseArea(rawArea)
    if (area === null)
      return `spawn_worker: area '${rawArea}' is not a repo-relative path prefix or label (empty or '..')`
    const active = host.activeChildren()
    const { maxChildren } = this.topologyResolved
    if (active >= maxChildren) {
      host.counter('root.spawn.refused_full')
      return `[host facts] spawn_worker refused: active_children=${active} max_children=${maxChildren}`
    }
    const workerId = `w${this.spawned + 1}`
    const conflict = board.leaseConflict(workerId, area)
    if (conflict !== null || !board.claimArea(workerId, area)) {
      host.counter('root.spawn.refused_lease')
      const held = conflict === null ? `'${area}'` : `'${conflict.area}' held by ${conflict.owner}`
      return `[host facts] spawn_worker refused: area '${area}' overlaps lease ${held}`
    }
    this.spawned += 1
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    try {
      host.launch({ workerId, mode: args.mode, area, brief })
    } catch (err) {
      board.releaseArea(workerId, area)
      board.recordWorkerLifecycle(workerId, { phase: 'stopped', reason: 'launch_failed' })
      throw err
    }
    host.counter(`root.spawn.${args.mode}`)
    return `spawned ${workerId} mode=${args.mode} area='${area}'; active_children=${active + 1} max_children=${maxChildren}`
  }

  private async wait(args: ToolArgs): Promise<string> {
    const { waitSec } = args
    if (waitSec !== undefined && (typeof waitSec !== 'number' || !(waitSec > 0)))
      return 'wait_for_workers: waitSec must be a positive number'
    return this.o.host.waitForWorkers(waitSec)
  }

  private message(args: ToolArgs): string {
    const { board, host, rootId } = this.o
    const workerId = nonEmpty(args.workerId)
    const text = nonEmpty(args.message)
    if (workerId === null || text === null)
      return 'message_worker: workerId and message must be non-empty strings'
    if (!host.isRunning(workerId))
      return `[host facts] message_worker refused: ${workerId} is not running (active_children=${host.activeChildren()})`
    const event = board.postMessage(rootId, workerId, text)
    return `queued for ${workerId} as board #${event.seq}: delivered before its next turn`
  }

  private finishScan(args: ToolArgs): RootToolOutcome {
    const summary = nonEmpty(args.summary)
    if (!isDisposition(args.disposition) || summary === null)
      return output(
        `finish_scan: disposition (${ROOT_TERMINAL_DISPOSITIONS.join(' | ')}) and a non-empty summary are required`,
      )
    const reflection = this.reflection()
    if (reflection !== null) return output(reflection)
    this.finished = args.disposition
    this.o.host.counter(`root.finish.${args.disposition}`)
    return { kind: 'finished', disposition: args.disposition, summary }
  }

  /** More than `minLeftShare` of the spend budget is left (always `true` on an unbounded budget). */
  private budgetLeft(spend: number, minLeftShare: number): boolean {
    const budget = this.o.cfg.budgetUsd
    return !(budget > 0) || spend < budget * (1 - minLeftShare)
  }

  /**
   * Why the first `finish_scan` reflects once, or `null` (accept): `no_proves` on `proves_run === 0` with budget and
   * time left; `no_confirmed` on `confirmed === 0` with untouched surface (`tier0_open > 0` or uninspected source
   * modules) and more than `ZERO_CONFIRMED_REFLECTION_MIN_LEFT_SHARE` of both the budget and the run window left.
   */
  private reflectionReason(spend: number, secondsLeft: number | null): string | null {
    const { host } = this.o
    if (splitTotal(host.provesRun()) === 0 && this.budgetLeft(spend, 0) && secondsLeft !== 0)
      return 'no_proves'
    if (splitTotal(host.confirmed()) !== 0) return null
    const modules = host.sourceModulesProgress()
    if (host.openFrontier().tier0Open.length === 0 && modules.inspected >= modules.total)
      return null
    const share = ZERO_CONFIRMED_REFLECTION_MIN_LEFT_SHARE
    if (!this.budgetLeft(spend, share)) return null
    if (secondsLeft === null) return 'no_confirmed'
    const windowSec = host.elapsedSec() + secondsLeft
    return secondsLeft > windowSec * share ? 'no_confirmed' : null
  }

  /** ONE raw-fact reflection per run on the first `finish_scan` (`reflectionReason`); `null` = accept. */
  private reflection(): string | null {
    const { o } = this
    if (this.reflections > 0) return null
    const spend = o.host.spendUsd()
    const secondsLeft =
      o.cfg.deadlineMs === undefined
        ? null
        : Math.max(0, Math.round((o.cfg.deadlineMs - o.now()) / 1000))
    const reason = this.reflectionReason(spend, secondsLeft)
    if (reason === null) return null
    this.reflections += 1
    o.host.counter('root.finish.reflection')
    o.host.counter(`root.finish.reflection.${reason}`)
    const facts = [
      `spend=$${spend.toFixed(2)}/$${o.cfg.budgetUsd.toFixed(2)}`,
      `seconds_to_deadline=${secondsLeft ?? 'none'}`,
      this.hostFacts(),
    ]
    const frontier = o.host.openFrontier()
    const lines = [
      `[host facts] finish_scan not applied yet (one reflection per run): ${facts.join(' ')}`,
      this.leadsLine('tier0_open', frontier.tier0Open, ROOT_REFLECTION_TIER0_LEADS),
    ]
    if (frontier.unprobedSinkLeads.length > 0)
      lines.push(
        this.leadsLine(
          'unprobed_sink_leads',
          frontier.unprobedSinkLeads,
          ROOT_REFLECTION_SINK_LEADS,
        ),
      )
    lines.push('[host facts] the next finish_scan call with an explicit disposition is accepted.')
    return lines.join('\n')
  }

  /** `[host facts] <label>: <lead>; <lead> (+N more)` over the first `shown` leads (`none` when empty). */
  private leadsLine(label: string, leads: readonly RootFrontierLead[], shown: number): string {
    if (leads.length === 0) return `[host facts] ${label}: none`
    const head = leads.slice(0, shown).map(renderLead).join('; ')
    const omitted = leads.length - Math.min(shown, leads.length)
    if (omitted === 0) return `[host facts] ${label}: ${head}`
    this.o.host.counter(`root.reflection.${label}_truncated`)
    return `[host facts] ${label}: ${head} (+${omitted} more)`
  }
}
