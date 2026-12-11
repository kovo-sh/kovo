/**
 * Universal Root Agent orchestration port (C47-MWPI W0-S5): the Turn-0 Root's control-tool semantics over the run's
 * ONE `SwarmBoard`, consumed by the Root session of the worker loop (`worker-loop.ts` via `root-session.ts`, W1-S4).
 * Host-owned facts only; the Root (an LLM) owns every decision about what to spawn, message, or finish.
 *
 *   - `spawn_worker({ mode?, area, brief })`: `verify` (live verification through the broker barrier; the default
 *     when `mode` is omitted) or an explicit opt-in `audit` (egress-denied code audit) on a canonical path-prefix
 *     lease. When no sub-worker slot is free (`max_children === 0` included: the tool stays in the run-constant
 *     schema) or the area overlaps a held lease, the call is refused with ONE raw `[host facts]` line, never an error.
 *     `max_children` is live (Harness Law #2): the resolved topology, re-sized at every turn and spawn by the run's
 *     realized USD per agent-second (`resolveBurnBoundMaxSubWorkers`), so an expensive model funds fewer, deeper lanes.
 *   - `wait_for_workers` / `message_worker`: the Coordinator's wire names; a message is a targeted board note the
 *     recipient reads through `SwarmBoard.readScopedDeltaFor` (O(N) delivery, never a full-board fan-out).
 *   - `finish_scan({ disposition, summary })`: once the budget or the window is spent it is accepted at once (the
 *     host drains any sub-worker). While runway remains it is never applied with sub-workers running or settled
 *     reports `wait_for_workers` has not delivered (`uncollected_reports`): one raw `[host facts]` line instead. The
 *     FIRST call then gets ONE non-blocking raw-fact reflection whatever `proves_run` / `confirmed` say (C49 Move 6B:
 *     zero class or budget-share thresholds), inlining the `kovo-board lead` hand-offs no worker was spawned on since
 *     they were posted (`board_leads_unclaimed`, board order) ahead of the first `ROOT_REFLECTION_TIER0_LEADS` open
 *     tier-0 obligations (the ledger's frontier order), with no nudge either way (C49 Move 6A). G2: a later call gets
 *     ONE fresh non-terminal `[host facts]` delta when new lead hand-offs / worker reports landed since the previous
 *     reflection. ENGINE-STRESS-AUDIT (Reflex #19): on a bounded runway, every later call is held while tier-0
 *     obligations no prove ever attempted remain (`tier0_unattempted`, ledger `attempts === 0`): each hold restates
 *     the exact runway, those leads and the work since the previous call. Every settled attempt (any outcome, a
 *     transient error included) removes its obligation for good, so the hold shrinks monotonically with real work
 *     and never loops on a dead target; it is released once each tier-0 obligation was attempted, the remaining
 *     runway cannot fund ONE more prove at the run's realized per-prove cost, the runway spent since the last tier-0
 *     progress reaches the realized cost of attempting every unattempted one (`root-finish-runway.ts`: a declining
 *     Root never spins the hold into a loop), or the budget / window is spent (never a turn cap or a share cap).
 *     `disposition=verified` with `confirmed=0` and unresolved transport-error proves is refused toward `inconclusive`
 *     (a label honesty fact: `inconclusive` is always accepted, so this never holds the scan open).
 *   - `hostFacts()`: the raw per-turn footer facts (remaining runway `left=$<usd> (<pct>%) / <sec>s` read off the
 *     run's live, stall-credited deadline; `active_children` / `idle_worker_slots` / `max_children`; proves and
 *     `confirmed` each split
 *     `(authz=<n> non_authz=<n>)` by the shared non-AuthZ oracle classifier, `status_403=<n>/<sends> (<pct>%)` once
 *     any brokered send was answered HTTP 403 (a mostly-denied persona / surface is a pivot fact), `tier0_open`,
 *     `source_modules=<inspected>/<total>`), appended to the Root's turn (never a prefix rewrite).
 *   - `narrationOnly()`: a tool-less Root turn is NEVER terminal: it yields one `[host notice]` fact line to append.
 *
 * Canonical lease areas live here because the Root's `spawn_worker` area IS the lease: `SwarmBoard.leaseConflict`
 * applies the same segment-prefix rule.
 */
import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxSubWorkers,
  type LiveMaxSubWorkers,
  type RealizedAgentBurn,
  type ResolvedMaxSubWorkers,
} from '../../core/budgets/run-safety-budgets-workload.ts'
import type {
  KovoEngineConfig,
  ObligationOutcome,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-prompts.ts'
import {
  realizedProveRunway,
  renderFinishLedgerFacts,
  renderForbiddenShare,
  renderProveRunway,
  type ForbiddenShare,
  type ProveRunway,
  type RejectClassCount,
  type RunwayMark,
} from './root-finish-runway.ts'
import { renderPersonaAuth401Rate, type PersonaSendTally } from './persona-auth-401-rate.ts'
import { unattemptedTier0 } from './root-tier0-confirmed-dedup.ts'
import { renderPersonaExchanges, type PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  DEFAULT_ROOT_WORKER_MODE,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  ROOT_TERMINAL_DISPOSITIONS,
  ROOT_WORKER_MODES,
  SPAWN_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
  type RootWorkerMode,
} from './coordinator-tool-surface.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'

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
  /** Settled sub-worker reports `waitForWorkers` has not delivered to the Root yet. */
  uncollectedReports(): number
  /** Next worker report / board event or a bounded host heartbeat, rendered as raw JSON facts. */
  waitForWorkers(waitSec: number | undefined): Promise<string>
  /** Kernel prove calls the run has made so far (any worker, any verdict). */
  provesRun(): OracleClassSplit
  /** Kernel-confirmed findings on the run board so far (floor + Root + sub-workers). */
  confirmed(): OracleClassSplit
  /** Prove keys whose latest verdict is still a brokered-send transport failure (`ProveTransportErrorLedger`). */
  unresolvedTransportErrorProves(): number
  /** Reject codes more than one settled non-dry-run prove ended on, most frequent first (`ProveRejectTally`). */
  repeatedRejectClasses(): readonly RejectClassCount[]
  /** The run ledger's brokered sends and their HTTP 403 answers (`status_403` in `hostFacts`). */
  forbiddenShare(): ForbiddenShare
  /** Host-attested authenticated personas' brokered sends and HTTP 401 answers (`persona_auth_401_rate`). */
  authenticatedPersonaSends(): readonly PersonaSendTally[]
  /** Every configured persona's brokered sends in roster order, `0`s included (`persona_exchanges`). */
  personaExchanges(): readonly PersonaExchangeCount[]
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
  /** Ledger obligation key (`coverageObligationKey`). */
  readonly key: string
  /** Confirmed obligation key that minted this `variant_sweep` row (`null`: not a post-confirm sweep). */
  readonly parentKey: string | null
  readonly method: string
  readonly pathTemplate: string
  readonly oracleFamily: string
  /** Repo-relative handler / entrypoint file (`null` for black-box surfaces). */
  readonly handlerRef: string | null
  /** Settled attempts on the obligation (`0`: no prove ever attempted it; a transient error still counts one). */
  readonly attempts: number
  /** Ledger outcome (`open` / `transient_error` on the pending frontier). */
  readonly outcome: ObligationOutcome
}

/** The open frontier the Root's facts read (complete, best tier first). */
export interface RootOpenFrontier {
  /** Tier-0 obligations still owed an attempt. */
  readonly tier0Open: readonly RootFrontierLead[]
}

/** Inspected vs seeded source modules (the white-box untouched-surface fact). */
export interface SourceModulesProgress {
  readonly inspected: number
  readonly total: number
}

// kovo-cap: render:lane=root_reflection — leads inlined in the one-shot reflection; the rest render as `(+N more)`
// and count `root.reflection.<list>_truncated` (the full frontier stays on the host ledger).
const ROOT_REFLECTION_TIER0_LEADS = 10
// kovo-cap: render:lane=root_reflection — unclaimed board leads inlined in the one-shot reflection; the rest render as
// `(+N more)` and count `root.reflection.board_leads_unclaimed_truncated` (every lead stays on the board).
const ROOT_REFLECTION_BOARD_LEADS = 10

/** A `kovo-board lead` note (the board's explicit `lead` audience). */
type BoardLead = Extract<SwarmBoardEvent, { readonly kind: 'note'; readonly audience: 'lead' }>

const renderBoardLead = (l: BoardLead): string =>
  `#${l.seq} (${l.workerId}) -> ${l.targetArea}: ${l.text}`

/**
 * Lead hand-offs no worker has been spawned on since they were posted (no later `spawned` lifecycle event on an
 * overlapping area), in board order: a structural board fact, never a text or keyword read.
 */
function unclaimedBoardLeads(events: readonly SwarmBoardEvent[]): BoardLead[] {
  let open: BoardLead[] = []
  for (const e of events) {
    if (e.kind === 'note' && e.audience === 'lead') open.push(e)
    else if (e.kind === 'lifecycle' && e.phase === 'spawned') {
      const { area } = e
      open = open.filter(l => !leaseAreasOverlap(l.targetArea, area))
    }
  }
  return open
}

/**
 * Realized USD per agent-second since the Root started (Harness Law #2 live burn): agent-seconds integrate
 * `1 + active_children` over host-clock samples taken at every Root tool call and footer. Two numbers, no buffers.
 */
class AgentBurnMeter {
  private readonly host: RootOrchestrationHost
  private readonly spend0: number
  private lastSec: number
  private lastAgents = 1
  private agentSec = 0

  constructor(host: RootOrchestrationHost) {
    this.host = host
    this.spend0 = host.spendUsd()
    this.lastSec = host.elapsedSec()
  }

  /** Fold the wall clock since the previous sample at the previous agent count, then re-read the agent count. */
  sample(): void {
    const sec = this.host.elapsedSec()
    if (sec > this.lastSec) this.agentSec += (sec - this.lastSec) * this.lastAgents
    this.lastSec = Math.max(this.lastSec, sec)
    this.lastAgents = 1 + this.host.activeChildren()
  }

  burn(): RealizedAgentBurn {
    const spent = this.host.spendUsd() - this.spend0
    if (!(spent > 0) || !(this.agentSec > 0)) return { kind: 'unmeasured' }
    return { kind: 'measured', usdPerAgentSec: spent / this.agentSec }
  }
}

const renderLead = (l: RootFrontierLead): string =>
  `${l.method} ${l.pathTemplate} oracle=${l.oracleFamily}` +
  (l.handlerRef === null ? '' : ` handler=${l.handlerRef}`)

export interface RootOrchestratorOptions {
  /** The engine config: its `deadlineMs` is re-read on every fact (a live, stall-credited read on the live seam). */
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

/** Board head + dispatch / prove / frontier counts the previous reflection or hold showed the Root. */
interface ReflectionSnapshot {
  readonly cursor: number
  readonly proves: number
  readonly spawned: number
  readonly tier0Unattempted: number
}

/** The Root Agent's control-tool state machine (one per run; holds counters only, no per-worker buffers). */
export class RootOrchestrator {
  private readonly o: RootOrchestratorOptions
  private readonly topologyResolved: ResolvedMaxSubWorkers
  private readonly burnMeter: AgentBurnMeter
  private spawned = 0
  /** Host snapshot the previous reflection or hold showed (`null`: none yet); a delta needs a moved snapshot. */
  private reflected: ReflectionSnapshot | null = null
  /** Spend / wall clock at the last tier-0 progress (set by the reflection): the start of the idle runway. */
  private tier0Progress: RunwayMark | null = null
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
    this.burnMeter = new AgentBurnMeter(o.host)
  }

  /**
   * Resolved sub-worker topology at boot (`maxChildren === 0` = solo Root; `spawn_worker` stays offered and refuses):
   * the upper bound the live burn-rate sizing (`liveMaxChildren`) never exceeds.
   */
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
    this.burnMeter.sample()
    if (this.finished !== null)
      return output(`[host facts] finish_scan already accepted (disposition=${this.finished})`)
    const args = rootToolArgs(call)
    if (typeof args === 'string') return output(args)
    switch (name) {
      case SPAWN_WORKER_PI_TOOL.name:
        return output(this.spawn(args))
      case WAIT_FOR_WORKERS_PI_TOOL.name:
        return output(await this.wait(args))
      case MESSAGE_WORKER_PI_TOOL.name:
        return output(this.message(args))
      case FINISH_SCAN_PI_TOOL.name:
        return this.finishScan(args)
      default:
        return output(
          `unknown tool '${name}' (root tools: ${COORDINATOR_SWARM_TOOLS.map(t => t.name).join(', ')})`,
        )
    }
  }

  /** Raw sub-worker, prove and coverage facts the Root's `[host progress]` line carries every turn (never a gate). */
  hostFacts(): string {
    const { host } = this.o
    this.burnMeter.sample()
    const { maxChildren } = this.liveMaxChildren()
    const modules = host.sourceModulesProgress()
    const active = host.activeChildren()
    return [
      this.runwayFact(host.spendUsd(), this.secondsLeft()),
      `active_children=${active} idle_worker_slots=${Math.max(0, maxChildren - active)} max_children=${maxChildren}`,
      `proves_run=${renderSplit(host.provesRun())} confirmed=${renderSplit(host.confirmed())}` +
        this.transportFact() +
        renderForbiddenShare(host.forbiddenShare()) +
        renderPersonaExchanges(host.personaExchanges()) +
        targetSurfaceCollapseFact(this.o.board, n => host.counter(n)),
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
        idleSlots: Math.max(0, this.liveMaxChildren().maxChildren - active),
        spendUsd: o.host.spendUsd(),
        budgetUsd: o.cfg.budgetUsd,
        elapsedSec,
        windowSec: coordinatorWindowSec(elapsedSec, o.cfg.deadlineMs ?? null, o.now()),
      },
      {
        spawn: SPAWN_WORKER_PI_TOOL.name,
        wait: WAIT_FOR_WORKERS_PI_TOOL.name,
        message: MESSAGE_WORKER_PI_TOOL.name,
        finish: FINISH_SCAN_PI_TOOL.name,
      },
    )
    return { kind: 'continue', notice }
  }

  private spawn(args: ToolArgs): string {
    const { board, host } = this.o
    const brief = nonEmpty(args.brief)
    const rawArea = nonEmpty(args.area)
    const mode = args.mode === undefined ? DEFAULT_ROOT_WORKER_MODE : args.mode
    if (!isWorkerMode(mode) || rawArea === null || brief === null)
      return (
        `spawn_worker: mode (${ROOT_WORKER_MODES.join(' | ')}) is optional (default ${DEFAULT_ROOT_WORKER_MODE}); ` +
        'area and brief are required non-empty strings'
      )
    const area = canonicalLeaseArea(rawArea)
    if (area === null)
      return `spawn_worker: area '${rawArea}' is not a repo-relative path prefix or label (empty or '..')`
    const active = host.activeChildren()
    const { maxChildren, bound } = this.liveMaxChildren()
    if (active >= maxChildren) {
      host.counter('root.spawn.refused_full')
      if (bound === 'topology')
        return `[host facts] spawn_worker refused: active_children=${active} max_children=${maxChildren}`
      host.counter('root.spawn.refused_burn_rate')
      return (
        `[host facts] spawn_worker refused: active_children=${active} max_children=${maxChildren} ` +
        `(burn-rate sized: ${this.burnFact()} topology_max_children=${this.topologyResolved.maxChildren})`
      )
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
      host.launch({ workerId, mode, area, brief })
    } catch (err) {
      board.releaseArea(workerId, area)
      board.recordWorkerLifecycle(workerId, { phase: 'stopped', reason: 'launch_failed' })
      throw err
    }
    host.counter(`root.spawn.${mode}`)
    return `spawned ${workerId} mode=${mode} area='${area}'; active_children=${active + 1} max_children=${maxChildren}`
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
    const refusal = this.verifiedRefusal(args.disposition)
    if (refusal !== null) return output(refusal)
    const held = this.heldFinish()
    if (held !== null) return output(held)
    this.finished = args.disposition
    this.o.host.counter(`root.finish.${args.disposition}`)
    return { kind: 'finished', disposition: args.disposition, summary }
  }

  /** ` transport_error_unresolved=<n>` when any prove key still ends in a transport failure (else empty). */
  private transportFact(): string {
    const n = this.o.host.unresolvedTransportErrorProves()
    return n === 0 ? '' : ` transport_error_unresolved=${n}`
  }

  /** `verified` with zero confirmations while transport-failed proves stay unresolved is refused (`inconclusive`). */
  private verifiedRefusal(disposition: TerminalDisposition): string | null {
    const { host } = this.o
    if (disposition !== 'verified' || splitTotal(host.confirmed()) !== 0) return null
    const unresolved = host.unresolvedTransportErrorProves()
    if (unresolved === 0) return null
    host.counter('root.finish.verified_refused_transport_error')
    return (
      `[host facts] finish_scan disposition=verified refused: confirmed=0 transport_error_unresolved=${unresolved} ` +
      '(those proves never reached the target); disposition=inconclusive is accepted.'
    )
  }

  /** Live sub-worker ceiling: the resolved topology, re-sized by the realized per-agent burn over the live runway. */
  private liveMaxChildren(): LiveMaxSubWorkers {
    const budget = this.o.cfg.budgetUsd
    const budgetLeftUsd =
      budget > 0 && Number.isFinite(budget) ? Math.max(0, budget - this.o.host.spendUsd()) : null
    return resolveBurnBoundMaxSubWorkers(this.topologyResolved, this.burnMeter.burn(), {
      budgetLeftUsd,
      secondsLeft: this.secondsLeft(),
    })
  }

  /** Raw realized-burn fact for a burn-rate-sized refusal. */
  private burnFact(): string {
    const burn = this.burnMeter.burn()
    return burn.kind === 'measured'
      ? `usd_per_agent_sec=${burn.usdPerAgentSec.toPrecision(3)}`
      : 'usd_per_agent_sec=unmeasured'
  }

  /** Seconds to the run deadline (`null`: no deadline). */
  private secondsLeft(): number | null {
    const { deadlineMs } = this.o.cfg
    return deadlineMs === undefined
      ? null
      : Math.max(0, Math.round((deadlineMs - this.o.now()) / 1000))
  }

  /** Any spend budget is left (always `true` on an unbounded budget). */
  private budgetLeft(spend: number): boolean {
    const budget = this.o.cfg.budgetUsd
    return !(budget > 0) || spend < budget
  }

  /** Raw remaining runway: `left=$<usd> (<pct>%) / <sec>s` (`unbounded` budget, `none` deadline). */
  private runwayFact(spend: number, secondsLeft: number | null): string {
    const budget = this.o.cfg.budgetUsd
    const time = secondsLeft === null ? 'none' : `${secondsLeft}s`
    if (!(budget > 0) || !Number.isFinite(budget)) return `left=unbounded / ${time}`
    const left = Math.max(0, budget - spend)
    return `left=$${left.toFixed(2)} (${Math.round((left / budget) * 100)}%) / ${time}`
  }

  /** Telemetry label of the reflection's raw state (a counter suffix only, never a gate). */
  private reflectionLabel(): string {
    const { host } = this.o
    if (splitTotal(host.provesRun()) === 0) return 'no_proves'
    return splitTotal(host.confirmed()) === 0 ? 'no_confirmed' : 'confirmed'
  }

  /** Why a `finish_scan` is not applied yet (`null` = accept): a spent runway always accepts. */
  private heldFinish(): string | null {
    const spend = this.o.host.spendUsd()
    const secondsLeft = this.secondsLeft()
    if (!this.budgetLeft(spend) || secondsLeft === 0) return null
    return this.childrenInFlight() ?? this.reflection(spend, secondsLeft)
  }

  /** Sub-workers still running or settled reports not yet delivered: their results never reached the Root. */
  private childrenInFlight(): string | null {
    const { host } = this.o
    const uncollected = host.uncollectedReports()
    if (host.activeChildren() === 0 && uncollected === 0) return null
    host.counter('root.finish.refused_children_in_flight')
    return (
      `[host facts] finish_scan not applied: sub-worker results not delivered yet ` +
      `(uncollected_reports=${uncollected}; ${WAIT_FOR_WORKERS_PI_TOOL.name} delivers them): ${this.hostFacts()}`
    )
  }

  /**
   * The first `finish_scan` while budget and time remain gets ONE raw-fact reflection (no class or budget-share
   * threshold); a later one is weighed against the unattempted tier-0 frontier and the work since (`delta`).
   */
  private reflection(spend: number, secondsLeft: number | null): string | null {
    const { o } = this
    const { cursor, events } = o.board.readDeltaSince(0)
    const frontier = o.host.openFrontier()
    const now: ReflectionSnapshot = {
      cursor,
      proves: splitTotal(o.host.provesRun()),
      spawned: this.spawned,
      tier0Unattempted: unattemptedTier0(frontier, o.host).length,
    }
    if (this.reflected !== null) return this.delta(this.reflected, now, events, frontier)
    this.reflected = now
    this.tier0Progress = this.mark()
    o.host.counter('root.finish.reflection')
    o.host.counter(`root.finish.reflection.${this.reflectionLabel()}`)
    const boardLeads = unclaimedBoardLeads(events)
    return [
      `[host facts] finish_scan not applied yet (one reflection per run): ${this.runwayFacts(spend, secondsLeft)}`,
      ...(boardLeads.length === 0 ? [] : [this.boardLeadsLine(boardLeads)]),
      this.leadsLine('tier0_open', frontier.tier0Open, ROOT_REFLECTION_TIER0_LEADS),
      this.ledgerFacts(events, frontier),
      this.nextFinishLine(
        now,
        'the next finish_scan call with an explicit disposition is accepted.',
      ),
    ].join('\n')
  }

  /**
   * A later `finish_scan`: held while unattempted tier-0 obligations remain on a bounded runway that still funds one
   * more prove at the realized per-prove cost; otherwise a non-terminal `[host facts]` delta only when new lead
   * hand-offs or worker reports (board events past the previous cursor the Root did not post itself) landed.
   */
  private delta(
    previous: ReflectionSnapshot,
    now: ReflectionSnapshot,
    events: readonly SwarmBoardEvent[],
    frontier: RootOpenFrontier,
  ): string | null {
    const { o } = this
    const newLeads = unclaimedBoardLeads(events).filter(l => l.seq > previous.cursor)
    const reports = events.filter(e => e.seq > previous.cursor && e.workerId !== o.rootId).length
    if (now.tier0Unattempted < previous.tier0Unattempted) this.tier0Progress = this.mark()
    if (now.tier0Unattempted > 0 && this.runwayBounded()) {
      const runway = this.proveRunway(now.tier0Unattempted)
      if (runway.release === null)
        return this.tier0Hold(
          previous,
          now,
          reports,
          frontier,
          runway,
          this.ledgerFacts(events, frontier),
        )
      o.host.counter(`root.finish.accepted_${runway.release}`)
    }
    if (newLeads.length === 0 && reports === 0) return null
    this.reflected = now
    o.host.counter('root.finish.reflection_delta')
    const since = reports === 0 ? '' : ` (board #${previous.cursor + 1}..#${now.cursor})`
    return [
      `[host facts] finish_scan not applied yet (delta since the previous reflection): ${this.hostFacts()} ` +
        `worker_reports_since=${reports}${since}`,
      ...(newLeads.length === 0 ? [] : [this.boardLeadsLine(newLeads)]),
      this.ledgerFacts(events, frontier),
      this.nextFinishLine(
        now,
        'the next finish_scan call with an explicit disposition is accepted unless these facts move.',
      ),
    ].join('\n')
  }

  /** A held `finish_scan`: tier-0 obligations no prove attempted yet, the exact runway and the work since the last. */
  private tier0Hold(
    previous: ReflectionSnapshot,
    now: ReflectionSnapshot,
    reports: number,
    frontier: RootOpenFrontier,
    runway: ProveRunway,
    ledgerFacts: string,
  ): string {
    const { host } = this.o
    this.reflected = now
    host.counter('root.finish.refused_tier0_unattempted')
    const unattempted = unattemptedTier0(frontier, host)
    const since =
      `proves_since=${now.proves - previous.proves} spawns_since=${now.spawned - previous.spawned} ` +
      `worker_reports_since=${reports} ` +
      `tier0_attempted_since=${Math.max(0, previous.tier0Unattempted - now.tier0Unattempted)}`
    return [
      `[host facts] finish_scan not applied: tier0_unattempted=${now.tier0Unattempted} ` +
        `(since the previous finish_scan: ${since}): elapsed_sec=${host.elapsedSec()} ` +
        `${this.runwayFacts(host.spendUsd(), this.secondsLeft())} ${renderProveRunway(runway)}`,
      this.leadsLine('tier0_unattempted', unattempted, ROOT_REFLECTION_TIER0_LEADS),
      ledgerFacts,
      `[host facts] a reflection or a ${FINISH_SCAN_PI_TOOL.name} call attempts no obligation; each one above ` +
        `stays unattempted until a prove settles it (directly or through a ${SPAWN_WORKER_PI_TOOL.name} verify worker).`,
      this.tier0HeldLine(now.tier0Unattempted),
    ].join('\n')
  }

  /** Unexploited runway (unclaimed leads, agent-side tier-0 rejects, repeated codes) + mostly-401 personas. */
  private ledgerFacts(events: readonly SwarmBoardEvent[], frontier: RootOpenFrontier): string {
    const { host } = this.o
    const unclaimed = unclaimedBoardLeads(events).map(l => l.seq)
    const facts = {
      unclaimed,
      tier0Open: frontier.tier0Open,
      repeated: host.repeatedRejectClasses(),
    }
    const auth401 = renderPersonaAuth401Rate(host.authenticatedPersonaSends())
    const ledger = renderFinishLedgerFacts(facts, name => host.counter(name))
    return auth401 === null ? ledger : `${ledger}\n${auth401}`
  }

  /** When the next `finish_scan` is applied, given the unattempted tier-0 frontier. */
  private nextFinishLine(now: ReflectionSnapshot, accepted: string): string {
    if (now.tier0Unattempted === 0 || !this.runwayBounded()) return `[host facts] ${accepted}`
    return this.tier0HeldLine(now.tier0Unattempted)
  }

  private tier0HeldLine(unattempted: number): string {
    return (
      `[host facts] tier0_unattempted=${unattempted}: finish_scan is applied once every tier-0 obligation was ` +
      'attempted, the runway left cannot fund one more prove at the realized usd_per_prove / sec_per_prove, or ' +
      'the runway spent since the last tier-0 attempt reaches tier0_unattempted_cost.'
    )
  }

  /** The realized per-prove cost against the runway left and the idle runway (raw telemetry, no share or turn cap). */
  private proveRunway(tier0Unattempted: number): ProveRunway {
    const { cfg } = this.o
    const mark = this.mark()
    return realizedProveRunway({
      ...mark,
      budgetUsd: cfg.budgetUsd,
      secondsLeft: this.secondsLeft(),
      tier0Unattempted,
      since: this.tier0Progress ?? mark,
    })
  }

  private mark(): RunwayMark {
    const { host } = this.o
    return {
      spendUsd: host.spendUsd(),
      elapsedSec: host.elapsedSec(),
      provesRun: splitTotal(host.provesRun()),
    }
  }

  /** `spend=$<usd>/$<budget> seconds_to_deadline=<n|none> <host facts>`. */
  private runwayFacts(spend: number, secondsLeft: number | null): string {
    const { o } = this
    return [
      `spend=$${spend.toFixed(2)}/$${o.cfg.budgetUsd.toFixed(2)}`,
      `seconds_to_deadline=${secondsLeft ?? 'none'}`,
      this.hostFacts(),
    ].join(' ')
  }

  /**
   * The runway measurably drains: a deadline, or a finite budget the run's spend has started to consume. An
   * unbounded budget, or one an unpriced / `$0` model never draws down, with no deadline is never held for tier-0.
   */
  private runwayBounded(): boolean {
    const budget = this.o.cfg.budgetUsd
    const drains = budget > 0 && Number.isFinite(budget) && this.o.host.spendUsd() > 0
    return drains || this.o.cfg.deadlineMs !== undefined
  }

  /** `[host facts] board_leads_unclaimed=<n>: <lead>; <lead> (+N more)` (worker hand-offs, ahead of the frontier). */
  private boardLeadsLine(leads: readonly BoardLead[]): string {
    const label = 'board_leads_unclaimed'
    const head = leads.slice(0, ROOT_REFLECTION_BOARD_LEADS).map(renderBoardLead).join('; ')
    const omitted = leads.length - Math.min(ROOT_REFLECTION_BOARD_LEADS, leads.length)
    if (omitted > 0) this.o.host.counter(`root.reflection.${label}_truncated`)
    const more = omitted === 0 ? '' : ` (+${omitted} more)`
    return `[host facts] ${label}=${leads.length}: ${head}${more}`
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
