/**
 * Role binding of one coding-swarm session (C47-MWPI W1-S4, fused Universal Root Agent cutover). The production engine
 * boots ONE Root session from Turn 0 through the shared worker loop (`worker-loop.ts`); every sub-worker the Root
 * launches with `spawn_worker` runs the same loop as a `subworker`. This module holds the few role-dependent decisions so
 * the loop itself stays one code path:
 *
 *   - tools: the Root's list is `bash` + the run-constant Root control tools (`spawn_worker` stays offered even when
 *     `max_children === 0`: KV-prefix invariance); a child gets exactly `[bash]`;
 *   - board delivery: the Root reads every foreign board event no other channel already gives it (`isRootDelta`:
 *     every lead as it is posted, never a worker's lifecycle); a child reads its O(N) scoped view
 *     (`SwarmBoard.readScopedDeltaFor`: confirmations, notes addressed to it, overlapping-area lifecycle), counted as
 *     `coding_swarm.board.scoped_delivery`;
 *   - control dispatch: Root control calls go to the run's `RootOrchestrator`; `spawn_worker` / `message_worker` /
 *     `stop_worker` are concurrent (several spawns in one turn fan out together), `finish_scan`
 *     stays an ordered barrier; an accepted `finish_scan` ends the Root session (in-flight sub-workers are drained by the engine);
 *   - read boundary: `acknowledgeRoleDeliveries` tells the Root's orchestrator a turn was served with every earlier
 *     tool result in context (`noteRoleToolResult`: an unread one holds `finish_scan`);
 *   - `kovo-run`: every session runs the full Script API; the Root's own rounds count
 *     `coding_swarm.root.direct_kovo_run`;
 *   - worker events: settled reports and silent workers are pushed as one `user` message with frontier changes
 *     (`renderWorkerEvents`);
 *   - narration: a tool-less Root reply is NEVER terminal (`afterReply`): it yields to running workers (the session parks
 *     until one has something for it), else one `[host notice]` fact line is appended; a child's first prose-only reply
 *     is warned once (`WorkerTurnShape.endWarning`), its next one ends its session;
 *   - host facts: every Root `[host progress]` line carries the raw `active_children` / `max_children` /
 *     `proves_run` facts (`coding_swarm.root.host_facts_injected`).
 */
import type { Tool } from '@earendil-works/pi-ai'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
} from './coordinator-tool-surface.ts'
import type {
  RootDecisionSink,
  RootEventPush,
  RootEventsPort,
  RootOrchestrator,
} from './root-orchestration.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  type RootFooterDeltaState,
} from './root-finish-telemetry.ts'
import type { RootFrontier } from './root-surface-facts.ts'
import { FRESH_OPEN_WORK, renderRootOpenWork, type RootOpenWork } from './root-open-work-lines.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard, SwarmBoardDelta, SwarmBoardEvent } from './swarm-board.ts'
import type { SwarmLlmToolCall, SwarmLlmToolDef } from './swarm-llm-types.ts'
import {
  CODING_SWARM_TOOLS,
  codingSwarmCallScheduling,
  type CodingSwarmToolOutput,
  type ToolCallScheduling,
} from './tool-surface.ts'

/** What one session is: the run's Root (control tools + direct work) or a Root-spawned sub-worker. */
export type SwarmSessionRole =
  | {
      readonly kind: 'root'
      readonly orchestrator: RootOrchestrator
      /** The Root's assignment (`renderRootBrief`), closing its opening facts in every (checkpoint-reset) session. */
      readonly brief: string
    }
  | {
      readonly kind: 'subworker'
      /** The full, untruncated Root brief (`renderRootWorkerBrief`), closing its opening facts. */
      readonly brief: string
    }

/** Run counter sink recording `coding_swarm.<name>`. */
export type SwarmCounter = (name: string, delta?: number) => void

const toToolDef = (t: Tool): SwarmLlmToolDef => ({
  type: 'function',
  function: {
    name: t.name,
    description: t.description,
    parameters: Object.fromEntries(Object.entries(t.parameters)),
  },
})

/** Run-constant Root tool list: `bash` + every Root control schema (all registered in `OPTION7_PI_TOOLS`). */
export const ROOT_SESSION_TOOLS: readonly SwarmLlmToolDef[] = Object.freeze([
  ...CODING_SWARM_TOOLS,
  ...COORDINATOR_SWARM_TOOLS.map(toToolDef),
])

const ROOT_CONTROL_NAMES: ReadonlySet<string> = new Set(COORDINATOR_SWARM_TOOLS.map(t => t.name))

const isRootControl = (role: SwarmSessionRole, call: SwarmLlmToolCall): boolean =>
  role.kind === 'root' && ROOT_CONTROL_NAMES.has(call.function.name)

/** The run-constant tool list of a session (byte-identical on every turn of the role). */
export function sessionTools(role: SwarmSessionRole): readonly SwarmLlmToolDef[] {
  switch (role.kind) {
    case 'root':
      return ROOT_SESSION_TOOLS
    case 'subworker':
      return CODING_SWARM_TOOLS
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** The session a board view is read for. */
interface BoardReader {
  readonly board: SwarmBoard
  readonly role: SwarmSessionRole
  readonly workerId: string
}

/**
 * Whether a board event reaches the running Root as a board line. Only a worker's lifecycle would repeat another channel
 * (the `spawn_worker` answer, then its pushed report; `active_children` in between). A lead arrives as it is posted, so
 * the Root can spawn a prover on it while its poster still reads source.
 */
function isRootDelta(e: SwarmBoardEvent): boolean {
  switch (e.kind) {
    case 'confirmed':
      return true
    case 'lifecycle':
      return false
    case 'note':
      switch (e.audience) {
        case 'board':
        case 'worker':
        case 'fact':
        case 'all_workers':
        case 'attempt_group':
        case 'lead':
          return true
        default:
          return assertNever(e, 'SwarmNoteAudience')
      }
    default:
      return assertNever(e, 'SwarmBoardEvent')
  }
}

const foreignEventsOf = ({ board, workerId }: BoardReader, cursor: number): SwarmBoardDelta => {
  const delta = board.readDeltaSince(cursor)
  return { cursor: delta.cursor, events: delta.events.filter(e => e.workerId !== workerId) }
}

/**
 * The board a session opens on. A checkpointed Root's fresh context holds none of its earlier turns, so nothing is
 * redundant there: it reads every event another session posted.
 */
export function openingBoardEvents(s: BoardReader, counter: SwarmCounter): SwarmBoardDelta {
  switch (s.role.kind) {
    case 'root':
      return foreignEventsOf(s, 0)
    case 'subworker':
      return unseenBoardEvents(s, 0, counter)
    default:
      return assertNever(s.role, 'SwarmSessionRole')
  }
}

/**
 * Board events after `cursor` the running session has not seen: the Root reads another session's by `isRootDelta`; a
 * child reads its scoped view (each delivered event counted). The returned cursor is always the board head.
 */
export function unseenBoardEvents(
  s: BoardReader,
  cursor: number,
  counter: SwarmCounter,
): SwarmBoardDelta {
  const { board, role, workerId } = s
  switch (role.kind) {
    case 'root': {
      const delta = foreignEventsOf(s, cursor)
      return { cursor: delta.cursor, events: delta.events.filter(isRootDelta) }
    }
    case 'subworker': {
      const delta = board.readScopedDeltaFor(workerId, cursor)
      if (delta.events.length > 0) counter('board.scoped_delivery', delta.events.length)
      return delta
    }
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/**
 * Root control scheduling: `spawn_worker` / `message_worker` / `stop_worker` settle synchronously inside the
 * orchestrator (slot check, attempt-slot claim and launch / board post / child abort run without an await,
 * ids assigned in call-index order), so a turn's spawns fan
 * out together; `finish_scan` is an ordered barrier (at its index). An unknown name settles
 * as the orchestrator's usage error (ordered). Every non-control call keeps the bash scheduling.
 */
function rootControlScheduling(name: string): ToolCallScheduling {
  switch (name) {
    case SPAWN_WORKER_PI_TOOL.name:
    case MESSAGE_WORKER_PI_TOOL.name:
    case STOP_WORKER_PI_TOOL.name:
      return 'concurrent'
    case FINISH_SCAN_PI_TOOL.name:
    default:
      return 'ordered'
  }
}

export function sessionCallScheduling(
  role: SwarmSessionRole,
  call: SwarmLlmToolCall,
): ToolCallScheduling {
  return isRootControl(role, call)
    ? rootControlScheduling(call.function.name)
    : codingSwarmCallScheduling(call)
}

/** One Root control call's tool output; `finished` once `finish_scan` was accepted. */
export interface RootControlResult {
  readonly output: CodingSwarmToolOutput
  readonly finished: boolean
}

/** Dispatch a Root control call to the run's orchestrator; `null` = not a control call (the bash surface serves it). */
export async function dispatchRootControl(
  role: SwarmSessionRole,
  call: SwarmLlmToolCall,
  decided: RootDecisionSink,
): Promise<RootControlResult | null> {
  if (role.kind !== 'root' || !isRootControl(role, call)) return null
  const out = await role.orchestrator.dispatch(call, decided)
  switch (out.kind) {
    case 'output':
      return { output: { exitCode: 0, text: out.text }, finished: false }
    case 'finished': {
      const text = `finish_scan accepted: disposition=${out.disposition}\n${out.summary}`
      return { output: { exitCode: 0, text }, finished: true }
    }
    default:
      return assertNever(out, 'RootToolOutcome')
  }
}

/** `kovo-run` telemetry (never a refusal): the Root's own runs count `root.direct_kovo_run`. */
export function countKovoRun(role: SwarmSessionRole, counter: SwarmCounter): void {
  if (role.kind === 'root') counter('root.direct_kovo_run')
}

/** One committed tool result of the current turn: a Root's non-control result is unread until its next served turn. */
export function noteRoleToolResult(role: SwarmSessionRole, call: SwarmLlmToolCall): void {
  if (role.kind === 'root' && !isRootControl(role, call)) role.orchestrator.noteToolResult()
}

/** A turn was served with every earlier tool result in context: the Root's orchestrator marks each delivery read. */
export function acknowledgeRoleDeliveries(role: SwarmSessionRole): void {
  switch (role.kind) {
    case 'root':
      role.orchestrator.acknowledgeDeliveries()
      return
    case 'subworker':
      return
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** What a session was already shown of its per-turn role facts. */
export interface RoleProgressState {
  readonly footer: RootFooterDeltaState
  readonly openWork: RootOpenWork
}

/** A fresh session's baseline: its first `[host progress]` line carries every fact. */
export const FRESH_ROLE_PROGRESS: RoleProgressState = {
  footer: FRESH_ROOT_FOOTER,
  openWork: FRESH_OPEN_WORK,
}

/**
 * Role facts appended to the `[host progress]` line, against what the session was already shown (`state`) and returned
 * with the next one: the Root's footer delta (`renderRootFooterDelta`) and, under it, its named open work
 * (`renderRootOpenWork`); `''` for a sub-worker.
 */
export function roleProgressFacts(
  role: SwarmSessionRole,
  counter: SwarmCounter,
  state: RoleProgressState,
): { readonly text: string; readonly state: RoleProgressState } {
  switch (role.kind) {
    case 'root': {
      counter('root.host_facts_injected')
      const footer = renderRootFooterDelta(role.orchestrator.footerSegments(), state.footer)
      const openWork = role.orchestrator.openWork()
      const named = renderRootOpenWork(openWork, state.openWork)
      return {
        text: `${footer.text === '' ? '' : ` · ${footer.text}`}${named}`,
        state: { footer: footer.state, openWork },
      }
    }
    case 'subworker':
      return { text: '', state }
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** The fact line a tool-less reply appends (the session keeps looping); `null` = a child's reply (warned once, then final). */
export function narrationNotice(role: SwarmSessionRole): string | null {
  switch (role.kind) {
    case 'root':
      return role.orchestrator.narrationOnly().notice
    case 'subworker':
      return null
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** The Root's worker events; `null` for a sub-worker, which has no workers. */
export function workerEventsOf(role: SwarmSessionRole): RootEventsPort | null {
  switch (role.kind) {
    case 'root':
      return role.orchestrator.workerEvents
    case 'subworker':
      return null
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** What a session does after a prose-only reply. */
export type AfterReply =
  /** A child's: warned once, then final. */
  | { readonly kind: 'may_end' }
  /** Workers owe the Root something: the next boundary pushes what has settled, or parks until something does. */
  | { readonly kind: 'await_workers' }
  /** Nothing is running or unread: say that the scan is still open. */
  | { readonly kind: 'notice'; readonly text: string }

export function afterReply(role: SwarmSessionRole): AfterReply {
  const events = workerEventsOf(role)
  if (events?.hasUncollectedEvents()) return { kind: 'await_workers' }
  if (role.kind === 'root' && events?.hasActiveChildren()) {
    role.orchestrator.yieldToWorkers()
    return { kind: 'await_workers' }
  }
  const notice = narrationNotice(role)
  return notice === null
    ? { kind: 'may_end' }
    : { kind: 'notice', text: `${notice} The scan stays open until finish_scan.` }
}

/** Park a Root whose last turn yielded to its workers until they have something for it (`$0`: no model call). */
export async function parkIfYielded(role: SwarmSessionRole, signal: AbortSignal): Promise<void> {
  if (role.kind === 'root' && role.orchestrator.takeYield())
    await role.orchestrator.workerEvents.parkUntilEvent(signal)
}

/** One push as the Root reads it: whole reports, changed frontier entries, and the full coverage pointer. */
export function renderWorkerEvents(b: RootEventPush, prior: RootFrontier | null = null): string {
  const added = new Map<keyof RootFrontier, readonly string[]>()
  const removed = new Map<keyof RootFrontier, readonly string[]>()
  for (const key of Object.keys(b.frontier) as (keyof RootFrontier)[]) {
    const before = new Set(prior?.[key])
    const after = new Set(b.frontier[key])
    const entered = [...after].filter(row => !before.has(row))
    const left = [...before].filter(row => !after.has(row))
    if (entered.length > 0) added.set(key, entered)
    if (left.length > 0) removed.set(key, left)
  }
  return [
    `[worker events ${b.batchId}] reports=${b.reports.length} running=${b.workers.length}`,
    ...b.reports.map(r => `report ${JSON.stringify(r)}`),
    ...b.quietWorkers.map(q => `quiet_worker=${q.workerId} silent_sec=${q.silentSec}`),
    ...b.workers.map(w => `running ${JSON.stringify(w)}`),
    ...b.openLeads.map(l => `open_lead ${JSON.stringify(l)}`),
    ...(added.size > 0 ? [`frontier_added ${JSON.stringify(Object.fromEntries(added))}`] : []),
    ...(removed.size > 0
      ? [`frontier_removed ${JSON.stringify(Object.fromEntries(removed))}`]
      : []),
    ...(b.routeCoverageFile === null ? [] : [`route_coverage=${b.routeCoverageFile}`]),
  ].join('\n')
}
