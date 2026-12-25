/**
 * Role binding of one coding-swarm session (C47-MWPI W1-S4, fused Universal Root Agent cutover). The production engine
 * boots ONE Root session from Turn 0 through the shared worker loop (`worker-loop.ts`); every sub-worker the Root
 * launches with `spawn_worker` runs the same loop as a `child`. This module holds the few role-dependent decisions so
 * the loop itself stays one code path:
 *
 *   - tools: the Root's list is `bash` + the run-constant Root control tools (`spawn_worker` stays offered even when
 *     `max_children === 0`: KV-prefix invariance); a child gets exactly `[bash]`;
 *   - board delivery: the Root reads every foreign board event; a child reads its O(N) scoped view
 *     (`SwarmBoard.readScopedDeltaFor`: confirmations, notes addressed to it, overlapping-area lifecycle), counted as
 *     `coding_swarm.board.scoped_delivery`;
 *   - control dispatch: Root control calls go to the run's `RootOrchestrator`; `spawn_worker` / `message_worker` /
 *     `stop_worker` are concurrent (several spawns in one turn fan out together), `wait_for_workers` / `finish_scan`
 *     stay ordered barriers; an accepted `finish_scan` ends the Root session (in-flight sub-workers are drained by the engine);
 *   - read boundary: `acknowledgeRoleDeliveries` tells the Root's orchestrator a turn was served with every earlier
 *     tool result in context (`noteRoleToolResult` / `wait_for_workers` deliveries: an unread one holds `finish_scan`);
 *   - `kovo-run`: every session runs the full Script API; the Root's own rounds count
 *     `coding_swarm.root.direct_kovo_run`;
 *   - narration: a tool-less Root reply is NEVER terminal (one `[host notice]` fact line is appended); a child's
 *     first prose-only reply is warned once (`WorkerTurnShape.endWarning`), its next one ends its session;
 *   - host facts: every Root `[host progress]` line carries the raw `active_children` / `max_children` /
 *     `proves_run` facts (`coding_swarm.root.host_facts_injected`); an Explorer's carries the raw source directories
 *     nobody has read yet (`coding_swarm.explorer.unread_dirs_injected`).
 */
import type { Tool } from '@earendil-works/pi-ai'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
} from './coordinator-tool-surface.ts'
import type { CoverageFacts } from './root-coverage-frontier.ts'
import type { RootOrchestrator } from './root-orchestration.ts'
import { renderRootFooterDelta, type RootFooterDeltaState } from './root-finish-telemetry.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard, SwarmBoardDelta } from './swarm-board.ts'
import type { SwarmLlmToolCall, SwarmLlmToolDef } from './swarm-llm-types.ts'
import {
  CODING_SWARM_TOOLS,
  codingSwarmCallScheduling,
  type CodingSwarmToolOutput,
  type ToolCallScheduling,
} from './tool-surface.ts'
import type { WorkerMode } from './worker-mode.ts'

/** What one session is: the run's Root (control tools + direct work) or a Root-spawned sub-worker. */
export type SwarmSessionRole =
  | {
      readonly kind: 'root'
      readonly orchestrator: RootOrchestrator
      /** The Root's assignment (`renderRootBrief`), closing its opening facts in every (checkpoint-reset) session. */
      readonly brief: string
    }
  | {
      readonly kind: 'child'
      /** The full, untruncated Root brief (`renderRootWorkerBrief`), closing its opening facts. */
      readonly brief: string
    }
  | {
      /** A child spawned as a `finder`: the same session, plus the run's unread source directories every turn. */
      readonly kind: 'explorer'
      readonly brief: string
      readonly coverage: SourceDirCoverage
    }

/** The run's source directories with no inspected module, beside the count of every one. */
type SourceDirCoverage = Pick<CoverageFacts, 'untouchedDirs' | 'sourceModulesProgress'>

/** The session role of a Root-spawned sub-worker. */
export function childRoleOf(
  mode: WorkerMode,
  brief: string,
  coverage: SourceDirCoverage,
): SwarmSessionRole {
  switch (mode) {
    case 'finder':
      return { kind: 'explorer', brief, coverage }
    case 'prover':
      return { kind: 'child', brief }
    default:
      return assertNever(mode, 'WorkerMode')
  }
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
    case 'child':
    case 'explorer':
      return CODING_SWARM_TOOLS
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/**
 * Board events after `cursor` the session has not seen: the Root reads every event another session posted; a child
 * reads its scoped view (each delivered event counted). The returned cursor is always the board head.
 */
export function unseenBoardEvents(
  s: { readonly board: SwarmBoard; readonly role: SwarmSessionRole; readonly workerId: string },
  cursor: number,
  counter: SwarmCounter,
): SwarmBoardDelta {
  const { board, role, workerId } = s
  switch (role.kind) {
    case 'root': {
      const delta = board.readDeltaSince(cursor)
      return { cursor: delta.cursor, events: delta.events.filter(e => e.workerId !== workerId) }
    }
    case 'child':
    case 'explorer': {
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
 * out together; `wait_for_workers` and `finish_scan` are ordered barriers (one at its index). An unknown name settles
 * as the orchestrator's usage error (ordered). Every non-control call keeps the bash scheduling.
 */
function rootControlScheduling(name: string): ToolCallScheduling {
  switch (name) {
    case SPAWN_WORKER_PI_TOOL.name:
    case MESSAGE_WORKER_PI_TOOL.name:
    case STOP_WORKER_PI_TOOL.name:
      return 'concurrent'
    case WAIT_FOR_WORKERS_PI_TOOL.name:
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
): Promise<RootControlResult | null> {
  if (role.kind !== 'root' || !isRootControl(role, call)) return null
  const out = await role.orchestrator.dispatch(call)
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
    case 'child':
    case 'explorer':
      return
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/**
 * An Explorer's ` · unread_dirs=<unread>/<total>` fact: every unread directory at the session's first line, later only
 * the ones read since `footer` (keyed by directory), so the appended text stays linear in the directory count.
 */
function unreadDirFacts(
  coverage: SourceDirCoverage,
  { prev }: RootFooterDeltaState,
): { readonly text: string; readonly footer: RootFooterDeltaState } {
  const unread = new Map(coverage.untouchedDirs().map(dir => [dir, dir]))
  const footer = { prev: unread }
  const read = [...prev.keys()].filter(dir => !unread.has(dir))
  const listed = [...unread.keys()].every(dir => prev.has(dir))
  if (listed && read.length === 0) return { text: '', footer }
  const { dirsTotal } = coverage.sourceModulesProgress()
  const dirs = listed ? ` (read since: ${read.join(', ')})` : `: ${[...unread.keys()].join(', ')}`
  return { text: ` · unread_dirs=${unread.size}/${dirsTotal}${dirs}`, footer }
}

/**
 * Role facts appended to the `[host progress]` line (`''` for a prover child), each against its session baseline
 * `footer` and returned with the next one: the Root's footer delta (`renderRootFooterDelta`), an Explorer's unread dirs.
 */
export function roleProgressFacts(
  role: SwarmSessionRole,
  counter: SwarmCounter,
  footer: RootFooterDeltaState,
): { readonly text: string; readonly footer: RootFooterDeltaState } {
  switch (role.kind) {
    case 'root': {
      counter('root.host_facts_injected')
      const delta = renderRootFooterDelta(role.orchestrator.hostFacts(), footer)
      return { text: delta.text === '' ? '' : ` · ${delta.text}`, footer: delta.state }
    }
    case 'child':
      return { text: '', footer }
    case 'explorer': {
      const facts = unreadDirFacts(role.coverage, footer)
      if (facts.text !== '') counter('explorer.unread_dirs_injected')
      return facts
    }
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** The fact line a tool-less reply appends (the session keeps looping); `null` = a child's reply (warned once, then final). */
export function narrationNotice(role: SwarmSessionRole): string | null {
  switch (role.kind) {
    case 'root':
      return role.orchestrator.narrationOnly().notice
    case 'child':
    case 'explorer':
      return null
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}
