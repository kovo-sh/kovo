/**
 * Role binding of one coding-swarm session (C47-MWPI W1-S4, fused Universal Root Agent cutover). The production engine
 * boots ONE Root session from Turn 0 through the shared worker loop (`worker-loop.ts`); every sub-worker the Root
 * launches with `spawn_worker` runs the same loop as a `child`. This module holds the few role-dependent decisions so
 * the loop itself stays one code path:
 *
 *   - tools: the Root's list is `bash` + the run-constant Root control tools (`spawn_worker` stays offered even when
 *     `max_children === 0`: KV-prefix invariance); a child gets exactly `[bash]`;
 *   - board delivery: the Root reads every foreign board event; a child reads its O(N) scoped view
 *     (`SwarmBoard.readScopedDeltaFor`: confirmations, notes addressed to it, overlapping-lease lifecycle), counted as
 *     `coding_swarm.board.scoped_delivery`;
 *   - control dispatch: Root control calls go to the run's `RootOrchestrator`; `spawn_worker` / `message_worker` /
 *     `stop_worker` are concurrent (several spawns in one turn fan out together), `wait_for_workers` / `finish_scan`
 *     stay ordered barriers; an accepted `finish_scan` ends the Root session (in-flight sub-workers are drained by the engine);
 *   - turn boundary: `beginRoleTurn` tells the Root's orchestrator a new LLM turn starts (a `wait_for_workers` delivery
 *     of an earlier turn is read; one in the same turn holds a paired `finish_scan`);
 *   - `kovo-run`: every session runs the full Script API (an `audit` child is no longer egress-blocked); the Root's own
 *     rounds count `coding_swarm.root.direct_kovo_run`, an audit child's split zero-egress vs egress;
 *   - narration: a tool-less Root reply is NEVER terminal (one `[host notice]` fact line is appended); a child's
 *     prose-only reply appends ONE raw-fact `[host notice]` while `unproved_signals` / `last_reject` is open and ends
 *     its session on the next consecutive one (or at once when nothing is open);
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
  WAIT_FOR_WORKERS_PI_TOOL,
  type RootWorkerMode,
} from './coordinator-tool-surface.ts'
import type { RootOrchestrator } from './root-orchestration.ts'
import { renderRootFooterDelta, type RootFooterDeltaState } from './root-finish-telemetry.ts'
import { isZeroEgressKovoRun } from './kovo-run-render.ts'
import { assertNever } from './seam-contracts.ts'
import type { WorkerActivity } from './worker-activity.ts'
import type { SwarmBoard, SwarmBoardDelta } from './swarm-board.ts'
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
      readonly kind: 'child'
      readonly mode: RootWorkerMode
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
    case 'child':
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
    case 'child': {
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
 * orchestrator (slot check, lease claim and launch / board post / child abort run without an await, ids assigned in call-index order), so a turn's spawns fan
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

/**
 * `kovo-run` telemetry (never a refusal: every session, `audit` children included, runs the full Script API): the
 * Root's own runs count `root.direct_kovo_run`; an audit child's runs count whether they could reach the target
 * (`worker.audit_kovo_run_egress`) or send zero requests (`--help`, `--prove <oracle> --dry-run`, `--premise`).
 */
export function countKovoRun(
  role: SwarmSessionRole,
  counter: SwarmCounter,
  argv: readonly string[],
): void {
  switch (role.kind) {
    case 'root':
      counter('root.direct_kovo_run')
      return
    case 'child':
      switch (role.mode) {
        case 'audit':
          counter(
            isZeroEgressKovoRun(argv)
              ? 'worker.audit_kovo_run_zero_egress'
              : 'worker.audit_kovo_run_egress',
          )
          return
        case 'verify':
          return
        default:
          return assertNever(role.mode, 'RootWorkerMode')
      }
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** A session starts a new LLM turn: the Root's orchestrator marks every earlier tool result read (`beginTurn`). */
export function beginRoleTurn(role: SwarmSessionRole): void {
  switch (role.kind) {
    case 'root':
      role.orchestrator.beginTurn()
      return
    case 'child':
      return
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/**
 * Role facts appended to the `[host progress]` line (`''` for a child: its own activity facts already ride it): the
 * Root's footer delta against its session baseline `footer` (`renderRootFooterDelta`), returned with the next baseline.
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
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}

/** The fact line a tool-less reply appends (the session keeps looping); `null` = a child's reply ends its session. */
export function narrationNotice(
  role: SwarmSessionRole,
  activity: Pick<WorkerActivity, 'proseReplyNotice'>,
  counter: SwarmCounter,
  runwayRemains: boolean,
): string | null {
  switch (role.kind) {
    case 'root':
      return role.orchestrator.narrationOnly().notice
    case 'child': {
      const notice = activity.proseReplyNotice({ mode: role.mode, runwayRemains })
      if (notice !== null) counter('worker.prose_reply_notice')
      return notice
    }
    default:
      return assertNever(role, 'SwarmSessionRole')
  }
}
