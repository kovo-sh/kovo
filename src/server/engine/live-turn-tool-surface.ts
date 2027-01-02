/**
 * The tool surface of one v9 live turn (`live-turn-driver.ts`): every provider schema the driver can offer, the ones a
 * turn is offered, and the counters of what it asked for.
 */
import type { Tool } from '@earendil-works/pi-ai'
import {
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  requestsCoordinatorTools,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
} from './coding-swarm/coordinator-tool-surface.ts'
import {
  CODING_SWARM_BASH_PI_TOOL,
  CODING_SWARM_END_TASK_PI_TOOL,
} from './coding-swarm/tool-surface.ts'
import type { Option7TurnRequest } from './engine-contracts.ts'
import { bumpTraceCounter, type V9TurnDriverDeps } from './live-turn-driver-deps.ts'

/** True for empty-tool turns whose prompts must never poison normal exploration turns. */
export function isOneShotPlannerRequest(
  req: Pick<Option7TurnRequest, 'asset' | 'toolNames'>,
): boolean {
  return req.toolNames.length === 0
}

/**
 * Provider tool schemas the live driver can offer: the coding swarm's `CODING_SWARM_TOOLS` surface plus every Coordinator
 * tool (`COORDINATOR_SWARM_TOOLS`), in provider shape. A turn is offered only the schemas it names, so worker sessions
 * (`bash`, `end_task`) keep a byte-identical tool list. `scripts/check-seam-reachability.ts` fails any element outside both lists
 * and any Coordinator schema missing here (`stripped_coordinator_tool`).
 */
export const OPTION7_PI_TOOLS: readonly Tool[] = [
  CODING_SWARM_BASH_PI_TOOL,
  CODING_SWARM_END_TASK_PI_TOOL,
  SPAWN_WORKER_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  FINISH_SCAN_PI_TOOL,
]
/** Live-trace counter: a turn requested a tool name with no `OPTION7_PI_TOOLS` schema (dropped from the provider turn). */
export const UNDECLARED_TOOL_DROPPED_COUNTER = 'swarm.turn.undeclared_tool_dropped'
/** Live-trace counter: a Coordinator session turn (its surface requested >= 1 `COORDINATOR_SWARM_TOOLS` schema). */
export const COORDINATOR_TURN_COUNTER = 'swarm.turn.coordinator_surface'

/** Turn request served by the live driver; `toolNames` are offered verbatim (`expand` admits only `false`). */
export interface Option7SurfaceTurnRequest extends Option7TurnRequest {
  readonly expand?: false
}
/** Provider tool schemas offered on one turn (`declared` schemas filtered by the turn surface; empty turn => none). */
export function option7ActiveTools(
  toolNames: readonly string[],
  declared: readonly Tool[] = OPTION7_PI_TOOLS,
): Tool[] {
  const allowed = new Set(toolNames)
  return declared.filter(t => allowed.has(t.name))
}

/** Count a turn's tool surface once per logical turn: Coordinator sessions and requested-but-undeclared tool names. */
export function noteToolSurface(deps: V9TurnDriverDeps, toolNames: readonly string[]): void {
  if (requestsCoordinatorTools(toolNames)) bumpTraceCounter(deps, COORDINATOR_TURN_COUNTER)
  const declared = new Set((deps.tools ?? OPTION7_PI_TOOLS).map(t => t.name))
  const dropped = toolNames.filter(n => !declared.has(n))
  if (dropped.length > 0) bumpTraceCounter(deps, UNDECLARED_TOOL_DROPPED_COUNTER, { dropped })
}
