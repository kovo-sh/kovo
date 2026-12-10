/**
 * The Universal Root Agent's model-facing control tools (C47-MWPI W0-S5; W1-S4 cutover): `spawn_worker`,
 * `wait_for_workers`, `message_worker` and `finish_scan`, in the provider (pi-ai `Tool`) shape. The list is
 * run-constant: it is offered whole even when the run's topology grants zero sub-workers (`max_children === 0`), so the
 * Root's tool prefix stays byte-identical across runs (KV-prefix invariance) and a full / solo topology is a clean host
 * refusal, never a missing tool.
 *
 * The schemas are defined ONCE, in `coordinator-tool-surface.ts` (`COORDINATOR_SWARM_TOOLS`, registered in
 * `OPTION7_PI_TOOLS`): the live turn driver offers schemas by wire name, so this module is the Root's view of that one
 * registered list, never a second definition. `spawn_worker` carries the worker `mode` (`audit` = egress-denied
 * read-only code audit; `verify` = live target verification through the host broker barrier) and `finish_scan`
 * requires an explicit `TerminalDisposition`.
 */
import type { Tool } from '@earendil-works/pi-ai'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  SPAWN_WORKER_PI_TOOL,
} from './coordinator-tool-surface.ts'

export {
  ROOT_TERMINAL_DISPOSITIONS,
  ROOT_WORKER_MODES,
  type RootWorkerMode,
} from './coordinator-tool-surface.ts'

/** `spawn_worker` (the registered schema). */
export const ROOT_SPAWN_WORKER_PI_TOOL: Tool = SPAWN_WORKER_PI_TOOL

/** `finish_scan` (the registered schema). */
export const ROOT_FINISH_SCAN_PI_TOOL: Tool = FINISH_SCAN_PI_TOOL

/** The Root Agent's control tools (static, run-constant list). */
export const ROOT_SWARM_TOOLS: readonly Tool[] = COORDINATOR_SWARM_TOOLS
