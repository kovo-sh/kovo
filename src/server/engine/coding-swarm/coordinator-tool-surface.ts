/**
 * The Universal Root Agent's model-facing control-tool schemas (C43 W0; C47-MWPI W1-S4 cutover): `spawn_worker`
 * (`mode` verify | audit, default verify), `wait_for_workers`, `message_worker` and `finish_scan` (explicit `TerminalDisposition`),
 * in the provider (pi-ai `Tool`) shape the run's ONE live turn driver offers. These are the ONLY definitions:
 * `root-tool-surface.ts` is the Root's view of this same list, so the driver offers the Root its own schemas. Each schema is a static
 * const registered element-by-element in `OPTION7_PI_TOOLS` (`live-turn-driver.ts`), so a Root session served
 * through the seam LLM port sees its own tools instead of having them silently filtered out of the provider turn.
 *
 * Worker sessions request only `bash` and still receive exactly `[bash]` (byte-identical tool list, KV prefix
 * unchanged): the driver offers a declared schema only when the session asks for it by name.
 * `scripts/check-seam-reachability.ts` reads `COORDINATOR_SWARM_TOOLS` statically and fails when any of them is
 * missing from `OPTION7_PI_TOOLS` (`stripped_coordinator_tool`).
 *
 * Everything here is run-constant text: no route catalog, no framework vocabulary, no host bucketing.
 */
import type { Tool } from '@earendil-works/pi-ai'
import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'

/** Sub-worker modes: `audit` never reaches the target (egress denied); `verify` probes it through the broker. */
export type RootWorkerMode = 'audit' | 'verify'

export const ROOT_WORKER_MODES: readonly RootWorkerMode[] = ['audit', 'verify']

/**
 * The mode an omitted `spawn_worker.mode` resolves to: `verify` (full source + live probes + kernel prove). `audit`
 * is an explicit opt-in for a pure-static dive, so leads a worker finds are never stranded unprobed by default.
 */
export const DEFAULT_ROOT_WORKER_MODE: RootWorkerMode = 'verify'

/** Every `TerminalDisposition`, in schema order. */
export const ROOT_TERMINAL_DISPOSITIONS: readonly TerminalDisposition[] = [
  'verified',
  'inconclusive',
  'budget',
  'deadline',
]

/** `spawn_worker`: launch one sub-worker on a path-prefix area (refused with raw host facts when no slot is free). */
export const SPAWN_WORKER_PI_TOOL: Tool = {
  name: 'spawn_worker',
  description:
    'Launch one sub-worker on an area you chose. mode=verify (the default) reads source AND probes the live target ' +
    'and proves findings through the kernel; mode=audit (opt-in, rare) reads and analyses source only, with no target egress and no ' +
    'proofs. Areas are leases: an area overlapping a running worker area ' +
    '(path prefix) is refused. ' +
    'Refused with raw host facts (never an error) when every sub-worker slot is busy or the run grants none.',
  parameters: {
    type: 'object',
    properties: {
      mode: {
        type: 'string',
        enum: [...ROOT_WORKER_MODES],
        description: `Optional; omitted = ${DEFAULT_ROOT_WORKER_MODE}. audit only for a pure-static source dive.`,
      },
      area: {
        type: 'string',
        description: 'Repo-relative path prefix or short label the worker owns (its lease).',
      },
      brief: {
        type: 'string',
        description: 'What the worker should verify or rule out, with concrete starting points.',
      },
    },
    required: ['area', 'brief'],
    additionalProperties: false,
  },
}

/** `wait_for_workers`: next swarm event or a bounded host heartbeat (`SwarmWaitResult` JSON). */
export const WAIT_FOR_WORKERS_PI_TOOL: Tool = {
  name: 'wait_for_workers',
  description:
    'Block until the next swarm event (at once when one is pending or no worker is running), then return JSON ' +
    '{wokeOn, reports, workers}. wokeOn lists what woke it since your previous call: worker_exit, board_post (a ' +
    'worker board note), confirmed (a kernel confirmation) or heartbeat (bounded host timer). reports are workers ' +
    'settled since your previous call (each frees its slot); workers are live facts of every running worker. ' +
    'waitSec requests an earlier heartbeat.',
  parameters: {
    type: 'object',
    properties: {
      waitSec: {
        type: 'number',
        description: 'Optional positive seconds until an earlier host heartbeat.',
      },
    },
    required: [],
    additionalProperties: false,
  },
}

/** `message_worker`: append one note to a running worker's next turn (never rewrites its earlier history). */
export const MESSAGE_WORKER_PI_TOOL: Tool = {
  name: 'message_worker',
  description:
    'Post a targeted board note to a running worker. The worker reads it before its next turn. ' +
    'Refused with host facts when the worker is no longer running.',
  parameters: {
    type: 'object',
    properties: {
      workerId: { type: 'string', description: 'Id of the running worker (from spawn_worker).' },
      message: { type: 'string', description: 'The note to deliver.' },
    },
    required: ['workerId', 'message'],
    additionalProperties: false,
  },
}

/** `finish_scan`: end the scan with an explicit terminal disposition (in-flight workers are awaited). */
export const FINISH_SCAN_PI_TOOL: Tool = {
  name: 'finish_scan',
  description:
    `End the scan with an explicit disposition (${ROOT_TERMINAL_DISPOSITIONS.join(' | ')}). ` +
    'While budget and time remain, the first valid call returns raw [host facts] and leaves the scan open. ' +
    'The next valid call ends the scan and in-flight workers are awaited. A text-only reply keeps the scan open.',
  parameters: {
    type: 'object',
    properties: {
      disposition: {
        type: 'string',
        enum: [...ROOT_TERMINAL_DISPOSITIONS],
        description: 'Use verified when high-value areas have been proven or ruled out.',
      },
      summary: { type: 'string', description: 'What was covered, confirmed and left open.' },
    },
    required: ['disposition', 'summary'],
    additionalProperties: false,
  },
}

/** Every Coordinator tool schema (static list: the seam guard resolves each name and pins it into `OPTION7_PI_TOOLS`). */
export const COORDINATOR_SWARM_TOOLS: readonly Tool[] = [
  SPAWN_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  FINISH_SCAN_PI_TOOL,
]

/** True when a turn's requested tool surface includes any Coordinator tool (a Coordinator session). */
export function requestsCoordinatorTools(toolNames: readonly string[]): boolean {
  return COORDINATOR_SWARM_TOOLS.some(t => toolNames.includes(t.name))
}
