/**
 * The Coordinator's model-facing tool schemas (C43 W0): `spawn_worker`, `wait_for_workers`, `message_worker` and
 * `finish_scan`, in the provider (pi-ai `Tool`) shape the run's ONE live turn driver offers. Each schema is a static
 * const registered element-by-element in `OPTION7_PI_TOOLS` (`live-turn-driver.ts`), so a Coordinator session served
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

/** `spawn_worker`: launch one autonomous coding worker on a Coordinator-chosen area (refused, never thrown, when full). */
export const SPAWN_WORKER_PI_TOOL: Tool = {
  name: 'spawn_worker',
  description:
    'Launch one autonomous coding worker on an area you chose. It explores with rg/jq and kovo-run scripts and ' +
    'proves defects with kovo-run --prove (only host kernel verdicts count). Areas of concurrent workers must be ' +
    'distinct. Refused (never an error) when every adaptive worker slot is busy: call wait_for_workers, then spawn ' +
    'again.',
  parameters: {
    type: 'object',
    properties: {
      area: {
        type: 'string',
        description: 'Short unique label of the area (a source dir, route group or flow).',
      },
      goal: { type: 'string', description: 'What the worker should verify or rule out.' },
      startingHints: {
        type: 'array',
        items: { type: 'string' },
        description: 'Concrete starting points: file paths, handlers, live paths, ids, flows.',
      },
      personaHint: {
        type: 'string',
        description:
          'Configured persona pair or role contrast; with zero accounts, compare an unauthenticated ' +
          'control_arm against a variant_arm carrying an explicit identity header or cookie.',
      },
    },
    required: ['area', 'goal'],
    additionalProperties: false,
  },
}

/** `wait_for_workers`: next swarm event or a bounded host heartbeat with live worker facts. */
export const WAIT_FOR_WORKERS_PI_TOOL: Tool = {
  name: 'wait_for_workers',
  description:
    'Return reports of workers finished since your last check (waits for the next one when none has finished yet) ' +
    'plus new board events since your last cursor. Each report frees its slot for a follow-up worker. Returns at ' +
    'once with wokeOn slot_unlocked while more worker slots are free than your previous call reported. A physical ' +
    'host heartbeat also returns live worker facts; waitSec can request an earlier heartbeat.',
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
    'Send one note to a running worker; it is appended to that worker before its next turn (its earlier history is ' +
    'never rewritten). Refused when the worker is not running.',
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

/** `finish_scan`: end the scan once every high-value area is confirmed or verified (in-flight workers are awaited). */
export const FINISH_SCAN_PI_TOOL: Tool = {
  name: 'finish_scan',
  description:
    'End the scan once every high-value area is confirmed or verified secure. In-flight workers are awaited first, ' +
    'never cut off.',
  parameters: {
    type: 'object',
    properties: {
      summary: { type: 'string', description: 'What was covered, confirmed and left open.' },
    },
    required: ['summary'],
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
