/**
 * The Universal Root Agent's model-facing control-tool schemas (C43 W0; C47-MWPI W1-S4 cutover): `spawn_worker`
 * (`mode` audit | verify), `wait_for_workers`, `message_worker` and `finish_scan` (explicit `TerminalDisposition`),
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
    'Launch one sub-worker on an area you chose. mode=audit reads and analyses source only (no target egress); ' +
    'mode=verify probes the live target with kovo-run scripts and proves defects with kovo-run --prove (only host ' +
    'kernel verdicts count). Areas are leases: an area overlapping a running worker area (path prefix) is refused. ' +
    'Refused with raw host facts (never an error) when every sub-worker slot is busy or the run grants none.',
  parameters: {
    type: 'object',
    properties: {
      mode: { type: 'string', enum: [...ROOT_WORKER_MODES], description: 'audit or verify.' },
      area: {
        type: 'string',
        description: 'Repo-relative path prefix or short label the worker owns (its lease).',
      },
      brief: {
        type: 'string',
        description:
          'What the worker should verify or rule out, with concrete starting points and the persona pair or ' +
          'role contrast; with zero accounts, compare an unauthenticated control_arm against a variant_arm ' +
          'carrying an explicit identity header or cookie.',
      },
    },
    required: ['mode', 'area', 'brief'],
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

/** `finish_scan`: end the scan with an explicit terminal disposition (in-flight workers are awaited). */
export const FINISH_SCAN_PI_TOOL: Tool = {
  name: 'finish_scan',
  description:
    'End the scan with an explicit disposition: verified (high-value areas proven or ruled out), inconclusive, ' +
    'budget or deadline. In-flight workers are awaited first, never cut off.',
  parameters: {
    type: 'object',
    properties: {
      disposition: { type: 'string', enum: [...ROOT_TERMINAL_DISPOSITIONS] },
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
