/**
 * The Universal Root Agent's model-facing control tools (C47-MWPI W0-S5): `spawn_worker`, `wait_for_workers`,
 * `message_worker` and `finish_scan`, in the provider (pi-ai `Tool`) shape. The list is run-constant: it is offered
 * whole even when the run's topology grants zero sub-workers (`max_children === 0`), so the Root's tool prefix stays
 * byte-identical across runs (KV-prefix invariance) and a full / solo topology is a clean host refusal, never a
 * missing tool.
 *
 * `wait_for_workers` and `message_worker` are the SAME schemas the Coordinator offers (`coordinator-tool-surface.ts`):
 * their wire names are registered in `OPTION7_PI_TOOLS` and are never redefined here. `spawn_worker` adds the worker
 * `mode` (`audit` = egress-denied read-only code audit; `verify` = live target verification through the host broker
 * barrier) and `finish_scan` requires an explicit `TerminalDisposition`.
 *
 * Everything here is run-constant text: no route catalog, no framework vocabulary, no host bucketing.
 */
import type { Tool } from '@earendil-works/pi-ai'
import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import { MESSAGE_WORKER_PI_TOOL, WAIT_FOR_WORKERS_PI_TOOL } from './coordinator-tool-surface.ts'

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
export const ROOT_SPAWN_WORKER_PI_TOOL: Tool = {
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
        description: 'What the worker should verify or rule out, with concrete starting points.',
      },
    },
    required: ['mode', 'area', 'brief'],
    additionalProperties: false,
  },
}

/** `finish_scan`: end the scan with an explicit terminal disposition (in-flight workers are awaited). */
export const ROOT_FINISH_SCAN_PI_TOOL: Tool = {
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

/** The Root Agent's control tools (static, run-constant list). */
export const ROOT_SWARM_TOOLS: readonly Tool[] = [
  ROOT_SPAWN_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  ROOT_FINISH_SCAN_PI_TOOL,
]
