/**
 * The Universal Root Agent's model-facing control-tool schemas (C43 W0; C47-MWPI W1-S4 cutover): `spawn_worker`
 * (area + brief + duty; optional on the Root's own judgment), `message_worker`, `stop_worker`, `finish_scan` (explicit
 * `TerminalDisposition`),
 * in the provider (pi-ai `Tool`) shape the run's ONE live turn driver offers. These are the ONLY definitions:
 * `root-tool-surface.ts` is the Root's view of this same list, so the driver offers the Root its own schemas. Each schema is a static
 * const registered element-by-element in `OPTION7_PI_TOOLS` (`live-turn-tool-surface.ts`), so a Root session served
 * through the seam LLM port sees its own tools instead of having them silently filtered out of the provider turn.
 *
 * Worker sessions request only `bash` and `end_task` and receive exactly those (byte-identical tool list, KV prefix
 * unchanged): the driver offers a declared schema only when the session asks for it by name.
 * `scripts/check-seam-reachability.ts` reads `COORDINATOR_SWARM_TOOLS` statically and fails when any of them is
 * missing from `OPTION7_PI_TOOLS` (`stripped_coordinator_tool`).
 *
 * Everything here is run-constant text: no route catalog, no framework vocabulary, no host bucketing.
 */
import type { Tool } from '@earendil-works/pi-ai'
import type { TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import { renderWorkerEventsLegend } from './host-facts.ts'
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'
import { SUB_WORKER_DUTIES } from './worker-mode.ts'

/** Every `TerminalDisposition`, in schema order. */
export const ROOT_TERMINAL_DISPOSITIONS: readonly TerminalDisposition[] = [
  'verified',
  'inconclusive',
  'budget',
  'deadline',
]

/** How far one fork goes before the Root starts another: read in `fork_from` and in the Root's static head. */
export const FORK_REUSE_LINE =
  "One forked prover drains its auditor's sibling leads sequentially via `kovo-board leads --open` before it ends " +
  'its session; check `activeForks`, `claimedBy`, and `priorAttempts` in `[worker events]` before spawning another ' +
  'prover for the same auditor or lead.'

/**
 * `spawn_worker`: launch one sub-worker on a path-prefix area (refused with raw host facts when no slot is free;
 * areas may overlap). The schema offers no lens (DJBLH S2a: the model decides the split), only the worker's duty
 * (`worker-mode.ts`). It also documents how results come back.
 */
export const SPAWN_WORKER_PI_TOOL: Tool = {
  name: 'spawn_worker',
  description:
    'Launch one parallel sub-worker while you investigate something else (idle slots = spare wall). An auditor reads one ' +
    'area of /repos in depth and posts kovo-board leads; it sends no request. A prover takes the lead you pass, proves ' +
    "or acquits it live, then the related open ones in the same warm session. A prover on an auditor's lead opens on a copy " +
    "of that auditor's context, with the source it read; fork_from can name a prover too, and one worker can be " +
    'forked any number of times. ' +
    'The host starts no worker on a lead: to have an open one proved, pass it as lead or prove it yourself. Areas of ' +
    'running workers may overlap. When one attempt of a group confirms, the host posts that fact to its running ' +
    'siblings and you, and stops each sibling whose own lead that proof settles (its report says sibling_confirmed); ' +
    'the others keep going. ' +
    'Auditors and provers share the run worker pool (auditors leave at least one slot for a prover, and their slots free ' +
    'for provers as they finish). ' +
    'Refused with raw host facts (never an error) when every slot of its duty is taken or the run grants none. ' +
    renderWorkerEventsLegend(),
  parameters: {
    type: 'object',
    properties: {
      area: {
        type: 'string',
        description: 'Repo-relative path prefix or short label the worker covers.',
      },
      brief: {
        type: 'string',
        description:
          'What to do, with concrete starting points (directories, handlers, route families).',
      },
      duty: {
        type: 'string',
        enum: [...SUB_WORKER_DUTIES],
        description:
          'auditor only reads source and posts leads. prover proves live: the duty for any lead, fork_from or attempt, ' +
          'and for a black-box run, which has no source to read.',
      },
      lead: {
        type: 'integer',
        minimum: 1,
        description:
          'Omit for a plain area spawn; pass ONLY an existing kovo-board lead #N the prover should settle ' +
          'first',
      },
      fork_from: {
        type: 'string',
        description:
          'Optional, provers only: the auditor or prover (e.g. w3) whose context to open on. Omit it to use the auditor that posted lead. ' +
          'When an auditor has already read the target area, prefer fork_from or lead over a fresh prover. ' +
          FORK_REUSE_LINE,
      },
      attempt: {
        type: 'object',
        description:
          'Optional pass@k attempt: up to k workers of one group run independently on the same area.',
        properties: {
          group: { type: 'string', description: 'Attempt group label shared by the k attempts.' },
          k: { type: 'integer', minimum: 2, description: 'Parallel attempt slots of the group.' },
        },
        required: ['group', 'k'],
        additionalProperties: false,
      },
    },
    required: ['area', 'brief', 'duty'],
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
      workerId: {
        type: 'string',
        description:
          'Id of the running worker (from spawn_worker, [worker events] or kovo-board leads).',
      },
      message: { type: 'string', description: 'The note to deliver.' },
    },
    required: ['workerId', 'message'],
    additionalProperties: false,
  },
}

/** `stop_worker`: cancel one running worker through its own abort signal (siblings and the run keep going). */
export const STOP_WORKER_PI_TOOL: Tool = {
  name: 'stop_worker',
  description:
    'Cancel one running worker (e.g. a stuck or off-track one): its in-flight turn is aborted, it settles, its ' +
    'slot frees, and its report is pushed to you as [worker events]. Other workers and the scan keep running. ' +
    'Before cancelling, read its raw counters in the latest [worker events] (status, turns, wireHops, proves, ' +
    'confirmed, elapsedSec): a worker still taking turns may be mid prove. The host enforces the wall ' +
    'deadline, so never stop a worker just to wrap up. ' +
    'Refused with host facts when the worker is no longer running.',
  parameters: {
    type: 'object',
    properties: {
      workerId: {
        type: 'string',
        description: 'Id of the worker (from spawn_worker, [worker events] or kovo-board leads).',
      },
      reason: { type: 'string', description: 'Why it is stopped (recorded in its report).' },
    },
    required: ['workerId', 'reason'],
    additionalProperties: false,
  },
}

/** `finish_scan`: end the scan with an explicit terminal disposition (in-flight workers are awaited). */
export const FINISH_SCAN_PI_TOOL: Tool = {
  name: 'finish_scan',
  description:
    `End the scan with an explicit disposition (${ROOT_TERMINAL_DISPOSITIONS.join(' | ')}). ` +
    'A valid call ends the scan, except while budget and time remain and sub-worker results are still undelivered ' +
    '(active_children running or uncollected reports) or an earlier call in the same turn returned results you have ' +
    'not read yet (bash output): then it returns raw [host facts] and the scan stays open; each report is pushed to you ' +
    'as [worker events]. Once budget or time is spent, in-flight workers are awaited. A text-only reply never ends the ' +
    'scan: while active_children > 0 it waits at no cost for the next worker event; with active_children=0, call ' +
    'this tool to finish. The host ends the scan at the wall deadline itself. Finishing with ' +
    'idle worker slots while open_work ([host progress]) and runway remain leaves that surface untested; ' +
    'Read route_coverage for the full route list and [worker events] for changes (untriedServedWrites); [host facts] names unsent_mutating_ops.',
  parameters: {
    type: 'object',
    properties: {
      disposition: {
        type: 'string',
        enum: [...ROOT_TERMINAL_DISPOSITIONS],
        description:
          'Use verified when high-value areas have been proven or ruled out (ruled out = an observed live wire ' +
          'differential, never a source reading): while runway remains, first check ' +
          'the open surface in [host progress] (open_work, open_leads, unsent_operations, refused_writes, ' +
          'anchored_dirs, live_routes; ' +
          'route_coverage is the jq-able file with one raw row per operation) and the [host facts] lines under it ' +
          '(unproved_served_claims, route_files).',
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
  MESSAGE_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  FINISH_SCAN_PI_TOOL,
]

/** The arguments of a Root control call. */
export type RootToolArgs = Readonly<Record<string, unknown>>

/** Raw call arguments as an object (blank = zero-parameter call); a string is the usage error text. */
export function rootToolArgs(call: SwarmLlmToolCall): RootToolArgs | string {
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

/** A trimmed, non-blank string argument (`null`: anything else). */
export const nonEmpty = (v: unknown): string | null =>
  typeof v === 'string' && v.trim() !== '' ? v.trim() : null

/** True when a turn's requested tool surface includes any Coordinator tool (a Coordinator session). */
export function requestsCoordinatorTools(toolNames: readonly string[]): boolean {
  return COORDINATOR_SWARM_TOOLS.some(t => toolNames.includes(t.name))
}
