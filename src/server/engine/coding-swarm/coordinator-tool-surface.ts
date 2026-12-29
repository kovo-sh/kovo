/**
 * The Universal Root Agent's model-facing control-tool schemas (C43 W0; C47-MWPI W1-S4 cutover): `spawn_worker`
 * (area + brief; optional on the Root's own judgment), `wait_for_workers`, `message_worker`, `stop_worker`, `finish_scan` (explicit
 * `TerminalDisposition`),
 * in the provider (pi-ai `Tool`) shape the run's ONE live turn driver offers. These are the ONLY definitions:
 * `root-tool-surface.ts` is the Root's view of this same list, so the driver offers the Root its own schemas. Each schema is a static
 * const registered element-by-element in `OPTION7_PI_TOOLS` (`live-turn-tool-surface.ts`), so a Root session served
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

/** Every `TerminalDisposition`, in schema order. */
export const ROOT_TERMINAL_DISPOSITIONS: readonly TerminalDisposition[] = [
  'verified',
  'inconclusive',
  'budget',
  'deadline',
]

/**
 * `spawn_worker`: launch one sub-worker on a path-prefix area (refused with raw host facts when no slot is free;
 * areas may overlap). The schema offers no lens and no mode (DJBLH S2a: the model decides the split): every worker it
 * launches explores its area and proves the leads it posts (`worker-mode.ts`).
 */
export const SPAWN_WORKER_PI_TOOL: Tool = {
  name: 'spawn_worker',
  description:
    'Launch one parallel area worker on an independent area while you investigate another (idle slots = spare wall). It ' +
    'has your bash tool, sweeps its area, posts kovo-board leads and proves each one itself in the same session. The ' +
    'host starts no worker on a lead: to have an open one proved, pass it as lead or prove it yourself. Areas of running ' +
    'workers may overlap. When one attempt of a group confirms, the host posts that fact to its running ' +
    'siblings and you. ' +
    'Refused with raw host facts (never an error) when every sub-worker slot is taken or the run grants none.',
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
          'What to sweep, with concrete starting points (directories, handlers, route families).',
      },
      lead: {
        type: 'integer',
        minimum: 1,
        description:
          'Omit for a plain area spawn; pass ONLY an existing kovo-board lead #N the worker should settle ' +
          'first',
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
    required: ['area', 'brief'],
    additionalProperties: false,
  },
}

/** `wait_for_workers`: next swarm event or a bounded host heartbeat (`SwarmWaitResult` JSON). */
export const WAIT_FOR_WORKERS_PI_TOOL: Tool = {
  name: 'wait_for_workers',
  description:
    'Block until the next swarm event (at once when one is pending or no worker is running), then return JSON ' +
    '{wokeOn, reports, workers, openLeadCount, openLeads, hostSummary}. wokeOn ' +
    'lists what woke it since your previous call: worker_exit, board_post (a worker board note other than a ' +
    'lead), confirmed (a kernel confirmation) or heartbeat ' +
    '(bounded host timer). reports are workers settled since your previous call (each frees its slot), each ' +
    '{workerId, area, status, turns, wireHops, proves, confirmed, elapsedSec, summary}; workers are the raw live ' +
    'counters of every running worker, the same fields without summary ' +
    '(wireHops: host-recorded wire exchanges; proves: host-run prove rounds; confirmed: kernel ' +
    'confirmations so far). openLeadCount counts the board leads open right now (not claimed, ' +
    'acquitted or confirmed); openLeads lists only the open leads posted, or given back by a stopped worker, ' +
    'since your previous call (a board update never repeats them). hostSummary ' +
    'is {activeChildren, maxChildren, liveRoutes (a count), getOnlyPaths ' +
    '(count of paths no state-changing method was sent to), unsentAllowedPaths (count of paths whose Allow header names a ' +
    'method nobody sent), routeCoverageFile (route-coverage.json: ' +
    'one raw row per operation, sent or not, and each such path), verbsSent (answered sends per HTTP method; ' +
    'an absent method was never sent), spendUsd, budgetUsd, secondsLeft, openWork (the open_work ' +
    'counts of [host progress]; null: nothing left), untriedServedWrites (writes answered 2xx that no prove was sent on), ' +
    'unreadSiblingDirs (directories of registered route handlers with source files no command or anchor named: dir, ' +
    'unreadCount, sample, served2xxRoutes: distinct operations with a handler there that this run saw answered 2xx, as ' +
    'spelled or under a mount the app named; 0: no 2xx answer was joined to the directory, never proof that it is ' +
    'unserved), unprovedServedReads (reads answered 2xx to a persona with no settled access prove there yet), ' +
    'singlePersonaServedOps (unproved operations never answered 2xx to two personas in the same state)}. ' +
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
      workerId: {
        type: 'string',
        description:
          'Id of the running worker (from spawn_worker, wait_for_workers or kovo-board leads).',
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
    'slot frees, and its report arrives through wait_for_workers. Other workers and the scan keep running. ' +
    'Before cancelling, read its raw counters in wait_for_workers (status, turns, wireHops, proves, confirmed, ' +
    'elapsedSec): a worker still taking turns may be mid prove. The host enforces the wall deadline, so never stop a worker just to wrap up. ' +
    'Refused with host facts when the worker is no longer running.',
  parameters: {
    type: 'object',
    properties: {
      workerId: {
        type: 'string',
        description: 'Id of the worker (from spawn_worker, wait_for_workers or kovo-board leads).',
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
    'not read yet (bash output, new reports or leads): then it returns raw [host facts], with undelivered results joined ' +
    'as wait_for_workers does, and the scan stays open. Once budget or time is spent, in-flight workers are ' +
    'awaited. A text-only reply keeps the scan open. The host ends the scan at the wall deadline itself. Finishing with ' +
    'idle worker slots while open_work ([host progress]) and runway remain leaves that surface untested; ' +
    'wait_for_workers hostSummary names it (untriedServedWrites, unreadSiblingDirs). With open_work empty, or no live ' +
    'session available, finishing at once is expected.',
  parameters: {
    type: 'object',
    properties: {
      disposition: {
        type: 'string',
        enum: [...ROOT_TERMINAL_DISPOSITIONS],
        description:
          'Use verified when high-value areas have been proven or ruled out (ruled out = an observed live wire ' +
          'differential, never a source reading): while runway remains, first check ' +
          'the open surface in [host progress] (open_work, open_leads, unproved_*, unsent_operations, refused_writes, ' +
          'anchored_dirs, live_routes; ' +
          'route_coverage is the jq-able file with one raw row per operation).',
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
  STOP_WORKER_PI_TOOL,
  FINISH_SCAN_PI_TOOL,
]

/** True when a turn's requested tool surface includes any Coordinator tool (a Coordinator session). */
export function requestsCoordinatorTools(toolNames: readonly string[]): boolean {
  return COORDINATOR_SWARM_TOOLS.some(t => toolNames.includes(t.name))
}
