/**
 * The Universal Root Agent's model-facing control-tool schemas (C43 W0; C47-MWPI W1-S4 cutover): `spawn_worker`
 * (area + brief; optional on the Root's own judgment), `wait_for_workers`, `message_worker`, `stop_worker`, `finish_scan` (explicit
 * `TerminalDisposition`),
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

/**
 * Sub-worker modes, both on the full Script API (`kovo-run` probes and proves through the broker): `verify` works a
 * leased area probe-first; `audit` is the lease-free source-first lane that posts leads (`FCJ-DISPATCH-3`).
 */
export type RootWorkerMode = 'audit' | 'verify'

export const ROOT_WORKER_MODES: readonly RootWorkerMode[] = ['audit', 'verify']

/**
 * The mode an omitted `spawn_worker.mode` resolves to: `verify` (full source + live probes + kernel prove), so leads a
 * worker finds are never stranded unprobed by default. `audit` is a lease-free, source-first white-box worker whose
 * board leads verify workers prove.
 */
export const DEFAULT_ROOT_WORKER_MODE: RootWorkerMode = 'verify'

/** Orthogonal verification lenses a sub-worker can be focused on (its fixed paragraph rides its opening brief). */
export type SwarmLens = 'cross_tenant' | 'vertical_role' | 'state_mutation' | 'browser_client'

export const SWARM_LENSES: readonly SwarmLens[] = [
  'cross_tenant',
  'vertical_role',
  'state_mutation',
  'browser_client',
]

/** A verify lease's lens component: an omitted `spawn_worker.lens` leases the `general` lane. */
export type LeaseLens = SwarmLens | 'general'

/** Every `TerminalDisposition`, in schema order. */
export const ROOT_TERMINAL_DISPOSITIONS: readonly TerminalDisposition[] = [
  'verified',
  'inconclusive',
  'budget',
  'deadline',
]

/**
 * `spawn_worker`: launch one sub-worker on a path-prefix area (refused with raw host facts when no slot is free). The
 * schema offers no lens and no audit-vs-verify mode (DJBLH S2a: no forced lens or lane split); `root-orchestration.ts`
 * still parses both when a caller sends them.
 */
export const SPAWN_WORKER_PI_TOOL: Tool = {
  name: 'spawn_worker',
  description:
    'Launch one parallel sub-worker on an independent area while you investigate another (idle slots = spare wall). It reads ' +
    'source, probes the live target with kovo-run and proves findings through the kernel, like you. Its area is a ' +
    'path-prefix lease: one overlapping a running worker area is refused unless it is another slot of the same ' +
    'attempt group; when one attempt of a group confirms, the host posts that fact to its running siblings and you. ' +
    'Refused with raw host facts (never an error) when every sub-worker slot is busy or the run grants none. ' +
    'Brief one focused hypothesis: the worker reads the handler, probes its exact HTTP verb with kovo-run and ' +
    'settles each differential with a kovo.prove script (plain `kovo-run`, no flag).',
  parameters: {
    type: 'object',
    properties: {
      area: {
        type: 'string',
        description: 'Repo-relative path prefix or short label the worker covers (its lease).',
      },
      brief: {
        type: 'string',
        description:
          'The hypothesis to prove or rule out on the live wire (handler, HTTP verb, personas), with concrete ' +
          'starting points.',
      },
      lead: {
        type: 'integer',
        description:
          'Optional board seq of a kovo-board lead (#N) the worker follows up: any area for a lead that ' +
          'names a route, else one overlapping the lead area.',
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
    '{wokeOn, reports, workers, openLeadCount, openLeads, idleSurface}. wokeOn lists what woke it since your ' +
    'previous call: worker_exit, board_post (a worker board note), confirmed (a kernel confirmation) or heartbeat ' +
    '(bounded host timer). reports are workers settled since your previous call (each frees its slot), each ' +
    '{workerId, area, status, turns, wireHops, proves, confirmed, elapsedSec, summary}; workers are the raw live ' +
    'counters of every running worker, each {workerId, area, status, turns, wireHops, proves, confirmed, elapsedSec} ' +
    '(wireHops: host-recorded wire exchanges; proves: host-run prove rounds; confirmed: kernel ' +
    'confirmations so far). openLeadCount counts every kovo-board lead note posted so far (the host ' +
    'never marks a lead covered: judge that from reports and confirmations); openLeads lists only the leads posted ' +
    'since your previous call that no board update has shown you yet. idleSurface ' +
    '(slots idle) names the untouched surface: idleWorkerSlots, remainingWallSec, tier0Open, unprovedLive2xxOps, ' +
    'unprobedWriteRoutes (unprobed METHOD /template writes, live-2xx siblings first), noWriteSiblingOps ' +
    '(live-2xx GETs with their unsentWriteSiblings), unprobedRouteFamilies, unprobedRouteCount, routeCoverageFile, ' +
    'notFoundOnlyRoutes and thrashRoutes (with unsentWriteSiblings); while every slot is busy only noWriteSiblingOps ' +
    '(slots busy, else null). ' +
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

/** `stop_worker`: cancel one running worker through its own abort signal (siblings and the run keep going). */
export const STOP_WORKER_PI_TOOL: Tool = {
  name: 'stop_worker',
  description:
    'Cancel one running worker (e.g. a stuck or off-track one): its in-flight turn is aborted, it settles, its area ' +
    'lease frees, and its report arrives through wait_for_workers. Other workers and the scan keep running. ' +
    'Before cancelling, read its raw counters in wait_for_workers (status, turns, wireHops, proves, confirmed, ' +
    'elapsedSec): a worker still taking turns may be mid prove. The host enforces the wall deadline, so never stop a worker just to wrap up. ' +
    'Refused with host facts when the worker is no longer running.',
  parameters: {
    type: 'object',
    properties: {
      workerId: { type: 'string', description: 'Id of the running worker (from spawn_worker).' },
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
    '(active_children running or uncollected reports) or a wait_for_workers earlier in the same turn delivered new ' +
    'reports or leads: then it returns raw [host facts] and the scan stays open. Once budget or time is spent, in-flight workers are ' +
    'awaited. A text-only reply keeps the scan open. The host ends the scan at the wall deadline itself: never ' +
    'call it early while wall time and budget remain.',
  parameters: {
    type: 'object',
    properties: {
      disposition: {
        type: 'string',
        enum: [...ROOT_TERMINAL_DISPOSITIONS],
        description:
          'Use verified when high-value areas have been proven or ruled out (ruled out = an observed live wire ' +
          'differential, never a source reading): while runway remains, first check ' +
          'the untouched surface in [host progress] (dirs_touched, tier0_open, unprobed_route_families, ' +
          'unprobed_routes, unprobed_write_routes, no_write_sibling; route_coverage is the jq-able file of full lists).',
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
