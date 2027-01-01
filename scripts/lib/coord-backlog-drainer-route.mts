/**
 * Feeder lane and dispatch-backend routing for the coord-backlog drainer. Local Codex (`sol-fast`, CODEX-LOCAL-ONLY)
 * takes mechanical non-kernel work only while the probed pool holds a `local` node that can host a Codex job
 * (`canHost`: lifecycle `online`, probe online, `codex` CLI present); a headless pool (no such node, or
 * `local.disabled: true` in compute-pool.json) routes that work to remote Opus instead of parking it
 * on a pool that can never place it. An approved wave job's explicit model is the plan's own choice and is never
 * rewritten here (a codex / agy model runs on `local`, every other dispatch model remote).
 */
import type { BacklogItem } from './coord-backlog.mts'
import { LOCAL_DEMAND, REMOTE_DEMAND } from './coord-backlog-drainer-capacity.mts'
import type { CapacityDemand } from './coord-backlog-drainer-capacity.mts'
import type { WaveReadyJob } from '../wave-ledger.mts'
import { isLocalCliModel } from './dispatch-agy.mts'

/** The tracks the drainer may pull from the backlog. */
export const APPROVED_TRACKS: ReadonlySet<string> = new Set([
  'c60',
  'c61',
  'c63',
  'c64',
  'c65',
  'c66',
  'c67',
  'qa',
  'infra',
  'gate-speed',
  'recall',
  'proof-gt',
  'kernel-refactor',
  'slow-test',
  'adt-debt',
  'port-optionality',
])
/** Tracks whose non-kernel work is mechanical (Codex `sol-fast` when `local` is online). */
const MECHANICAL_TRACKS = new Set(['c61', 'infra', 'gate-speed'])
/** Lane 3: mechanical non-security debt that offloads to idle `local` (`sol-fast`) unless kernel-leased. */
const LOCAL_OFFLOAD_TRACKS = new Set(['slow-test', 'adt-debt', 'port-optionality'])
/** merge-train-failure-classes files repeat-failure rows as `source: merge-train` + this `ref` prefix. */
const MERGE_FAILURE_SOURCE = 'merge-train'
const MERGE_FAILURE_REF_PREFIX = 'merge-train-failure-class:'

/**
 * Feeder lanes in priority order: 1 `wave` (approved wave-ledger jobs), 2 `backlog` (every other row), 3 `offload`
 * (mechanical debt), then `deferred` (transient merge-failure-class rows, only after real work).
 */
export type FeedLane = 'wave' | 'backlog' | 'offload' | 'deferred'
export const FEED_LANES: readonly FeedLane[] = ['wave', 'backlog', 'offload', 'deferred']

/** An open p0 / p1 pull row, whatever its track. Lower priorities start only as a job of an approved wave. */
export const startsByItself = (
  item: Pick<BacklogItem, 'status' | 'urgency' | 'priority'>,
): boolean =>
  item.status === 'open' &&
  item.urgency === 'pull' &&
  (item.priority === 'p0' || item.priority === 'p1')

const mergeFailureRow = (item: BacklogItem) =>
  item.source === MERGE_FAILURE_SOURCE && item.ref?.startsWith(MERGE_FAILURE_REF_PREFIX) === true

export function backlogLane(item: BacklogItem): FeedLane {
  if (mergeFailureRow(item)) return 'deferred'
  return LOCAL_OFFLOAD_TRACKS.has(item.track) ? 'offload' : 'backlog'
}

/**
 * Kernel work is always remote Opus + R3-05 review; an approved wave job runs on its plan's model; with a `local`
 * node that can host Codex (`canHost`), lane-3 offload debt and other mechanical non-kernel work (a mechanical
 * track, or a `scripts/` / `tests/`-only lease) run on local Codex; everything else runs on remote Opus.
 */
export function route(
  item: BacklogItem,
  kernel: boolean,
  wave: WaveReadyJob | undefined,
  localHosts: boolean,
): CapacityDemand {
  if (kernel) return REMOTE_DEMAND
  if (wave !== undefined) return isLocalCliModel(wave.job.model) ? LOCAL_DEMAND : REMOTE_DEMAND
  if (!localHosts) return REMOTE_DEMAND
  if (backlogLane(item) === 'offload') return LOCAL_DEMAND
  const mechanical =
    MECHANICAL_TRACKS.has(item.track) || item.files.every(file => /^(scripts|tests)\//.test(file))
  return mechanical ? LOCAL_DEMAND : REMOTE_DEMAND
}
