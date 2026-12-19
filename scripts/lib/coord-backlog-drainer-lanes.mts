/**
 * Plan-pass order of the coord-backlog drainer tick and its drum lane (SCHEDULER-SURGICAL-FIXES S4). The value-stream DBR engine
 * (`scripts/value-stream-dbr.mts --write-drum`) publishes the active Drum-Buffer-Rope bottleneck to
 * `<gate state>/value-stream-drum.json`; the merge train's drum lane already reads it through
 * merge-train-drum.mts `readActiveDrum`, and the drainer reads the very same file through the same reader.
 *
 * Every tick, open `pull` backlog rows on a track feeding the active drum's funnel stage
 * (value-stream-funnel.mts `funnelStageTracks`) plan in their own `drum` pass after the war-room / recall lanes and
 * before the main lane, alongside the operator's drainer-policy.json (war-room admission still applies). No active
 * drum (missing / unreadable / bad-version file, `activeDrum: null`) or a drum id no funnel stage owns plans no drum
 * pass: the main lane plans exactly as before, and the reason is reported once per change, never guessed past.
 */
import type { BacklogItem } from './coord-backlog.mts'
import { drumStatePath, readActiveDrum } from './merge-train-drum.mts'
import { funnelStageOf, funnelStageTracks } from './value-stream-funnel.mts'
import type { FunnelStage } from './value-stream-funnel.mts'

export type DrainerDrum =
  | { readonly kind: 'active'; readonly stage: FunnelStage; readonly tracks: readonly string[] }
  | {
      readonly kind: 'none'
      readonly reason: 'missing' | 'unreadable' | 'bad_version' | 'no_active_drum' | 'unknown_stage'
    }

export interface DrainerDrumLane {
  readonly drum: DrainerDrum
  readonly path: string
  /** Open pull rows on a drum track: the drum pass's backlog streams (empty without an active drum). */
  readonly ids: ReadonlySet<string>
}

export function readDrainerDrum(env: NodeJS.ProcessEnv): DrainerDrum {
  const active = readActiveDrum(env)
  if (active.kind === 'unavailable') return { kind: 'none', reason: active.reason }
  const stage = funnelStageOf(active.drumId)
  if (stage === null) return { kind: 'none', reason: 'unknown_stage' }
  return { kind: 'active', stage, tracks: funnelStageTracks(stage) }
}

export function drainerDrumLane(
  items: readonly Pick<BacklogItem, 'id' | 'track' | 'status' | 'urgency'>[],
  env: NodeJS.ProcessEnv,
): DrainerDrumLane {
  const drum = readDrainerDrum(env)
  const tracks = new Set(drum.kind === 'active' ? drum.tracks : [])
  const ids = new Set(
    items
      .filter(i => i.status === 'open' && i.urgency === 'pull' && tracks.has(i.track))
      .map(i => i.id),
  )
  return { drum, path: drumStatePath(env), ids }
}

/** The never-published drum (no value-stream-drum.json yet): the silent baseline of a fresh drainer. */
const UNPUBLISHED_KEY = JSON.stringify({ drum: { kind: 'none', reason: 'missing' }, ids: [] })

/**
 * Emit the one-line `drum` event when the drum state differs from the last tick's (`''` = first tick, whose baseline
 * is the never-published drum, so a host without the DBR writer logs nothing); returns the new last key.
 */
export function reportDrumLane(
  lane: DrainerDrumLane,
  lastKey: string,
  emit: (event: object, line: string) => unknown,
): string {
  const ids = [...lane.ids].sort()
  const key = JSON.stringify({ drum: lane.drum, ids })
  if (key === (lastKey || UNPUBLISHED_KEY)) return key
  const state =
    lane.drum.kind === 'active' ? `active ${lane.drum.stage}` : `none ${lane.drum.reason}`
  emit(
    { status: 'drum', drum: lane.drum, drumPath: lane.path, ids },
    `drum ${state} ids=${JSON.stringify(ids)}`,
  )
  return key
}

export type DrainerLane = 'proof-gt' | 'recall' | 'drum' | 'main'
export interface DrainerPass {
  readonly lane: DrainerLane
  readonly keep: (id: string) => boolean
}

/**
 * One tick's ordered plan passes. War room: open proof-gt rows plan first, alone, then only admitted rows (p0 /
 * approved waves). Lane 0 (recall) next, then the drum lane, then main; a priority lane with no streams is omitted,
 * and every later pass excludes the streams an earlier lane owns.
 */
export function drainerPasses(
  warRoom: { readonly proofGt: ReadonlySet<string>; readonly admitted: ReadonlySet<string> } | null,
  lane0: ReadonlySet<string>,
  drumIds: ReadonlySet<string>,
): DrainerPass[] {
  const first = warRoom?.proofGt ?? new Set<string>()
  const rest = (id: string) => !first.has(id) && (warRoom === null || warRoom.admitted.has(id))
  const passes: DrainerPass[] = []
  if (first.size) passes.push({ lane: 'proof-gt', keep: id => first.has(id) })
  if (lane0.size) passes.push({ lane: 'recall', keep: id => lane0.has(id) && rest(id) })
  if (drumIds.size)
    passes.push({ lane: 'drum', keep: id => drumIds.has(id) && !lane0.has(id) && rest(id) })
  passes.push({ lane: 'main', keep: id => !lane0.has(id) && !drumIds.has(id) && rest(id) })
  return passes
}
