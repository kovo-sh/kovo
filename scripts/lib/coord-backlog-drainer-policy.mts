/**
 * Operator scheduling policy of the coord-backlog drainer (DECISION PROOF-GT-FULL-BURN option d), persisted in
 * `<state>/drainer-policy.json` (state root: `$KOVO_STATE_DIR`, else `$HOME/.config/kovo` via `os.homedir()`) so
 * every drainer tick (and a successor after a code reload) reads it:
 *
 *   balanced            the default: every approved lane plans as before
 *   proof-gt-war-room   drum rows (`proof-gt` plus the value-stream `proof_gt_ceiling` stage tracks: recall,
 *                       kernel-refactor) plan first, then p0 rows / approved wave jobs; open c60 / qa / infra pull rows
 *                       are spare-capacity backfill (coord-backlog-drainer-backfill gates them); every other open row
 *                       is skipped (reported); nothing plans while the merge-train queue (queued + in_flight) already
 *                       holds `maxMergeQueueDepth` (<= 2) tickets. Lease disjointness is planWave's as ever.
 *   paused              nothing plans (merged claims still reconcile); `--resume` restores the mode paused from
 *
 * A malformed policy file fails the tick (never silently balanced); a missing one is the balanced default.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileAtomic } from './coord-backlog.mts'
import type { BacklogItem } from './coord-backlog.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { readQueue } from './merge-train-queue-store.mts'
import { stageTracks } from './value-stream-funnel.mts'

export const DRAINER_MODES = ['proof-gt-war-room', 'balanced', 'paused'] as const
export type DrainerMode = (typeof DRAINER_MODES)[number]
export type ActiveDrainerMode = Exclude<DrainerMode, 'paused'>
const ACTIVE_MODES: readonly ActiveDrainerMode[] = ['proof-gt-war-room', 'balanced']
/** The DECISION's war-room merge-train depth bound: a policy file may tighten it, never raise it. */
const WAR_ROOM_MERGE_QUEUE_DEPTH = 2
const POLICY_SCHEMA = 'kovo_drainer_policy_v1'
/** War-room drum tracks: proof-gt rows and the tracks feeding the value-stream `proof_gt_ceiling` stage. */
const DRUM_TRACKS: ReadonlySet<string> = new Set(['proof-gt', ...stageTracks('proof_gt_ceiling')])
/** Approved side tracks the war room backfills into spare capacity (the coordinator's recall / C60 / QA backfill). */
const BACKFILL_TRACKS: ReadonlySet<string> = new Set(['c60', 'qa', 'infra'])

export interface DrainerPolicy {
  readonly schema: typeof POLICY_SCHEMA
  readonly mode: DrainerMode
  /** The mode `--resume` restores (the last non-paused mode). */
  readonly resumeMode: ActiveDrainerMode
  readonly maxMergeQueueDepth: number
  readonly updatedAt: string | null
}
export type PolicyRead = { readonly source: 'file' | 'default'; readonly policy: DrainerPolicy }
export type PolicyCommand =
  | { readonly kind: 'mode'; readonly mode: DrainerMode }
  | { readonly kind: 'pause' }
  | { readonly kind: 'resume' }

const DEFAULT_POLICY: DrainerPolicy = {
  schema: POLICY_SCHEMA,
  mode: 'balanced',
  resumeMode: 'balanced',
  maxMergeQueueDepth: WAR_ROOM_MERGE_QUEUE_DEPTH,
  updatedAt: null,
}
const POLICY_KEYS = new Set(Object.keys(DEFAULT_POLICY))

/** `<state>/drainer-policy.json`: `$KOVO_STATE_DIR`, else `os.homedir()`'s `.config/kovo` (kovo-state-dir). */
export const drainerPolicyPath = (env: NodeJS.ProcessEnv = process.env): string =>
  join(resolveKovoStateDir(env), 'drainer-policy.json')

export function parseDrainerMode(raw: string): DrainerMode {
  const mode = DRAINER_MODES.find(m => m === raw)
  if (mode === undefined) throw new Error(`--mode must be one of ${DRAINER_MODES.join(', ')}`)
  return mode
}

export function readDrainerPolicy(path: string): PolicyRead {
  if (!existsSync(path)) return { source: 'default', policy: DEFAULT_POLICY }
  const raw: unknown = JSON.parse(readFileSync(path, 'utf8'))
  const bad = (why: string): never => {
    throw new Error(`${path}: not a ${POLICY_SCHEMA} document (${why})`)
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return bad('not an object')
  const doc = raw as Record<string, unknown>
  const extra = Object.keys(doc).filter(key => !POLICY_KEYS.has(key))
  if (extra.length) bad(`unknown keys ${extra.join(', ')}`)
  if (doc.schema !== POLICY_SCHEMA) bad('schema')
  const mode = DRAINER_MODES.find(m => m === doc.mode) ?? bad('mode')
  const resumeMode = ACTIVE_MODES.find(m => m === doc.resumeMode) ?? bad('resumeMode')
  const depth = doc.maxMergeQueueDepth
  if (!Number.isSafeInteger(depth) || (depth as number) < 1)
    bad('maxMergeQueueDepth must be a positive integer')
  if ((depth as number) > WAR_ROOM_MERGE_QUEUE_DEPTH)
    bad(`maxMergeQueueDepth must be <= ${WAR_ROOM_MERGE_QUEUE_DEPTH}`)
  if (doc.updatedAt !== null && typeof doc.updatedAt !== 'string') bad('updatedAt')
  const policy: DrainerPolicy = {
    schema: POLICY_SCHEMA,
    mode,
    resumeMode,
    maxMergeQueueDepth: depth as number,
    updatedAt: doc.updatedAt as string | null,
  }
  return { source: 'file', policy }
}

/** Apply one operator command and persist the result atomically (the prior file must parse: fail closed). */
export function applyPolicyCommand(path: string, command: PolicyCommand, now: Date): DrainerPolicy {
  const { policy } = readDrainerPolicy(path)
  const pause = (): DrainerPolicy => ({
    ...policy,
    mode: 'paused',
    resumeMode: policy.mode === 'paused' ? policy.resumeMode : policy.mode,
  })
  const next = ((): DrainerPolicy => {
    switch (command.kind) {
      case 'pause':
        return pause()
      case 'resume':
        return { ...policy, mode: policy.resumeMode }
      case 'mode':
        return command.mode === 'paused'
          ? pause()
          : { ...policy, mode: command.mode, resumeMode: command.mode }
    }
  })()
  const written = { ...next, updatedAt: now.toISOString() }
  writeFileAtomic(path, `${JSON.stringify(written, null, 2)}\n`)
  return written
}

/** Merge-train tickets still ahead of main (queued + in_flight); a corrupt queue throws (never an empty queue). */
export function mergeQueueDepth(queueFile: string): number {
  return readQueue(queueFile).entries.filter(e => e.state === 'queued' || e.state === 'in_flight')
    .length
}

/** War-room admission over one tick's backlog rows and approved wave streams (wave jobs are p0 rows). */
export interface WarRoomAdmission {
  /** Open drum-track rows: their own pass, planned before every other lane. */
  readonly proofGt: ReadonlySet<string>
  readonly admitted: ReadonlySet<string>
  /** Open c60 / qa / infra pull rows outside `admitted`: planned last, only into gated spare capacity. */
  readonly backfill: ReadonlySet<string>
  /** Open pull rows the war room skips (neither drum, p0, nor backfill). */
  readonly skipped: readonly string[]
}

export function warRoomAdmission(
  items: readonly Pick<BacklogItem, 'id' | 'track' | 'priority' | 'status' | 'urgency'>[],
  waveStreams: readonly string[],
): WarRoomAdmission {
  const open = items.filter(i => i.status === 'open')
  const proofGt = new Set(open.filter(i => DRUM_TRACKS.has(i.track)).map(i => i.id))
  const p0 = open.filter(i => i.priority === 'p0').map(i => i.id)
  const admitted = new Set([...proofGt, ...p0, ...waveStreams])
  const pull = open.filter(i => i.urgency === 'pull' && !admitted.has(i.id))
  const backfill = new Set(pull.filter(i => BACKFILL_TRACKS.has(i.track)).map(i => i.id))
  const skipped = pull.filter(i => !backfill.has(i.id)).map(i => i.id)
  return { proofGt, admitted, backfill, skipped }
}
