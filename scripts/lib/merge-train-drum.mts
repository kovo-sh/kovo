/**
 * Merge-train drum lane (TOC-SYSTEMS-V2: b). A `high` ticket may declare that it feeds a value-stream drum (the
 * active Drum-Buffer-Rope bottleneck): `{ kind: 'feeds', drumId }`. While its `drumId` equals the active drum, the
 * ticket ranks in its own `drum` lane, between `critical` and `high` (merge-train-priority.mts `selectPriorityBatch`).
 *
 * The active drum is read, never written, here: the DBR engine (`value-stream-dbr.mts --write-drum`) writes
 * `<gate state dir>/value-stream-drum.json` atomically as `{ "version": 1, "activeDrum": "<id>" | null, "updatedAt" }`.
 * A missing / unreadable / wrong-version file or `activeDrum: null` means "no active drum": drum tags rank as plain
 * `high`. Reading it never throws; the claim logs one `DRUM_STATE_UNAVAILABLE reason=<r>` line instead.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

/** The drum a ticket feeds (stored on the queue entry as `drum`; entries written before the field are `none`). */
export type DrumTag =
  | { readonly kind: 'none' }
  | { readonly kind: 'feeds'; readonly drumId: string }

export const NO_DRUM: DrumTag = Object.freeze({ kind: 'none' })

const DRUM_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** A drum id's shape (the lane check is `resolveTicketDrum`'s, against the ticket's effective lane). */
export function parseDrumId(raw: unknown, where: string): string {
  if (typeof raw === 'string' && DRUM_ID_RE.test(raw)) return raw
  throw new Error(`${where}: drum id must match ${DRUM_ID_RE.source} (got ${JSON.stringify(raw)})`)
}

/** Drum tag stored on a queue entry (absent = `none`); an illegal stored value throws (fail closed). */
export function entryDrum(entry: { readonly drum?: unknown }): DrumTag {
  const d = entry.drum
  if (d === undefined) return NO_DRUM
  const tag = d as { kind?: unknown; drumId?: unknown } | null
  if (tag?.kind === 'none') return NO_DRUM
  if (tag?.kind === 'feeds')
    return { kind: 'feeds', drumId: parseDrumId(tag.drumId, 'merge-train queue entry') }
  throw new Error(`merge-train queue entry has an illegal drum ${JSON.stringify(d)}`)
}

/**
 * The drum tag an enqueue stores. `raw` = the requested drum id (`undefined`/`null` = none requested: a re-enqueue
 * whose `requested` lane is still `high` keeps `kept`'s tag). Only `high` tickets may carry a drum: a requested drum
 * with any other lane throws, and a kept tag is dropped when the lane is no longer `high`.
 */
export function resolveTicketDrum(
  raw: unknown,
  requested: string,
  kept: { readonly drum?: unknown } | null,
): DrumTag {
  if (raw === undefined || raw === null)
    return requested === 'high' ? entryDrum(kept ?? {}) : NO_DRUM
  const drumId = parseDrumId(raw, 'merge-train enqueue --drum')
  if (requested !== 'high')
    throw new Error(
      `merge-train enqueue --drum ${drumId} needs priority high (got '${requested}'): only high tickets feed a drum`,
    )
  return { kind: 'feeds', drumId }
}

/**
 * The merge-train lane a dispatched job's ticket is enqueued in (`undefined` = the train's default lane): the job's
 * own `mergePriority`, then the CLI `--merge-priority`, then the job's `priority`, then the CLI `--priority`. The one
 * precedence rule for both the enqueue and the drum check, so a drum is validated against the lane it really lands in.
 */
export function effectiveMergeLane<L extends string>(
  job: { readonly mergePriority?: L; readonly priority?: L },
  cli: { readonly mergePriority?: L; readonly priority?: L },
): L | undefined {
  return job.mergePriority ?? cli.mergePriority ?? job.priority ?? cli.priority
}

/** The active drum of a claim: an id, or why there is none (every reason ranks drum tags as plain `high`). */
export type ActiveDrum =
  | { readonly kind: 'active'; readonly drumId: string }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'missing' | 'unreadable' | 'bad_version' | 'no_active_drum'
    }

export const DRUM_STATE_FILE = 'value-stream-drum.json'

/** `<gate state dir>/value-stream-drum.json` (lib/kovo-state-dir.mts `gate`). */
export function drumStatePath(env: NodeJS.ProcessEnv): string {
  return join(resolveKovoStatePath('gate', env), DRUM_STATE_FILE)
}

/** The DBR engine's active drum. Never throws: any defect is an `unavailable` reason. */
export function readActiveDrum(env: NodeJS.ProcessEnv): ActiveDrum {
  let text: string
  try {
    text = readFileSync(drumStatePath(env), 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    return { kind: 'unavailable', reason: code === 'ENOENT' ? 'missing' : 'unreadable' }
  }
  let doc: { version?: unknown; activeDrum?: unknown } | null
  try {
    doc = JSON.parse(text) as typeof doc
  } catch {
    return { kind: 'unavailable', reason: 'unreadable' } // a torn / corrupt file: no drum this claim
  }
  if (doc?.version !== 1) return { kind: 'unavailable', reason: 'bad_version' }
  if (doc.activeDrum === null) return { kind: 'unavailable', reason: 'no_active_drum' }
  if (typeof doc.activeDrum !== 'string' || !DRUM_ID_RE.test(doc.activeDrum))
    return { kind: 'unavailable', reason: 'unreadable' }
  return { kind: 'active', drumId: doc.activeDrum }
}

/** `DRUM_STATE_UNAVAILABLE reason=<r>` (one per claim) for an unavailable drum, else null. */
export function drumStateLine(a: ActiveDrum): string | null {
  return a.kind === 'active' ? null : `DRUM_STATE_UNAVAILABLE reason=${a.reason}`
}

/** The active drum id (`null` = none) that `selectPriorityBatch` ranks drum tags against. */
export function activeDrumId(a: ActiveDrum): string | null {
  return a.kind === 'active' ? a.drumId : null
}
