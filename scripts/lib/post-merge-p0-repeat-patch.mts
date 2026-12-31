/**
 * A post-merge P0 fix the repeat-patch tripwire refuses on purpose (repeat-patch-tripwire.mts: a kernel file with >= 2
 * bugfixes in 72 hours). Another try is refused the same way, so the attempt supervisor (post-merge-p0-widen.mts) stops
 * retrying and files ONE p0 / interrupt coord-backlog row per file, addressed to the room that owns the blamed branch.
 * That room starts a deletion or redesign job; the drainer never starts one by itself while the file stays hot: the
 * row's `fix-` id makes it a bugfix job, so the drainer's own repeat-patch skip holds it and `fleet-snapshot` lists it.
 *
 * Owner room: the newest wave-ledger wave naming the branch's stream, else the newest DAG run that ran it, else
 * `coordinator` (also for an unattributed finding or an unreadable source, which the row then names).
 */
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { defaultLedgerPath, loadLedger } from '../wave-ledger.mts'
import { ownerAlive } from './boot-safe-lock.mts'
import { addItem, mutateBacklog } from './coord-backlog.mts'
import { readDagRuns } from './dag-run-dir-reap.mts'
import { parsePreflightFails } from './dispatch-preflight-line.mts'
import { dagOwnerRoom } from './kovo-dispatch-dag-room.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'
import { backlogPathForLedger } from './pmr-backlog-reconcile.mts'
import { foldLedger, readLedger } from './post-merge-review-ledger.mts'
import {
  POST_MERGE_P0_KERNEL_REFUSAL,
  REPEAT_PATCH_TRIPWIRE_TRIGGERED,
} from './repeat-patch-tripwire.mts'

const FALLBACK_ROOM = 'coordinator'
/** The room of a run started without a room id: nobody to address. */
const NO_ROOM = dagOwnerRoom({})

/**
 * The deliberate refusal in one attempt's log, else null. The tripwire's other failures under the same code (unreadable
 * git history or kernel manifest) are infra faults and stay retryable.
 */
export function repeatPatchRefusal(attemptText: string): string | null {
  const refused = parsePreflightFails(attemptText).find(
    f =>
      f.code === REPEAT_PATCH_TRIPWIRE_TRIGGERED && f.text.includes(POST_MERGE_P0_KERNEL_REFUSAL),
  )
  return refused?.text ?? null
}

const newest = <T,>(items: readonly T[], at: (item: T) => number): T | undefined =>
  items.reduce<T | undefined>((a, b) => (a === undefined || at(b) > at(a) ? b : a), undefined)

function waveRoom(streams: ReadonlySet<string>, env: NodeJS.ProcessEnv): string | null {
  const waves = Object.values(loadLedger(defaultLedgerPath(env)).waves)
  const mine = waves.filter(w => w.streams.some(s => streams.has(s)))
  return newest(mine, w => Date.parse(w.registeredAt))?.room ?? null
}

function dagRunRoom(streams: ReadonlySet<string>, env: NodeJS.ProcessEnv): string | null {
  const runs = readDagRuns(join(resolveKovoStateDir(env), 'dag-runs'), ownerAlive)
    .flatMap(e => (e.kind === 'readable' ? [e.meta] : []))
    .filter(m => m.nodes.some(n => n.stream !== null && streams.has(n.stream)))
    .filter(m => m.ownerRoom !== null && m.ownerRoom !== NO_ROOM)
  return newest(runs, m => m.startTs)?.ownerRoom ?? null
}

/** The room owning `branch` (comma-joined when the blame names several), and any source that could not be read. */
function ownerRoomOf(
  branch: string | null,
  env: NodeJS.ProcessEnv,
): { readonly room: string; readonly unread: readonly string[] } {
  const streams = new Set(
    (branch ?? '').split(',').flatMap(b => {
      const name = b.trim()
      return name.startsWith(STREAM_BRANCH_PREFIX) ? [name.slice(STREAM_BRANCH_PREFIX.length)] : []
    }),
  )
  const unread: string[] = []
  if (streams.size > 0)
    for (const find of [waveRoom, dagRunRoom]) {
      try {
        const room = find(streams, env)
        if (room !== null) return { room, unread }
      } catch (err) {
        unread.push(err instanceof Error ? err.message : String(err))
      }
    }
  return { room: FALLBACK_ROOM, unread }
}

/** File (or reuse) the open interrupt for P0 `id`'s file. Throws when it cannot be written: nobody was told then. */
export function fileRepeatPatchInterrupt(
  { id, ledger, refusal }: { id: string; ledger: string; refusal: string },
  env: NodeJS.ProcessEnv,
): { readonly item: string; readonly room: string } {
  const finding = foldLedger(readLedger(ledger).records).findings.find(f => f.id === id)
  if (!finding) throw new Error(`${id} has no finding in ${ledger}`)
  const { file, branch } = finding
  const { room, unread } = ownerRoomOf(branch, env)
  const summary =
    `@${room}: start a deletion or redesign job for ${file}. The automatic fix of post-merge P0 ${id} ` +
    `(blamed on ${branch ?? 'no single branch'}) was refused and is not retried. Remove the rule or redesign it with ` +
    '--systemic-redesign <report>, and land one Fixes-post-merge trailer per open P0 on this file. ' +
    `Refusal: ${refusal}${unread.length ? ` Owner room lookup failed: ${unread.join('; ')}` : ''}`
  const stem = `fix-repeat-patch-${createHash('sha256').update(file).digest('hex').slice(0, 12)}`
  const item = mutateBacklog(backlogPathForLedger(ledger, env), items => {
    // An open row for this file is reused (addItem's dedup); one already closed keeps its id, so a new row counts on.
    const earlier = items.filter(i => i.id === stem || i.id.startsWith(`${stem}-r`)).length
    const added = addItem(
      items,
      {
        id: earlier ? `${stem}-r${earlier + 1}` : stem,
        source: 'post-merge-p0',
        track: 'systemic',
        priority: 'p0',
        urgency: 'interrupt',
        files: [file],
        summary: summary.replace(/\s+/g, ' '),
        ref: `post-merge-p0-repeat-patch:${file}`,
        allowKernel: true,
      },
      new Date().toISOString(),
    )
    return { items: added.items, result: added.item.id }
  })
  return { item, room }
}
