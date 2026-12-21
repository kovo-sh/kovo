/**
 * DAG-run dir liveness, atomic removal and the live-run scan (QA bug-hunt baa9a8ece item 2).
 *
 * A run dir appears complete (`openDagRun` renames `.<runId>.init` into place with `meta.json` written) and is removed
 * by renaming it to a `.trash-*` name first: a pruner SIGKILLed mid-delete leaves only a dot-prefixed dir every scan
 * skips (the next prune pass sweeps it), never a half-deleted run dir in the scan set.
 *
 * A run dir whose `meta.json` is missing or malformed (one left half-deleted by a pruner from before the trash rename,
 * a garbled descriptor) is judged by the owner it still records: the `{ pid, owner }` of a `meta.json` that names one
 * (boot-safe `ownerAlive`), else the dispatcher PID its run id embeds (`<stamp>-<pid>-<nonce>`, a legacy owner-less
 * record: PID probe only, so a live or reused PID keeps it busy). A dir whose recorded writer may be live stays busy
 * (fail closed); a dir with no readable owner and no live writer is pruned.
 */
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, readdirSync, renameSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import {
  legacyPidOnlyAlive,
  type OwnerAlive,
  parseOwnerRecord,
  sameOwner,
} from './boot-safe-lock.mts'

/** Dot-prefixed (every run scan skips dot names): a run dir renamed here is already gone from the scan set. */
const DAG_RUN_TRASH_PREFIX = '.trash-'

/** `runIdFor`: `<yyyymmddThhmmss>-<dispatcher pid>-<hex nonce>`. */
const RUN_ID_RE = /^\d{8}T\d{6}-([1-9]\d*)-[0-9a-f]+$/

const errCode = (err: unknown) => (err as NodeJS.ErrnoException)?.code

/** Rename `root/name` out of the scan set, then delete it; false when it was already gone (a concurrent pruner). */
export function removeDagRunDir(root: string, name: string): boolean {
  const trash = join(root, `${DAG_RUN_TRASH_PREFIX}${name}-${randomBytes(3).toString('hex')}`)
  try {
    renameSync(join(root, name), trash)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return false
    throw err
  }
  rmSync(trash, { recursive: true, force: true })
  return true
}

/** Finish removing a `.trash-*` dir a killed pruner left behind (true when `name` is one). */
export function sweepDagRunTrash(root: string, name: string): boolean {
  if (!name.startsWith(DAG_RUN_TRASH_PREFIX)) return false
  rmSync(join(root, name), { recursive: true, force: true })
  return true
}

/** Who may still write an unreadable run dir: `live` keeps it busy; `abandoned` names no live writer. */
type UnreadableRunOwner =
  | { readonly kind: 'live'; readonly pid: number; readonly source: 'meta.json' | 'run-id' }
  | { readonly kind: 'abandoned'; readonly source: 'meta.json' | 'run-id' | 'none' }

/** Judge the writer an unreadable run dir still records (see the module header). */
function unreadableRunOwner(
  root: string,
  name: string,
  isPidAlive: OwnerAlive,
): UnreadableRunOwner {
  let text: string | null = null
  try {
    text = readFileSync(join(root, name, 'meta.json'), 'utf8')
  } catch (err) {
    if (errCode(err) !== 'ENOENT') throw err
  }
  const rec = text === null ? null : parseOwnerRecord(text)
  if (rec !== null) {
    const live = isPidAlive(rec.pid, rec.owner) && sameOwner(rec.pid, rec.owner)
    return live ? { kind: 'live', pid: rec.pid, source: 'meta.json' } : { kind: 'abandoned', source: 'meta.json' }
  }
  const m = RUN_ID_RE.exec(name)
  if (m === null) return { kind: 'abandoned', source: 'none' }
  const pid = Number(m[1])
  return legacyPidOnlyAlive(pid) ? { kind: 'live', pid, source: 'run-id' } : { kind: 'abandoned', source: 'run-id' }
}

/** One unreadable run dir: `gone` (removed under us), `busy` (a writer may be live), or `pruned` (removed now). */
export type UnreadableRunVerdict =
  | { readonly kind: 'gone' }
  | { readonly kind: 'busy'; readonly pid: number; readonly source: 'meta.json' | 'run-id' }
  | { readonly kind: 'pruned'; readonly source: 'meta.json' | 'run-id' | 'none' }

/** Judge an unreadable run dir and remove it when it names no live writer (atomic rename-then-delete). */
export function reapUnreadableDagRun(
  root: string,
  name: string,
  isPidAlive: OwnerAlive,
): UnreadableRunVerdict {
  if (!existsSync(join(root, name))) return { kind: 'gone' }
  const owner = unreadableRunOwner(root, name, isPidAlive)
  if (owner.kind === 'live') return { kind: 'busy', pid: owner.pid, source: owner.source }
  return removeDagRunDir(root, name) ? { kind: 'pruned', source: owner.source } : { kind: 'gone' }
}

export interface LiveRunNode {
  id: string
  stream: string | null
  status: string
  lease: string[] | null
  exclusive: boolean
}
export interface LiveRun {
  runId: string
  pid: number
  nodes: LiveRunNode[]
}
export interface LiveRunScan {
  runs: LiveRun[]
  pruned: { runId: string; reason: string }[]
  unreadable: { runId: string; why: string }[]
}

/**
 * Live, unclosed `--dag` runs under `stateDir`; dead descriptors (PID gone, or reused after a reboot / on this boot per
 * the recorded `owner`) and unreadable dirs naming no live writer are removed (stale-lock safe). A descriptor without
 * `owner` keeps the PID probe. Dynamic import: kovo-dispatch-dag-inbox.mts imports this module.
 */
export async function scanLiveDagRuns(stateDir: string, isPidAlive: OwnerAlive): Promise<LiveRunScan> {
  const { readDagRunMeta } = await import('./kovo-dispatch-dag-inbox.mts')
  const out: LiveRunScan = { runs: [], pruned: [], unreadable: [] }
  let names: string[]
  try {
    names = readdirSync(stateDir)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return out
    throw err
  }
  for (const runId of names) {
    if (runId.startsWith('.')) continue // mid-init (atomic rename pending) or trash (mid-removal)
    const read = readDagRunMeta(join(stateDir, runId))
    if (!read.ok) {
      const v = reapUnreadableDagRun(stateDir, runId, isPidAlive)
      if (v.kind === 'busy') out.unreadable.push({ runId, why: read.why })
      if (v.kind === 'pruned')
        out.pruned.push({ runId, reason: `abandoned-unreadable owner=${v.source} why=${JSON.stringify(read.why)}` })
      continue
    }
    const { meta } = read
    if (!isPidAlive(meta.pid, meta.owner) || !sameOwner(meta.pid, meta.owner)) {
      if (removeDagRunDir(stateDir, runId)) out.pruned.push({ runId, reason: `dead-pid pid=${meta.pid}` })
      continue
    }
    if (!meta.closed) out.runs.push({ runId: meta.runId, pid: meta.pid, nodes: meta.nodes })
  }
  return out
}
