/**
 * The one reader of `<state>/dag-runs/*` (QA bug-hunts baa9a8ece item 2, f20736389): run-dir liveness, atomic
 * removal, the shape-checked descriptor read and the live-run scan.
 *
 * Every reader of a DAG-run dir goes through `readDagRuns` / `readDagRunDir` (static-invariants/dag-run-single-reader.mts):
 * each dir comes back as a typed `DagRunEntry`, so one broken dir can never wedge a reader again (three readers did,
 * one copy at a time) and no caller re-derives the owner judgment.
 *
 * A run dir appears complete (`openDagRun` renames `.<runId>.init` into place with `meta.json` written) and is removed
 * by renaming it to a `.trash-*` name first: a pruner SIGKILLed mid-delete leaves only a dot-prefixed dir every scan
 * skips (the next prune pass sweeps it), never a half-deleted run dir in the scan set.
 *
 * A run dir whose `meta.json` is missing or malformed (one left half-deleted by a pruner from before the trash rename,
 * a garbled descriptor) is judged by the owner it still records: the `{ pid, owner }` of a `meta.json` that names one
 * (boot-safe `ownerAlive`), else the dispatcher PID its run id embeds (`<stamp>-<pid>-<nonce>`, a legacy owner-less
 * record: PID probe only, so a live or reused PID keeps it busy). A dir whose recorded writer may be live is
 * `unjudgeable` (readers fail closed); a dir with no readable owner and no live writer is `abandoned` (readers skip it,
 * the pruner removes it). An unreadable entry not named like a run id records no writer this module can judge: it is
 * `unjudgeable` (fail closed), never removed. The read and that owner judgment are the shared state-record primitive
 * (`readStateRecord` / `judgeUnreadableOwner` / `recordOwnerLive`, scripts/lib/state-record-read.mts).
 */
import { randomBytes } from 'node:crypto'
import { existsSync, readdirSync, renameSync, rmSync } from 'node:fs'
import { basename, join } from 'node:path'
import {
  type BootIdentity,
  ownerAlive,
  type OwnerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import type { RunKernelFlags } from './kovo-dispatch-kernel-launch.mts'
import { assertNever } from './merge-infra-verdict.mts'
import {
  judgeUnreadableOwner,
  readStateRecord,
  recordOwnerLive,
  type WriterSource,
} from './state-record-read.mts'

/** Dot-prefixed (every run scan skips dot names): a run dir renamed here is already gone from the scan set. */
const DAG_RUN_TRASH_PREFIX = '.trash-'

/** `runIdFor`: `<yyyymmddThhmmss>-<dispatcher pid>-<hex nonce>`. */
const RUN_ID_RE = /^\d{8}T\d{6}-([1-9]\d*)-[0-9a-f]+$/

const PRE = '[kovo-dispatch]'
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

/** Finish removing a `.trash-*` dir a killed pruner left behind (a no-op for any other name). */
function sweepDagRunTrash(root: string, name: string): void {
  if (name.startsWith(DAG_RUN_TRASH_PREFIX))
    rmSync(join(root, name), { recursive: true, force: true })
}

/** A DAG node as `meta.json` records it (and as append validation sees the live DAG). */
export interface LiveNode {
  id: string
  stream: string | null
  status: string
  lease: string[] | null
  exclusive: boolean // the node's opt-in hard lease exclusion; absent in older descriptors: read as false
  mode: string | null // the job's `--mode`; null = cmd node or pre-mode descriptor (readers treat it as a writer)
  dependsOn: string[]
  leaseWait: string[] // absent in pre-leaseWait descriptors: readDagRunMeta reads it as []
  afterBranches: string[] // cross-DAG `agents/<stream>` waits; absent in older descriptors: read as []
  originRoom: string | null // the job's design-jam sign-off origin; absent in older descriptors: read as null
  milestoneId: string | null
}

/** One run's `meta.json` (written by `openDagRun` in kovo-dispatch-dag-inbox.mts). */
export interface DagRunMeta {
  version: 1
  runId: string
  pid: number
  owner: BootIdentity | null // bootIdentity(pid); null = pre-boot-id descriptor (PID probe only)
  startTs: number
  repo: string
  ownerRoom: string | null // the run's room (`--append latest` scope); null = pre-room-scoping descriptor
  baseRef: string
  waveTitle: string
  kernelFlags: RunKernelFlags // the run-wide kernel flags; absent in older descriptors: read as both off
  appendDeadlineTs: number | null
  closed: boolean
  closedTs: number | null
  nodes: LiveNode[]
}

type MetaRead = { ok: true; meta: DagRunMeta } | { ok: false; why: string; text: string | null }

export const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

function isLiveNode(v: unknown): v is LiveNode {
  const n = v as LiveNode
  return (
    Boolean(n) &&
    typeof n.id === 'string' &&
    typeof n.status === 'string' &&
    (n.stream === null || typeof n.stream === 'string') &&
    (n.lease === null || isStrings(n.lease)) &&
    (n.exclusive === undefined || typeof n.exclusive === 'boolean') &&
    (n.mode === undefined || n.mode === null || typeof n.mode === 'string') &&
    isStrings(n.dependsOn) &&
    (n.leaseWait === undefined || isStrings(n.leaseWait)) &&
    (n.afterBranches === undefined || isStrings(n.afterBranches)) &&
    [n.originRoom, n.milestoneId].every(v => v === undefined || v === null || typeof v === 'string')
  )
}

/** A parsed `meta.json` value as a typed descriptor, or null when it is off-shape (defaults filled for older fields). */
function decodeDagRunMeta(value: unknown): DagRunMeta | null {
  const parsed = value as DagRunMeta | null
  if (parsed?.version === 1 && parsed.ownerRoom === undefined) parsed.ownerRoom = null
  if (parsed?.version === 1) parsed.owner = parseBootIdentity(parsed.owner)
  if (parsed?.version === 1) parsed.kernelFlags ??= { allowKernel: false, kernelReview: false }
  const ok =
    parsed?.version === 1 &&
    typeof parsed.runId === 'string' &&
    Number.isInteger(parsed.pid) &&
    typeof parsed.repo === 'string' &&
    (parsed.ownerRoom === null || typeof parsed.ownerRoom === 'string') &&
    typeof parsed.kernelFlags.allowKernel === 'boolean' &&
    typeof parsed.kernelFlags.kernelReview === 'boolean' &&
    typeof parsed.closed === 'boolean' &&
    (parsed.appendDeadlineTs === null || Number.isFinite(parsed.appendDeadlineTs)) &&
    Array.isArray(parsed.nodes) &&
    parsed.nodes.every(isLiveNode)
  if (!ok) return null
  for (const n of parsed.nodes) {
    n.leaseWait ??= []
    n.exclusive ??= false
    n.afterBranches ??= []
    n.mode ??= null
    n.originRoom ??= null
    n.milestoneId ??= null
  }
  return parsed
}

/**
 * Read + shape-check one run's `meta.json` through the shared state-record reader (a garbled descriptor is reported,
 * never trusted). Private: every reader goes through `readDagRunDir` / `readDagRuns`, which judge an unreadable dir by
 * its recorded owner (static-invariants/dag-run-single-reader.mts).
 */
function readDagRunMeta(dir: string): MetaRead {
  const read = readStateRecord(join(dir, 'meta.json'), decodeDagRunMeta)
  switch (read.kind) {
    case 'parsed':
      return { ok: true, meta: read.value }
    case 'absent':
      return { ok: false, why: 'no meta.json', text: null }
    case 'unreadable': {
      const why =
        read.why === 'malformed' ? 'malformed meta.json' : `unreadable meta.json: ${read.why}`
      return { ok: false, why, text: read.text }
    }
    default:
      return assertNever(read)
  }
}

type OwnerSource = 'meta.json' | 'run-id'

/** Where the shared judgment found an unreadable run dir's writer, in this module's report vocabulary. */
function ownerSource(source: WriterSource): OwnerSource {
  switch (source) {
    case 'record':
      return 'meta.json'
    case 'file-name':
      return 'run-id'
    case 'caller':
      throw new Error('dag-run-dir-reap: a run dir has no caller-supplied owner')
    default:
      return assertNever(source)
  }
}

/**
 * One `<state>/dag-runs/<name>` dir as every reader sees it:
 * - `readable`: a shape-checked descriptor; `ownerLive` = its recorded dispatcher is still the same process
 *   (boot-safe: `isPidAlive` + `sameOwner`, so a PID reused after a reboot or on this boot is dead);
 * - `abandoned`: unreadable, and the writer it records is gone: skip it (the next `--dag` prune removes it);
 * - `unjudgeable`: unreadable, and its writer may be live (`foreign-name` = not named like a run id, no writer can be
 *   ruled out): it may hide busy jobs or held leases, so the caller fails closed.
 */
export type DagRunEntry =
  | {
      readonly kind: 'readable'
      readonly name: string
      readonly meta: DagRunMeta
      readonly ownerLive: boolean
    }
  | {
      readonly kind: 'abandoned'
      readonly name: string
      readonly why: string
      readonly source: OwnerSource
    }
  | {
      readonly kind: 'unjudgeable'
      readonly name: string
      readonly why: string
      readonly source: OwnerSource | 'foreign-name'
    }

/** `readDagRunDir` of a dir removed under us (a concurrent pruner): nothing to judge. */
export type DagRunRead = DagRunEntry | { readonly kind: 'gone'; readonly name: string }

/** Read and judge one run dir (`<root>/<name>`): the single owner-judging read of a DAG-run descriptor. */
export function readDagRunDir(dir: string, isPidAlive: OwnerAlive): DagRunRead {
  const name = basename(dir)
  const read = readDagRunMeta(dir)
  if (read.ok) {
    const { pid, owner } = read.meta
    return {
      kind: 'readable',
      name,
      meta: read.meta,
      ownerLive: recordOwnerLive(pid, owner, isPidAlive),
    }
  }
  const { why } = read
  if (!existsSync(dir)) return { kind: 'gone', name }
  const m = RUN_ID_RE.exec(name)
  if (m === null) return { kind: 'unjudgeable', name, why, source: 'foreign-name' }
  const owner = judgeUnreadableOwner(
    read.text,
    { kind: 'file-name', pid: Number(m[1]) },
    isPidAlive,
  )
  switch (owner.kind) {
    case 'live':
      return { kind: 'unjudgeable', name, why, source: ownerSource(owner.source) }
    case 'dead':
      return { kind: 'abandoned', name, why, source: ownerSource(owner.source) }
    case 'unjudgeable':
      throw new Error('dag-run-dir-reap: a run-id hint always names a writer')
    default:
      return assertNever(owner)
  }
}

/** Every entry name under `root`, sorted; a missing `root` holds none. */
function runDirNames(root: string): string[] {
  try {
    return readdirSync(root).sort()
  } catch (err) {
    if (errCode(err) === 'ENOENT') return []
    throw err
  }
}

/**
 * Every run dir under `root` (`<state>/dag-runs`), judged by `readDagRunDir`, in name order. Dot-prefixed dirs are
 * mid-init (published by rename) or trash (mid-removal) and dirs pruned during the scan are gone: neither is yielded.
 */
export function readDagRuns(root: string, isPidAlive: OwnerAlive): DagRunEntry[] {
  const out: DagRunEntry[] = []
  for (const name of runDirNames(root)) {
    if (name.startsWith('.')) continue
    const e = readDagRunDir(join(root, name), isPidAlive)
    if (e.kind !== 'gone') out.push(e)
  }
  return out
}

/** The readable descriptors of unclosed runs whose dispatcher is still live (unreadable entries handled by the caller). */
export const isLiveOpenRun = (e: DagRunEntry): e is Extract<DagRunEntry, { kind: 'readable' }> =>
  e.kind === 'readable' && e.ownerLive && !e.meta.closed

interface PruneOptions {
  now: number
  say: (line: string) => void
  /** How long a closed run's descriptor is kept for `--append` diagnostics. */
  retentionMs: number
}

/**
 * Remove dead-PID runs, runs whose `closedTs` is older than `retentionMs` (a live run mid-settle has none),
 * unreadable runs naming no live writer, and leftover `.trash-*` dirs; other dot-prefixed dirs are mid-init. Removal is rename-then-delete (`removeDagRunDir`).
 */
export function pruneStaleDagRuns(root: string, { now, say, retentionMs }: PruneOptions): void {
  for (const name of runDirNames(root)) sweepDagRunTrash(root, name)
  for (const e of readDagRuns(root, ownerAlive)) {
    const { name } = e
    switch (e.kind) {
      case 'unjudgeable':
        say(
          `${PRE} DAG_RUN_PRUNE_SKIP run_id=${name} reason=${JSON.stringify(e.why)} owner=${e.source}`,
        )
        break
      case 'abandoned':
        if (removeDagRunDir(root, name))
          say(
            `${PRE} DAG_RUN_PRUNED run_id=${name} reason=${JSON.stringify(e.why)} owner=${e.source}`,
          )
        break
      case 'readable': {
        // Age only from a real closedTs: settle() marks closed=true with closedTs=null while it still drains the
        // inbox, so a null closedTs is a run mid-settle (never expired), not a run closed since the epoch.
        const { closed, closedTs } = e.meta
        const expired = closed && closedTs !== null && now - closedTs > retentionMs
        const reason = !e.ownerLive ? 'dead-pid' : expired ? 'closed' : null
        if (reason && removeDagRunDir(root, name))
          say(`${PRE} DAG_RUN_PRUNED run_id=${name} reason=${reason}`)
        break
      }
      default:
        assertNever(e)
    }
  }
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
 * `owner` keeps the PID probe.
 */
export function scanLiveDagRuns(stateDir: string, isPidAlive: OwnerAlive): LiveRunScan {
  const out: LiveRunScan = { runs: [], pruned: [], unreadable: [] }
  for (const e of readDagRuns(stateDir, isPidAlive)) {
    const runId = e.name
    switch (e.kind) {
      case 'unjudgeable':
        out.unreadable.push({ runId, why: e.why })
        break
      case 'abandoned':
        if (removeDagRunDir(stateDir, runId)) {
          const reason = `abandoned-unreadable owner=${e.source} why=${JSON.stringify(e.why)}`
          out.pruned.push({ runId, reason })
        }
        break
      case 'readable': {
        const { meta } = e
        if (!e.ownerLive) {
          if (removeDagRunDir(stateDir, runId))
            out.pruned.push({ runId, reason: `dead-pid pid=${meta.pid}` })
        } else if (!meta.closed)
          out.runs.push({ runId: meta.runId, pid: meta.pid, nodes: meta.nodes })
        break
      }
      default:
        assertNever(e)
    }
  }
  return out
}
