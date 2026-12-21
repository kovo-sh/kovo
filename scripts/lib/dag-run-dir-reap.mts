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
 * `unjudgeable` (fail closed), never removed.
 */
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, readdirSync, renameSync, rmSync } from 'node:fs'
import { basename, join } from 'node:path'
import {
  type BootIdentity,
  legacyPidOnlyAlive,
  ownerAlive,
  type OwnerAlive,
  parseBootIdentity,
  parseOwnerRecord,
  sameOwner,
} from './boot-safe-lock.mts'
import { assertNever } from './merge-infra-verdict.mts'

/** Dot-prefixed (every run scan skips dot names): a run dir renamed here is already gone from the scan set. */
const DAG_RUN_TRASH_PREFIX = '.trash-'

/** `runIdFor`: `<yyyymmddThhmmss>-<dispatcher pid>-<hex nonce>`. */
const RUN_ID_RE = /^\d{8}T\d{6}-([1-9]\d*)-[0-9a-f]+$/

const PRE = '[kovo-dispatch]'
const errCode = (err: unknown) => (err as NodeJS.ErrnoException)?.code
const errText = (err: unknown) => String((err as Error)?.message ?? err)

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
  appendDeadlineTs: number | null
  closed: boolean
  closedTs: number | null
  nodes: LiveNode[]
}

type MetaRead = { ok: true; meta: DagRunMeta } | { ok: false; why: string }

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

/**
 * Read + shape-check one run's `meta.json` (a garbled descriptor is reported, never trusted). Private: every reader
 * goes through `readDagRunDir` / `readDagRuns`, which judge an unreadable dir by its recorded owner
 * (static-invariants/dag-run-single-reader.mts).
 */
function readDagRunMeta(dir: string): MetaRead {
  let parsed: DagRunMeta
  try {
    parsed = JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8')) as DagRunMeta
  } catch (err) {
    return {
      ok: false,
      why: errCode(err) === 'ENOENT' ? 'no meta.json' : `unreadable meta.json: ${errText(err)}`,
    }
  }
  if (parsed?.version === 1 && parsed.ownerRoom === undefined) parsed.ownerRoom = null
  if (parsed?.version === 1) parsed.owner = parseBootIdentity(parsed.owner)
  const ok =
    parsed?.version === 1 &&
    typeof parsed.runId === 'string' &&
    Number.isInteger(parsed.pid) &&
    typeof parsed.repo === 'string' &&
    (parsed.ownerRoom === null || typeof parsed.ownerRoom === 'string') &&
    typeof parsed.closed === 'boolean' &&
    (parsed.appendDeadlineTs === null || Number.isFinite(parsed.appendDeadlineTs)) &&
    Array.isArray(parsed.nodes) &&
    parsed.nodes.every(isLiveNode)
  if (!ok) return { ok: false, why: 'malformed meta.json' }
  for (const n of parsed.nodes) {
    n.leaseWait ??= []
    n.exclusive ??= false
    n.afterBranches ??= []
    n.mode ??= null
    n.originRoom ??= null
    n.milestoneId ??= null
  }
  return { ok: true, meta: parsed }
}

type OwnerSource = 'meta.json' | 'run-id'

/** Who may still write an unreadable run dir: `live` keeps it busy; `abandoned` names no live writer. */
type UnreadableRunOwner =
  | { readonly kind: 'live'; readonly source: OwnerSource }
  | { readonly kind: 'abandoned'; readonly source: OwnerSource }

/** Judge the writer a run-id-named unreadable dir still records (see the module header). */
function unreadableRunOwner(
  dir: string,
  runIdPid: number,
  isPidAlive: OwnerAlive,
): UnreadableRunOwner {
  let text: string | null = null
  try {
    text = readFileSync(join(dir, 'meta.json'), 'utf8')
  } catch (err) {
    // No meta.json (half-deleted) or a non-dir entry: no owner record here, the run id's PID decides.
    if (errCode(err) !== 'ENOENT' && errCode(err) !== 'ENOTDIR' && errCode(err) !== 'EISDIR')
      throw err
  }
  const rec = text === null ? null : parseOwnerRecord(text)
  if (rec !== null) {
    const live = isPidAlive(rec.pid, rec.owner) && sameOwner(rec.pid, rec.owner)
    return { kind: live ? 'live' : 'abandoned', source: 'meta.json' }
  }
  return { kind: legacyPidOnlyAlive(runIdPid) ? 'live' : 'abandoned', source: 'run-id' }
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
    const ownerLive = isPidAlive(pid, owner) && sameOwner(pid, owner)
    return { kind: 'readable', name, meta: read.meta, ownerLive }
  }
  const { why } = read
  if (!existsSync(dir)) return { kind: 'gone', name }
  const m = RUN_ID_RE.exec(name)
  if (m === null) return { kind: 'unjudgeable', name, why, source: 'foreign-name' }
  const owner = unreadableRunOwner(dir, Number(m[1]), isPidAlive)
  return owner.kind === 'live'
    ? { kind: 'unjudgeable', name, why, source: owner.source }
    : { kind: 'abandoned', name, why, source: owner.source }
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
 * Remove dead-PID runs, runs closed longer than `retentionMs`, unreadable runs naming no live writer, and leftover
 * `.trash-*` dirs; other dot-prefixed dirs are mid-init. Removal is rename-then-delete (`removeDagRunDir`).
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
        const expired = e.meta.closed && now - (e.meta.closedTs ?? 0) > retentionMs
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
