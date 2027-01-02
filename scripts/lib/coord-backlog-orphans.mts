/**
 * Orphaned coord-backlog claims (`coord-backlog.mts reconcile-orphans`): a `claimed` row whose drainer crashed or was
 * replaced holds its files forever. A claim is an orphan only when it was last touched before the operator's cutoff and
 * nothing owns its stream: no live process that works it, no node of a live DAG run, no `agents/<id>` (or
 * `agents/<id>-*` follow-up) branch, no merge-train ticket that is pending or landed. A landed row is never reopened: its
 * work is on main, so it needs `done --sha`, not a second dispatch.
 *
 * Owners are read before the backlog lock and fail closed: when one kind cannot be read, nothing is written. The drainer
 * asks for them on every tick (coord-backlog-drainer-claims.mts); only the command below also walks main's history.
 */
import { hostname } from 'node:os'
import { join, posix } from 'node:path'
import { isErr, ok, type Result, tryResult } from '../../src/server/core/fx/result.ts'
import { scanProcesses } from '../fleet-gc.mts'
import { ownerAlive } from './boot-safe-lock.mts'
import { type BacklogItem, dropItem, releaseItems } from './coord-backlog.mts'
import { readDagRuns } from './dag-run-dir-reap.mts'
import { gateGitProbe, gateGitRead } from './gate-git.mts'
import { resolveKovoStateDir, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { readTrainTickets } from './landed-on-main.mts'
import { liveDispatchOwners, readProcessTable } from './merge-train-dispatch-owners.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

export type OwnerKind =
  | 'live_process'
  | 'live_branch'
  | 'live_dag'
  | 'merge_ticket'
  | 'landed_ticket'
export type HoldReason = OwnerKind | 'newer_claim' | 'files_present' | 'files_never_on_main'

/** Stream names (`agents/` stripped) per owner kind. */
export interface ClaimOwners {
  readonly processes: ReadonlySet<string>
  readonly dagStreams: ReadonlySet<string>
  readonly branches: ReadonlySet<string>
  readonly tickets: ReadonlySet<string>
  readonly landed: ReadonlySet<string>
}
/** One kind of owner could not be read, so no claim can be judged. */
export interface OwnersUnread {
  readonly source: 'processes' | 'runs' | 'branches' | 'tickets' | 'dispatch_logs' | 'retry_waits'
  readonly why: string
}
export const readOwners = <T,>(
  source: OwnersUnread['source'],
  read: () => T,
): Result<T, OwnersUnread> =>
  tryResult(read, e => ({ source, why: e instanceof Error ? e.message : String(e) }))

export interface OrphanEvidence extends ClaimOwners {
  /** Every file and directory path on main. */
  readonly mainPaths: ReadonlySet<string>
  /** Every file main's history deleted, plus its parent directories (a path may have been re-created since). */
  readonly deletedPaths: ReadonlySet<string>
}

export interface OrphanReport {
  readonly closed: readonly string[]
  readonly reopened: readonly string[]
  readonly held: readonly { readonly id: string; readonly reason: HoldReason }[]
}

/** Ticket states that never land by themselves; any other non-landed state still owns its stream. */
const DEAD_TICKET_STATES: ReadonlySet<string> = new Set(['failed', 'superseded'])
const WORKED_STREAM_RE = /(?:\bagents\/|--stream[\s='"\\]+)([A-Za-z0-9._-]+)/g
const AGENT_REF_RE = /^refs\/(?:heads|remotes\/[^/]+)\/agents\/(.+)$/

/**
 * Streams of every live dispatcher's job list, and every stream or `agents/` branch a live process names: a dispatcher
 * has no run folder yet when it starts, and its job goes on for a while when the dispatcher alone is killed.
 */
function processStreams(env: Record<string, string | undefined>): Set<string> {
  const { owners, unreadable } = liveDispatchOwners(readProcessTable('/proc', env))
  const [hidden] = unreadable
  if (hidden !== undefined) throw new Error(`job list of dispatcher ${hidden.pid}: ${hidden.error}`)
  const named = scanProcesses().processes.flatMap(p =>
    [...p.argv.join(' ').matchAll(WORKED_STREAM_RE)].map(m => m[1]!),
  )
  return new Set([...owners.flatMap(o => [...(o.streams ?? [])]), ...named])
}

function agentBranches(repoDir: string): Set<string> {
  const refs = gateGitRead(repoDir, [
    'for-each-ref',
    '--format=%(refname)',
    'refs/heads/agents',
    'refs/remotes',
  ])
  return new Set(refs.split('\n').flatMap(ref => AGENT_REF_RE.exec(ref)?.[1] ?? []))
}

/** origin/main and local main, whichever resolve. */
function mainRefs(repoDir: string): string[] {
  const heads = ['refs/remotes/origin/main', 'refs/heads/main'].filter(
    ref => gateGitProbe(repoDir, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]).ok,
  )
  if (heads.length === 0) throw new Error(`${repoDir}: no main ref resolves`)
  return heads
}

/** Paths on origin/main and local main together: a file is gone only when neither has it. */
function pathsOnMain(repoDir: string, heads: readonly string[]): Set<string> {
  const paths = new Set<string>()
  for (const head of heads) {
    const args = ['ls-tree', '-r', '-t', '-z', '--full-tree', '--name-only', head]
    for (const path of gateGitRead(repoDir, args).split('\0')) if (path) paths.add(path)
  }
  return paths
}

/**
 * Paths main once had and removed, from one history walk. Merges are diffed against their first parent, so a file that
 * only ever lived inside a side branch does not count; `--no-renames` reports the old path of a move as deleted.
 */
function pathsDeletedOnMain(repoDir: string, heads: readonly string[]): Set<string> {
  const args = ['log', '--first-parent', '-m', '--no-renames', '--diff-filter=D']
  const out = gateGitRead(repoDir, [...args, '--format=', '--name-only', '-z', ...heads, '--'])
  const paths = new Set<string>()
  for (const file of out.split('\0'))
    for (let p = file; p && p !== '.' && !paths.has(p); p = posix.dirname(p)) paths.add(p)
  return paths
}

/**
 * Streams of every run that has not finished settling (`closedTs` still null) and whose dispatcher lives, or ran on
 * another host: nobody can tell from here whether that one still works.
 */
function liveDagStreams(dagRunsRoot: string): Set<string> {
  const streams = new Set<string>()
  for (const e of readDagRuns(dagRunsRoot, ownerAlive)) {
    if (e.kind === 'abandoned') continue
    if (e.kind === 'unjudgeable')
      throw new Error(`${join(dagRunsRoot, e.name)}: ${e.why} (owner=${e.source})`)
    const { owner, closed, closedTs } = e.meta
    const elsewhere = owner !== null && owner.host !== hostname()
    if ((!e.ownerLive && !elsewhere) || (closed && closedTs !== null)) continue
    for (const node of e.meta.nodes) if (node.stream !== null) streams.add(node.stream)
  }
  return streams
}

/**
 * Who works on which stream now. Work moves from a process to its run, its branch and its ticket; they are read in that
 * order, so work that moves on meanwhile is seen at least once.
 */
export function readClaimOwners(
  env: Record<string, string | undefined>,
  repoDir: string,
): Result<ClaimOwners, OwnersUnread> {
  const processes = readOwners('processes', () => processStreams(env))
  if (isErr(processes)) return processes
  const runs = readOwners('runs', () => liveDagStreams(join(resolveKovoStateDir(env), 'dag-runs')))
  if (isErr(runs)) return runs
  const branches = readOwners('branches', () => agentBranches(repoDir))
  if (isErr(branches)) return branches
  const queue = join(resolveMergeTrainQueueDir(env), 'merge-train-queue.json')
  const tickets = readOwners('tickets', () => readTrainTickets(queue))
  if (isErr(tickets)) return tickets
  const streamsOf = (keep: (state: string) => boolean): Set<string> =>
    new Set(tickets.value.filter(t => keep(t.state)).map(t => streamKeyOf(t.branch)))
  return ok({
    processes: processes.value,
    dagStreams: runs.value,
    branches: branches.value,
    tickets: streamsOf(s => s !== 'landed' && !DEAD_TICKET_STATES.has(s)),
    landed: streamsOf(s => s === 'landed'),
  })
}

/** The owners plus what main's history says about the files. Throws when either cannot be read. */
export function readOrphanEvidence(
  env: Record<string, string | undefined>,
  repoDir: string,
): OrphanEvidence {
  const owners = readClaimOwners(env, repoDir)
  if (isErr(owners)) throw new Error(`cannot read ${owners.error.source}: ${owners.error.why}`)
  const heads = mainRefs(repoDir)
  return {
    ...owners.value,
    mainPaths: pathsOnMain(repoDir, heads),
    deletedPaths: pathsDeletedOnMain(repoDir, heads),
  }
}

/** A claimed row, or a wave stream: nobody claims that one. */
export type Worked = Pick<BacklogItem, 'id' | 'claimedBy'>

/** The row's own stream, a follow-up of it (`<id>-r2`), or a claimer that names its stream. */
function owns(streams: ReadonlySet<string>, item: Worked): boolean {
  if (streams.has(item.id)) return true
  if (item.claimedBy !== undefined && streams.has(streamKeyOf(item.claimedBy))) return true
  return [...streams].some(s => s.startsWith(`${item.id}-`))
}

function holdReason(item: BacklogItem, e: OrphanEvidence, beforeMs: number): HoldReason | null {
  // Claiming stamps `updatedAt` and later merges only move it forward; an unreadable stamp counts as new.
  if (!(Date.parse(item.updatedAt) < beforeMs)) return 'newer_claim'
  return ownerOf(item, e)
}

/** What still works on it, or null. */
export function ownerOf(item: Worked, e: ClaimOwners): OwnerKind | null {
  if (owns(e.processes, item)) return 'live_process'
  if (owns(e.branches, item)) return 'live_branch'
  if (owns(e.dagStreams, item)) return 'live_dag'
  if (owns(e.tickets, item)) return 'merge_ticket'
  if (owns(e.landed, item)) return 'landed_ticket'
  return null
}

/**
 * Pure: close orphans whose files are all gone from main when main once had at least one of them; reopen the rest,
 * including planned new files main never had (`items` is null when no row moves).
 */
export function reconcileOrphans(
  items: readonly BacklogItem[],
  evidence: OrphanEvidence,
  o: { readonly beforeMs: number; readonly closeMissingOnly: boolean; readonly now: string },
): { items: BacklogItem[] | null; closedItems: BacklogItem[]; result: OrphanReport } {
  const reopened: string[] = []
  const held: { id: string; reason: HoldReason }[] = []
  const closedItems: BacklogItem[] = []
  const settled = items.map((item): BacklogItem => {
    if (item.status !== 'claimed') return item
    const reason = holdReason(item, evidence, o.beforeMs)
    if (reason !== null) {
      held.push({ id: item.id, reason })
      return item
    }
    const present = item.files.some(f => evidence.mainPaths.has(f))
    if (present || !item.files.some(f => evidence.deletedPaths.has(f))) {
      const keep: HoldReason = present ? 'files_present' : 'files_never_on_main'
      if (o.closeMissingOnly) held.push({ id: item.id, reason: keep })
      else reopened.push(item.id)
      return item
    }
    const why = 'missing_files: orphaned claim, no listed file exists on main'
    const closed = dropItem(item, why, o.now)
    closedItems.push(closed)
    return closed
  })
  const next = reopened.length ? releaseItems(settled, reopened, null, o.now).items : settled
  return {
    items: closedItems.length || reopened.length ? next : null,
    closedItems,
    result: { closed: closedItems.map(i => i.id), reopened, held },
  }
}

export function formatOrphanReport(r: OrphanReport, dryRun: boolean): string {
  const line = (verb: string, ids: readonly string[], why: string): string =>
    `${dryRun ? 'would ' : ''}${verb} ${ids.length} orphaned claims (${why})${ids.length ? `: ${ids.join(', ')}` : ''}\n`
  return (
    line(dryRun ? 'close' : 'closed', r.closed, 'reason: missing_files') +
    line(dryRun ? 'reopen' : 'reopened', r.reopened, 'reason: no live owner') +
    `kept ${r.held.length} claimed\n` +
    r.held.map(h => `  ${h.id}  ${h.reason}\n`).join('')
  )
}
