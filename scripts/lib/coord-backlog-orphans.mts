/**
 * Orphaned coord-backlog claims (`coord-backlog.mts reconcile-orphans`): a `claimed` row whose drainer crashed or was
 * replaced holds its files forever. A claim is an orphan only when it was last touched before the operator's cutoff and
 * nothing owns its stream: no `agents/<id>` (or `agents/<id>-*` follow-up) branch, no node of a live DAG run, no
 * merge-train ticket that is pending or landed. A landed row is never reopened: its work is on main, so it needs
 * `done --sha`, not a second dispatch.
 *
 * Evidence is read before the backlog lock and fails closed: an unreadable queue, a DAG run whose writer may be live,
 * a failed git read or no main ref throws, and nothing is written.
 */
import { join, posix } from 'node:path'
import { ownerAlive } from './boot-safe-lock.mts'
import { type BacklogItem, releaseItems } from './coord-backlog.mts'
import { readDagRuns } from './dag-run-dir-reap.mts'
import { gateGitProbe, gateGitRead } from './gate-git.mts'
import { resolveKovoStateDir, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { readTrainTickets } from './landed-on-main.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

export type HoldReason =
  | 'newer_claim'
  | 'live_branch'
  | 'live_dag'
  | 'merge_ticket'
  | 'landed_ticket'
  | 'files_present'
  | 'files_never_on_main'

export interface OrphanEvidence {
  /** Stream names (`agents/` stripped) per owner kind. */
  readonly branches: ReadonlySet<string>
  readonly dagStreams: ReadonlySet<string>
  readonly tickets: ReadonlySet<string>
  readonly landed: ReadonlySet<string>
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
const AGENT_REF_RE = /^refs\/(?:heads|remotes\/[^/]+)\/agents\/(.+)$/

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

/** Streams of every run whose dispatcher lives and has not finished settling (`closedTs` still null). */
function liveDagStreams(dagRunsRoot: string): Set<string> {
  const streams = new Set<string>()
  for (const e of readDagRuns(dagRunsRoot, ownerAlive)) {
    if (e.kind === 'abandoned') continue
    if (e.kind === 'unjudgeable')
      throw new Error(`${join(dagRunsRoot, e.name)}: ${e.why} (owner=${e.source})`)
    if (!e.ownerLive || (e.meta.closed && e.meta.closedTs !== null)) continue
    for (const node of e.meta.nodes) if (node.stream !== null) streams.add(node.stream)
  }
  return streams
}

export function readOrphanEvidence(
  env: Record<string, string | undefined>,
  repoDir: string,
): OrphanEvidence {
  const tickets = readTrainTickets(join(resolveMergeTrainQueueDir(env), 'merge-train-queue.json'))
  const streamsOf = (keep: (state: string) => boolean): Set<string> =>
    new Set(tickets.filter(t => keep(t.state)).map(t => streamKeyOf(t.branch)))
  const heads = mainRefs(repoDir)
  return {
    branches: agentBranches(repoDir),
    dagStreams: liveDagStreams(join(resolveKovoStateDir(env), 'dag-runs')),
    tickets: streamsOf(s => s !== 'landed' && !DEAD_TICKET_STATES.has(s)),
    landed: streamsOf(s => s === 'landed'),
    mainPaths: pathsOnMain(repoDir, heads),
    deletedPaths: pathsDeletedOnMain(repoDir, heads),
  }
}

/** The row's own stream, a follow-up of it (`<id>-r2`), or a claimer that names its stream. */
function owns(streams: ReadonlySet<string>, item: BacklogItem): boolean {
  if (streams.has(item.id)) return true
  if (item.claimedBy !== undefined && streams.has(streamKeyOf(item.claimedBy))) return true
  return [...streams].some(s => s.startsWith(`${item.id}-`))
}

function holdReason(item: BacklogItem, e: OrphanEvidence, beforeMs: number): HoldReason | null {
  // Claiming stamps `updatedAt` and later merges only move it forward; an unreadable stamp counts as new.
  if (!(Date.parse(item.updatedAt) < beforeMs)) return 'newer_claim'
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
    const resolutionNote = 'missing_files: orphaned claim, no listed file exists on main'
    const closed: BacklogItem = { ...item, status: 'done', updatedAt: o.now, resolutionNote }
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
