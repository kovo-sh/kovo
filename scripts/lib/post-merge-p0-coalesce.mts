/**
 * Post-merge P0 per-file coalescing (STRUCTURAL-BUG-FIX-DAG c: five P0s on one file once spawned five colliding fix
 * bots). Before post-merge-p0-dispatch.mts spawns a fix-forward for a P0 (after its own claim / stall checks), the
 * P0's files (its own plus its grouped members') are checked against every live writer:
 *
 *   registry_worker  a running writer worker of the worker registry (`activeRegistryHolds`, kovo-dispatch-dag-lease),
 *                    including another P0's `fix-p0-<id>` stream: its subsystem lock keys only its finding files, so
 *                    the files it really changed elsewhere in its lease (lane, sibling tests, widen) are held here;
 *   merge_queue      a queued / in-flight merge-train ticket whose diff (from its merge-base with main) touches it.
 *
 * Bot writers (other P0 fix-forwards, the coord-backlog drainer) are also serialized by the ONE shared
 * subsystem lock (post-merge-p0-subsystem-lock.mts: `subsystem_lock` / `lock_unreadable` holders). A held P0 is not
 * dispatched: one `p0_coalesced { id, holder, holderKind, file }` row per id + holder, and `POST_MERGE_P0_COALESCED`
 * printed every pass. This is waiting, not deferral: the finding stays open (still in the `--fail-on-open` / age
 * report) and the next pass re-evaluates; once the holder ends, the same-file grouping (post-merge-p0-group.mts)
 * dispatches every still-open P0 on that file as ONE stream. Fails closed: an unreadable registry or queue holds every
 * file (`registry_unreadable` / `queue_unreadable`, reason ledgered), never a spawn. Each source resolves its path from
 * the caller's env with its own resolver (`activeRegistryHolds`, `queuePath(env)`), never from the gate ledger dir.
 * The P0's own streams / branches (`fix-p0-<id>`, `-w`) never hold it: its own ownership is the claim's business.
 */
import { changedPathsArgv, changedPathsOf } from './git-branch-cas.mts'
import { gitStepFault, trainGit } from './merge-infra-git.mts'
import {
  type FoldedCoalesce,
  type FoldedFinding,
  appendLedger,
  ledgerPath,
} from './post-merge-review-ledger.mts'
import { p0IdOfBranch, p0IdOfStream, p0Stream } from './post-merge-p0-superseded.mts'
import { type P0DispatchOutcome } from './post-merge-p0-outcome.mts'

/** One live owner of a P0's file (discriminated on `kind`; only unreadable sources carry a reason). */
export type P0Holder =
  | { kind: 'registry_worker' | 'merge_queue' | 'subsystem_lock'; holder: string; file: string }
  | {
      kind: 'registry_unreadable' | 'queue_unreadable' | 'lock_unreadable'
      holder: 'worker-registry' | 'merge-train-queue' | 'subsystem-lock'
      file: string
      reason: string
    }

/** `file -> holder names` (registry keys / ticket branches), or the reason the source could not be read. */
export type HoldRead =
  | { kind: 'read'; holds: ReadonlyMap<string, readonly string[]> }
  | { kind: 'unreadable'; reason: string }
export interface P0HolderSources {
  registry(): Promise<HoldRead>
  queue(): Promise<HoldRead>
}

const message = (err: unknown): string => String((err as Error)?.message ?? err)
const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()
const SELF = { stream: 'post-merge-p0-dispatch', branch: null }

type ActiveRegistryHolds = (o: {
  repoRoot: string
  env: NodeJS.ProcessEnv
  self: { stream: string; branch: string | null }
  targetRef: string
}) => Map<string, string[]> | null

/** Files a queued / in-flight ticket's diff touches (from its merge-base with local main), or a failure reason. */
function ticketFiles(repo: string, sha: string): string[] | string {
  const git = (args: string[]) => trainGit(repo, args, process.env)
  const base = git(['merge-base', 'refs/heads/main', sha])
  const baseFault = gitStepFault(base, `git merge-base main ${sha}`)
  if (baseFault || base.kind !== 'exited') return oneLine(baseFault?.detail ?? 'git merge-base')
  const diff = git(changedPathsArgv(base.stdout.trim(), sha))
  const diffFault = gitStepFault(diff, `git diff ${sha}`)
  if (diffFault || diff.kind !== 'exited') return oneLine(diffFault?.detail ?? 'git diff')
  return changedPathsOf(diff.stdout)
}

/** Production sources: the live worker registry and the merge-train queue of `env` (both read lazily). */
export function productionHolderSources(repo: string, env: NodeJS.ProcessEnv): P0HolderSources {
  return {
    async registry() {
      try {
        const lib = new URL('./kovo-dispatch-dag-lease.mjs', import.meta.url).href
        const { activeRegistryHolds } = (await import(lib)) as {
          activeRegistryHolds: ActiveRegistryHolds
        }
        const holds = activeRegistryHolds({ repoRoot: repo, env, self: SELF, targetRef: 'main' })
        if (holds === null)
          return { kind: 'unreadable', reason: 'worker registry or a running worktree unreadable' }
        return { kind: 'read', holds }
      } catch (err) {
        return { kind: 'unreadable', reason: oneLine(message(err)) }
      }
    },
    async queue() {
      try {
        // Lazy: the queue module's import graph reaches the post-merge backstop, which loads this dispatcher.
        const { queuePath, readQueue } = await import('./merge-train-queue-store.mts')
        const holds = new Map<string, string[]>()
        for (const t of readQueue(queuePath(env)).entries) {
          if (t.state !== 'queued' && t.state !== 'in_flight') continue
          const files = ticketFiles(repo, t.sha)
          if (typeof files === 'string')
            return { kind: 'unreadable', reason: `ticket ${t.branch}: ${files}` }
          for (const f of files) holds.set(f, [...(holds.get(f) ?? []), t.branch])
        }
        return { kind: 'read', holds }
      } catch (err) {
        return { kind: 'unreadable', reason: oneLine(message(err)) }
      }
    },
  }
}

/** One read of each source per dispatch pass (every P0 of the pass sees the same snapshot). */
export function memoHolderSources(s: P0HolderSources): P0HolderSources {
  let registry: Promise<HoldRead> | null = null
  let queue: Promise<HoldRead> | null = null
  return {
    registry: () => (registry ??= s.registry()),
    queue: () => (queue ??= s.queue()),
  }
}

/**
 * The first live writer of any of `p0s`' files (the registry, then the merge queue), or null when every file is
 * free. An unreadable source holds every file (fail closed).
 */
export async function findP0Holder(
  p0s: ReadonlyArray<Pick<FoldedFinding, 'id' | 'file'>>,
  sources: P0HolderSources,
): Promise<P0Holder | null> {
  const self = new Set(p0s.map(f => f.id))
  const files = [...new Set(p0s.map(f => f.file).filter(Boolean))]
  if (!files.length) return null
  const registry = await sources.registry()
  if (registry.kind === 'unreadable')
    return {
      kind: 'registry_unreadable',
      holder: 'worker-registry',
      file: files[0]!,
      reason: registry.reason,
    }
  for (const file of files)
    for (const key of registry.holds.get(file) ?? []) {
      // Another P0's `fix-p0-<id>` worker holds too: its subsystem lock covers only its finding files, never the rest
      // of its lease (sibling tests, kernel lane, LEASE_WIDEN paths) that the registry reports it really changed.
      const p0 = p0IdOfStream(key)
      if (p0 === null || !self.has(p0)) return { kind: 'registry_worker', holder: key, file }
    }
  const queue = await sources.queue()
  if (queue.kind === 'unreadable')
    return {
      kind: 'queue_unreadable',
      holder: 'merge-train-queue',
      file: files[0]!,
      reason: queue.reason,
    }
  for (const file of files)
    for (const branch of queue.holds.get(file) ?? []) {
      const p0 = p0IdOfBranch(branch)
      if (p0 === null || !self.has(p0)) return { kind: 'merge_queue', holder: branch, file }
    }
  return null
}

const reasonOf = (h: P0Holder): string | null => ('reason' in h ? h.reason : null)

/** A held P0 waits for its holder: ledgered once per id + holder, printed (and logged) every pass. */
export function coalesceOne(
  f: Pick<FoldedFinding, 'id'>,
  h: P0Holder,
  prior: FoldedCoalesce | undefined,
  io: { stateDir: string; say: (line: string) => void },
): P0DispatchOutcome {
  const wait = { holder: h.holder, holderKind: h.kind, file: h.file, reason: reasonOf(h) }
  return coalesceBehind(f, wait, prior, io)
}

/** `coalesceOne` on an already ledgered wait: a P0 that waits with its lead, behind the holder of the lead's file. */
export function coalesceBehind(
  f: Pick<FoldedFinding, 'id'>,
  { holder, holderKind, file, reason }: Omit<FoldedCoalesce, 'ts'>,
  prior: FoldedCoalesce | undefined,
  { stateDir, say }: { stateDir: string; say: (line: string) => void },
): P0DispatchOutcome {
  if (prior?.holder !== holder || prior.holderKind !== holderKind)
    appendLedger(ledgerPath(stateDir), [
      {
        kind: 'p0_coalesced',
        id: f.id,
        holder,
        holderKind,
        file,
        reason,
        ts: new Date().toISOString(),
      },
    ])
  say(
    `POST_MERGE_P0_COALESCED id=${f.id} holder=${holder} kind=${holderKind} file=${file}` +
      (reason === null ? '' : ` reason=${reason}`),
  )
  return { id: f.id, stream: p0Stream(f.id), status: 'coalesced', holder, holderKind }
}
