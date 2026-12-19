/**
 * Derived landing lease for an unleased orphan ticket (merge-train-orphan-sweep.mts). A hand enqueue
 * (`merge-train-queue.mjs enqueue`) records no lease (`lease: null`), so its failed ticket would carry no fence for a
 * repair. At sweep time such a ticket gets the lease its own branch already implies: every path the ticket sha changed
 * since its merge base with main, plus each changed file's same-named tests (the `tests/` files at that sha whose
 * basename is `<stem>.test.<ext>`; concrete paths, never a glob, so the subsystem lock stays per-family). The repair
 * then runs through the same lease gate and post-run lease audit as a leased ticket and may only touch files the
 * branch already touches (strict `allowLedgers: false`).
 *
 * The lease is recorded on the ticket apart from its enqueue lease, as `derivedLease` (with the sha it was derived at;
 * merge-train-queue `--status` shows it), and `lease` stays null. So every reader of the owner's enqueue lease (the
 * moved-head fence, a re-enqueue's lease carry, a re-merge's ticket facts) sees an unleased ticket and never mistakes
 * the sweep's repair scope for the owner's: the owner's next push is admitted, and a new head is re-derived from its
 * own sha on the next sweep, so it never runs under a stale fence. An explicit lease at enqueue clears it. A diff or test listing git cannot read, or an empty diff, derives nothing: the sweep escalates
 * `unleased_branch` (fail closed, never an unfenced repair).
 */
import { posix } from 'node:path'
import { changedFiles, git } from './merge-train-orphan-lock.mts'
import type { DerivedLease, QueueEntry, TicketLease } from './merge-train-orphan-sweep.mts'
import type { EscalateDecision } from './kovo-dispatch-gate-repair.mts'

type DerivedEntry = QueueEntry & { readonly lease: TicketLease }

/** The repair scope of one ticket: its recorded lease, one derived from its branch diff, or an escalation. */
type OrphanTicketScope =
  | { readonly kind: 'recorded'; readonly entry: QueueEntry }
  | { readonly kind: 'derived'; readonly entry: DerivedEntry }
  | { readonly kind: 'underivable'; readonly escalation: EscalateDecision }

/** The ticket records no enqueue lease of its own (a derived one lives apart in `derivedLease`, re-derived per sha). */
const unleased = (e: QueueEntry) => e.lease === null

/** `<stem>` of a path: its basename up to the first dot (`a/b/foo.test.ts` and `foo.mts` share `foo`). */
const stemOf = (path: string) => posix.basename(path).split('.')[0] ?? ''
const isTestFile = (path: string) => posix.basename(path).includes('.test.')

/** Sorted lease globs: the changed paths plus the test files whose stem names a changed non-test file. */
function derivedLeaseGlobs(changed: readonly string[], testFiles: readonly string[]): string[] {
  const stems = new Set(
    changed
      .filter(f => !isTestFile(f))
      .map(stemOf)
      .filter(Boolean),
  )
  const tests = testFiles.filter(f => isTestFile(f) && stems.has(stemOf(f)))
  return [...new Set([...changed, ...tests])].sort()
}

const underivable = (detail: string): OrphanTicketScope => ({
  kind: 'underivable',
  escalation: { kind: 'escalate', reason: 'unleased_branch', detail },
})

/**
 * The scope a repair of `entry` runs under: a recorded lease as-is, else one derived from the ticket sha's diff
 * against main (module doc). Reads git only for an unleased ticket; a legacy ticket (`lease` absent) is the caller's.
 */
export function scopeOrphanTicket(repo: string, entry: QueueEntry): OrphanTicketScope {
  if (!unleased(entry)) return { kind: 'recorded', entry }
  const sha = entry.sha.slice(0, 12)
  const changed = changedFiles(repo, 'refs/heads/main', entry.sha)
  if (changed === null)
    return underivable(`branch diff of ${sha} against main unreadable: no lease can be derived`)
  if (changed.length === 0)
    return underivable(`branch changes nothing against main at ${sha}: no lease can be derived`)
  const listing = git(repo, ['ls-tree', '-r', '-z', '--name-only', entry.sha, '--', 'tests'])
  if (listing === null)
    return underivable(`test listing of ${sha} unreadable: no lease can be derived`)
  const globs = derivedLeaseGlobs(changed, listing.split('\0').filter(Boolean))
  const lease: TicketLease = { globs, allowLedgers: false }
  return { kind: 'derived', entry: { ...entry, lease } } // in-memory repair scope only: never persisted as `lease`
}

/**
 * Record a derived lease on the queue's ticket as `derivedLease` (under the caller's queue lock), leaving its enqueue
 * `lease` null: only while the ticket is still at the derived sha and records no lease of its own. False when the
 * ticket moved on or took an explicit lease meanwhile.
 */
export function recordDerivedLease(entries: QueueEntry[], derived: DerivedEntry): boolean {
  const e = entries.find(x => x.branch === derived.branch)
  if (!e || e.sha !== derived.sha || !unleased(e)) return false
  const { globs, allowLedgers } = derived.lease
  const recorded: DerivedLease = { sha: derived.sha, globs: [...globs], allowLedgers }
  e.derivedLease = recorded
  return true
}
