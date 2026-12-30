/**
 * Merge-train operator verbs over the queue document (merge-train-queue.mjs applies them under the queue flock):
 *   - hold (`hold --branch X --until-landed Y [--reason R]`): a held ticket stays queued but is never claimed until
 *     the branch it waits on has a landed ticket (auto-release) or the hold is released (`release --branch X`). One a
 *     batch already claimed does not land either (merge-train-hold-sweep.mts `landingHold`): it goes back to `queued`.
 *   - drop (`drop --branch X --reason R`): settle every non-landed ticket of a superseded branch as `superseded` /
 *     DROPPED, so neither the consumer nor the orphan sweep (failed tickets only) touches it again; a batch that
 *     claimed it before the drop re-reads `liveClaimBranches` before publishing and never lands it.
 *     No job that started before the drop queues the branch again (merge-train-operator-drop.mts); `drop` names the
 *     dispatchers that still have one, and stops none of them.
 * A ticket whose landing already runs (merge-train-landing-note.mts) takes neither a hold nor a drop: refused, exit 75.
 * Every hold's reason / target / age is surfaced: `HELD ...` on each claim pass that skips it and in `status`.
 *   - supersede (merge-train-orphan-sweep.mts, no CLI verb): a failed CONFLICT_DEFERRED ticket whose stream family
 *     (`streamFamilyOf`) already landed the same changed-file set on another branch settles through `applyDrop`.
 */

export interface OperatorHold {
  readonly branch: string
  readonly untilLanded: string
  readonly reason: string
  readonly at: string
}
interface OperatorTicket {
  branch: string
  state: string
  status?: string | null
  reason?: string
  updatedAt?: string
}
export interface OperatorQueue {
  entries: OperatorTicket[]
  holds?: OperatorHold[]
}

/** Read-only queue view the hold predicates need (the raw queue document or its typed surface). */
export interface HoldView {
  readonly entries: ReadonlyArray<HoldViewTicket>
  readonly holds?: readonly OperatorHold[]
}
export interface HoldViewTicket {
  readonly branch: string
  readonly state: string
  /** Settle stamp while `landed` / `superseded` (merge-train-queue `settle`, `applyDrop`). */
  readonly updatedAt?: string | null
}

/** Was `t` settled strictly after the hold was set at `holdAt`? False when either stamp is missing / unparseable. */
export function settledAfter(t: HoldViewTicket, holdAt: string): boolean {
  const settled = Date.parse(t.updatedAt ?? '')
  const at = Date.parse(holdAt)
  return Number.isFinite(settled) && Number.isFinite(at) && settled > at
}

/** Does `h`'s target have a ticket that landed strictly after the hold was set (an older round never counts)? */
export function targetLandedSince(
  entries: ReadonlyArray<HoldViewTicket>,
  h: OperatorHold,
): boolean {
  return entries.some(
    e => e.branch === h.untilLanded && e.state === 'landed' && settledAfter(e, h.at),
  )
}

/** The live hold on `branch`, or null (none, or its target has a ticket landed after the hold was set). */
export function activeHold(q: HoldView, branch: string): OperatorHold | null {
  const h = (q.holds ?? []).find(x => x.branch === branch)
  if (!h) return null
  return targetLandedSince(q.entries, h) ? null : h
}

/** A queue ticket as the admission check reads it (the raw queue document or its typed surface). */
export interface AdmissionTicket extends HoldViewTicket {
  readonly sha: string
  readonly status?: string | null
}
/**
 * Whether a landing path may start `branch` (the claim pass and the operator fast lane share this one check):
 * `held` an active operator hold; `dropped` its newest ticket was dropped / superseded and none is open;
 * `open` an open (queued / in-flight) ticket at `sha`; `no_ticket` the queue names no live verdict on it.
 */
export type BranchAdmission =
  | { readonly kind: 'held'; readonly hold: OperatorHold }
  | { readonly kind: 'dropped'; readonly status: string }
  | { readonly kind: 'open'; readonly sha: string }
  | { readonly kind: 'no_ticket' }

/** The queue's admission verdict for `branch` (see BranchAdmission). */
export function branchAdmission(
  q: { readonly entries: ReadonlyArray<AdmissionTicket>; readonly holds?: readonly OperatorHold[] },
  branch: string,
): BranchAdmission {
  const hold = activeHold(q, branch)
  return hold ? { kind: 'held', hold } : ticketAdmission(q, branch)
}

/** `branchAdmission` for a caller that already ruled out a hold: the verdict of `branch`'s tickets alone. */
export function ticketAdmission(
  q: { readonly entries: ReadonlyArray<AdmissionTicket> },
  branch: string,
): Exclude<BranchAdmission, { readonly kind: 'held' }> {
  const mine = q.entries.filter(e => e.branch === branch)
  const open = mine.find(e => e.state === 'queued' || e.state === 'in_flight')
  if (open) return { kind: 'open', sha: open.sha }
  const last = mine.at(-1)
  if (last?.state === 'superseded') return { kind: 'dropped', status: last.status ?? 'SUPERSEDED' }
  return { kind: 'no_ticket' }
}

/** Add / replace (`untilLanded` set) or drop (`untilLanded` null) the hold on `branch`; returns the new hold. */
export function applyHold(
  q: OperatorQueue,
  branch: string,
  untilLanded: string | null,
  reason: string,
  at: string,
): OperatorHold | null {
  const rest = (q.holds ?? []).filter(h => h.branch !== branch)
  const hold = untilLanded ? { branch, untilLanded, reason, at } : null
  q.holds = hold ? [...rest, hold] : rest
  return hold
}

/** Settle every live (not landed / superseded) ticket of `branch` DROPPED and drop its hold; returns the count. */
export function applyDrop(q: OperatorQueue, branch: string, reason: string, at: string): number {
  const dropped = q.entries.filter(
    e => e.branch === branch && e.state !== 'landed' && e.state !== 'superseded',
  )
  for (const e of dropped)
    Object.assign(e, { state: 'superseded', status: 'DROPPED', reason, updatedAt: at })
  q.holds = (q.holds ?? []).filter(h => h.branch !== branch)
  return dropped.length
}

/** A branch's stream family: its name minus one trailing `-v<N>` / `-r<N>` attempt suffix. */
export const streamFamilyOf = (branch: string): string => branch.replace(/-[vr]\d+$/, '')

interface LandedTicket {
  readonly branch: string
  readonly sha: string
  readonly state: string
  readonly landedSha?: string | null
}
/** Landed tickets of another branch in `branch`'s stream family (supersession candidates; no git, no text). */
export function landedFamilySiblings<T extends LandedTicket>(
  q: { readonly entries: readonly T[] },
  branch: string,
): T[] {
  const family = streamFamilyOf(branch)
  return q.entries.filter(
    e => e.state === 'landed' && e.branch !== branch && streamFamilyOf(e.branch) === family,
  )
}

/** Both changed-file sets are known, non-empty and identical. */
export function sameFileSet(a: readonly string[] | null, b: readonly string[] | null): boolean {
  if (!a || !b || a.length === 0 || a.length !== b.length) return false
  const left = new Set(a)
  return left.size === new Set(b).size && b.every(f => left.has(f))
}

/**
 * Settle a failed CONFLICT_DEFERRED ticket superseded by its landed family sibling `by` through the drop path
 * (`applyDrop`), CAS on (branch, sha, failed); returns whether it settled. The reason names the landed sha.
 */
export function applySupersede(
  q: { entries: Array<OperatorTicket & { sha?: string }>; holds?: OperatorHold[] },
  ticket: { readonly branch: string; readonly sha: string },
  by: LandedTicket,
  at: string,
): boolean {
  const e = q.entries.find(x => x.branch === ticket.branch)
  if (!e || e.sha !== ticket.sha || e.state !== 'failed') return false
  const landed = by.landedSha || by.sha
  const reason = `superseded: ${by.branch} landed the same file set at ${landed}`
  return applyDrop(q, ticket.branch, reason, at) > 0
}

/**
 * Branches whose ticket is still claimed at exactly its pinned SHA (`in_flight`). A ticket an operator `drop` settled
 * DROPPED, or one a newer enqueue superseded, is no longer claimed: merge-batch re-reads this under the queue lock right
 * before it publishes a landing and never publishes such a member (PUBLISH_SKIPPED_DROPPED).
 */
export function liveClaimBranches(
  q: {
    readonly entries: ReadonlyArray<{
      readonly branch: string
      readonly sha: string
      readonly state: string
    }>
  },
  pins: Readonly<Record<string, string>>,
): Set<string> {
  return new Set(
    q.entries.filter(e => e.state === 'in_flight' && pins[e.branch] === e.sha).map(e => e.branch),
  )
}

/** Branches of queued tickets under a live hold: never claimable, so never a stalled ready ticket either. */
export function heldBranches(q: HoldView): Set<string> {
  return new Set(
    q.entries.filter(e => e.state === 'queued' && activeHold(q, e.branch)).map(e => e.branch),
  )
}

export const heldLine = (h: OperatorHold): string =>
  `HELD branch=${h.branch} until-landed=${h.untilLanded} since=${h.at} reason=${h.reason || 'none'}`

/** One `HELD ...` line per live hold whose branch has a queued ticket (`status` stderr). */
export function formatHoldLines(q: HoldView): string {
  const queued = new Set(q.entries.filter(e => e.state === 'queued').map(e => e.branch))
  return (q.holds ?? [])
    .filter(h => queued.has(h.branch) && activeHold(q, h.branch))
    .map(h => `${heldLine(h)}\n`)
    .join('')
}

export const OPERATOR_COMMANDS: ReadonlySet<string> = new Set(['hold', 'release', 'drop'])

/** `hold` / `release` / `drop` CLI verbs; returns the process exit code (2 usage, 1 nothing dropped). */
export function operatorCli(
  cmd: string,
  o: { readonly branch?: string; readonly reason?: string; readonly 'until-landed'?: string },
  io: {
    readonly setHold: (
      branch: string,
      untilLanded: string | null,
      reason: string,
    ) => OperatorHold | null
    readonly dropBranch: (branch: string, reason: string) => number
    /** One line per live dispatcher with a job of `branch` (merge-train-dispatch-owners.mts `liveJobLines`). */
    readonly liveJobs: (branch: string) => readonly string[]
    readonly log: (line: string) => void
    readonly usage: (line: string) => void
  },
): number {
  if (cmd === 'drop') {
    if (!o.branch || !o.reason) {
      io.usage('merge-train-queue: drop needs --branch <b> --reason <text>')
      return 2
    }
    const n = io.dropBranch(o.branch, o.reason)
    io.log(`DROPPED ${o.branch} tickets=${n} reason=${o.reason}`)
    for (const line of io.liveJobs(o.branch)) io.log(line)
    return n > 0 ? 0 : 1
  }
  const until = cmd === 'hold' ? (o['until-landed'] ?? null) : null
  if (!o.branch || (cmd === 'hold' && !until)) {
    io.usage(
      'merge-train-queue: hold needs --branch <b> --until-landed <b2> [--reason <text>]; release needs --branch <b>',
    )
    return 2
  }
  const hold = io.setHold(o.branch, until, o.reason ?? '')
  io.log(hold ? `HOLD ${heldLine(hold).slice('HELD '.length)}` : `HOLD_RELEASED ${o.branch}`)
  return 0
}
