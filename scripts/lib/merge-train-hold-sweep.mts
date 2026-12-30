/**
 * Merge train: dead and stale operator holds (merge-train-operator.mts `applyHold`).
 *
 * Every consumer tick (merge-train-queue.mjs `dequeueReadyBatch`, under the queue flock) settles each hold:
 *   - release (`HOLD_AUTO_RELEASED branch=… reason=…`): its `untilLanded` target has a landed ticket or, with no live
 *     ticket and no live `kovo-dispatch` declaring it, its branch tip has landed on main (`gitTipOnMain`, the
 *     revert-aware landed-on-main primitive; `until_landed`); the held branch's own ticket landed (`held_landed`),
 *     was dropped / superseded (`held_dropped`); every ticket-based release needs a settle stamped strictly after the
 *     hold's `at`. A hold set before its held branch has a ticket (`hold --until-landed`
 *     ahead of enqueue) is kept until its target lands or it expires, so the branch cannot land first once it queues.
 *   - stale (`HOLD_STALE branch=… age_h=…`, merge-queue-daemon `--status`): older than HOLD_STALE_MS while its target
 *     has no live (queued / in-flight) ticket and no live `kovo-dispatch` declares it.
 *   - expire (`HOLD_EXPIRED branch=… age_h=…`): a stale hold older than HOLD_EXPIRE_MS is dropped. A hold whose
 *     target is still queued, in flight, or declared by a live dispatcher is never expired.
 * A landing asks the same verdict right before it publishes (`landingHold`): a hold the next tick would drop stops none.
 */
import { LandedOnMainGitError, landedOnMain, spawnGitRun } from './landed-on-main.mts'
import {
  type HoldViewTicket,
  type OperatorHold,
  settledAfter,
  targetLandedSince,
} from './merge-train-operator.mts'
import {
  liveDispatchDeclares,
  liveDispatchOwners,
  readProcessTable,
} from './merge-train-dispatch-owners.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

const HOUR_MS = 3_600_000
/** An operator-approved hold-staleness policy (DEVEX-FRICTION-FIX): reported stale after 24 h, expired at 72 h. */
export const HOLD_STALE_MS = 24 * HOUR_MS
export const HOLD_EXPIRE_MS = 72 * HOUR_MS

export type HoldReleaseReason = 'until_landed' | 'held_landed' | 'held_dropped'
export type HoldVerdict =
  | { readonly kind: 'keep' }
  | { readonly kind: 'release'; readonly reason: HoldReleaseReason }
  | { readonly kind: 'stale'; readonly ageH: number }
  | { readonly kind: 'expire'; readonly ageH: number }

type HoldTicket = HoldViewTicket
/** The host facts a hold verdict reads; the queue supplies git / process-table backed ones. */
export interface HoldFacts {
  readonly nowMs: number
  /** The branch's tip has landed on main (`gitTipOnMain`: revert-aware, own commits proven); false when unknown. */
  readonly tipOnMain: (branch: string) => boolean
  /** A live `kovo-dispatch` serving this queue declares the branch's stream. */
  readonly liveDispatcher: (branch: string) => boolean
}

const LIVE_STATES = new Set(['queued', 'in_flight'])

/** The verdict for one hold over the queue's tickets (one ticket per branch). */
export function holdVerdict(
  h: OperatorHold,
  entries: readonly HoldTicket[],
  facts: HoldFacts,
): HoldVerdict {
  const target = entries.find(e => e.branch === h.untilLanded)
  // Only a target landing stamped strictly after `h.at` releases: a ticket landed before the hold (an older round)
  // says nothing about it, and neither does its tip on main (that round's own landing); an unknown stamp falls
  // through to the git tip check below.
  if (targetLandedSince(entries, h)) return { kind: 'release', reason: 'until_landed' }
  const targetLive = target !== undefined && LIVE_STATES.has(target.state)
  const landedBeforeHold =
    target?.state === 'landed' && Date.parse(target.updatedAt ?? '') <= Date.parse(h.at)
  // A tip on main is a landing only while no live dispatcher still works the target: a branch cut from main with no
  // commits yet is a strict ancestor of main as soon as anything else lands (pmr-1f50bf9159ad), never a landing.
  if (
    !targetLive &&
    !landedBeforeHold &&
    facts.tipOnMain(h.untilLanded) &&
    !facts.liveDispatcher(h.untilLanded)
  )
    return { kind: 'release', reason: 'until_landed' }
  const held = entries.find(e => e.branch === h.branch)
  // No ticket yet (a pre-ticket hold): keep it until the target lands or the hold expires below. A ticket settled
  // before the hold was set (an old superseded / landed round) says nothing about the hold: only a settle stamped
  // strictly after `h.at` releases it; an unknown stamp keeps the hold (fail closed: it still expires below).
  if (held !== undefined && settledAfter(held, h.at)) {
    if (held.state === 'landed') return { kind: 'release', reason: 'held_landed' }
    if (held.state === 'superseded') return { kind: 'release', reason: 'held_dropped' }
  }
  const ageMs = facts.nowMs - Date.parse(h.at)
  if (!(ageMs >= HOLD_STALE_MS) || targetLive || facts.liveDispatcher(h.untilLanded))
    return { kind: 'keep' }
  const ageH = Math.floor(ageMs / HOUR_MS)
  return ageMs >= HOLD_EXPIRE_MS ? { kind: 'expire', ageH } : { kind: 'stale', ageH }
}

/** The hold that keeps `branch` from landing now, or null: none, or one the next sweep would release or expire. */
export function landingHold(
  q: { readonly entries: readonly HoldTicket[]; readonly holds?: readonly OperatorHold[] },
  branch: string,
  facts: HoldFacts,
): OperatorHold | null {
  const h = (q.holds ?? []).find(x => x.branch === branch)
  if (!h) return null
  const { kind } = holdVerdict(h, q.entries, facts)
  return kind === 'release' || kind === 'expire' ? null : h
}

/** Drop every released / expired hold from `q` (under the queue flock); returns the log lines. */
export function sweepHolds(
  q: { readonly entries: readonly HoldTicket[]; holds?: OperatorHold[] },
  facts: HoldFacts,
): string[] {
  const lines: string[] = []
  const kept: OperatorHold[] = []
  for (const h of q.holds ?? []) {
    const v = holdVerdict(h, q.entries, facts)
    if (v.kind === 'release') lines.push(`HOLD_AUTO_RELEASED branch=${h.branch} reason=${v.reason}`)
    else if (v.kind === 'expire')
      lines.push(`HOLD_EXPIRED branch=${h.branch} until-landed=${h.untilLanded} age_h=${v.ageH}`)
    else kept.push(h)
  }
  if (q.holds && kept.length !== q.holds.length) q.holds = kept
  return lines
}

/** `HOLD_STALE branch=… age_h=…` for every stale (or about-to-expire) hold (`--status`; read-only). */
export function staleHoldLines(
  q: { readonly entries: readonly HoldTicket[]; readonly holds?: readonly OperatorHold[] },
  facts: HoldFacts,
): string[] {
  return (q.holds ?? []).flatMap(h => {
    const v = holdVerdict(h, q.entries, facts)
    return v.kind === 'stale' || v.kind === 'expire'
      ? [`HOLD_STALE branch=${h.branch} until-landed=${h.untilLanded} age_h=${v.ageH}`]
      : []
  })
}

/** Is `branch` declared by a live `kovo-dispatch` serving `env`'s queue? The /proc table is read once, lazily. */
export function liveDispatcherProbe(
  env: Record<string, string | undefined> = process.env,
): (branch: string) => boolean {
  let live: ReturnType<typeof liveDispatchOwners> | null = null
  return branch => {
    live ??= liveDispatchOwners(readProcessTable('/proc', env))
    return liveDispatchDeclares(live, { branch, stream: streamKeyOf(branch), state: 'queued' })
  }
}

/**
 * Has local `branch` LANDED on local `main`, per the ONE revert-aware landed-on-main primitive (landed-on-main.mts)
 * bound to its current tip: a merge, or a fast-forward whose reflog proves own commits, that no live revert (or revert
 * series) on main undid. Bare ancestry is not a landing: a branch cut from main with no commits yet is `no_own_commits`
 * however far main moved, and a reverted landing is `pending`. An absent ref or a git fault is false (it keeps the
 * hold, which still expires by age); the repo's shared GitRun reuses one revert index per main head across ticks.
 */
export function gitTipOnMain(repo: string): (branch: string) => boolean {
  const run = spawnGitRun(repo)
  return branch => {
    const tipRef = `refs/heads/${branch}`
    try {
      const tip = run([
        'rev-parse',
        '--verify',
        '--quiet',
        '--end-of-options',
        `${tipRef}^{commit}`,
      ])
      if (tip.status !== 0) return false
      const v = landedOnMain(
        {
          branch,
          tipRefs: [tipRef],
          mainRefs: ['refs/heads/main'],
          landingRecords: [],
          witnessedTip: null,
          freshness: { kind: 'exact-tip', tip: tip.stdout.trim() },
        },
        run,
      )
      return v.kind === 'landed'
    } catch (err) {
      if (err instanceof LandedOnMainGitError) return false // a failed git read is never a landing
      throw err
    }
  }
}

/** The host-backed facts a consumer tick / `--status` sweeps holds with (git in `repo`, /proc for dispatchers). */
export function hostHoldFacts(
  repo: string,
  env: Record<string, string | undefined>,
  nowMs: number,
): HoldFacts {
  return { nowMs, tipOnMain: gitTipOnMain(repo), liveDispatcher: liveDispatcherProbe(env) }
}
