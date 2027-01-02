/**
 * Merge-train priority lane (pure helpers for scripts/lib/merge-train-queue.mjs).
 *
 * A ticket is `critical` > `high` > `normal` > `low` (default `normal`). `critical` = fix-forwards that repair
 * main; `high` = flagship council cutover streams; `low` = background recall / bug-hunt streams. The next batch
 * is the oldest ready tickets of the highest ready lane, up to the same `max` cap for every lane (a lone critical
 * is still a solo batch and never coalesce-waits), so a burst of independent fixes lands in one gate cycle.
 * Spare slots (E2L-BACKLOG a): a non-P0 batch (highest ready lane or starvation-guard lane) keeps the chosen lane's
 * tickets first, then fills its spare slots up to `max` with the remaining ready tickets in claim-lane order (higher
 * lane first, oldest first within a lane; `piggybacked`, ejected first on a red gate by merge-batch), so an age-boosted
 * ticket alone in its lane never shrinks the batch to one branch while lower lanes wait.
 * P0 batch (P0-RECALL-PREEMPT: a, ACCELERATE-WAVE2: b): while a ticket enqueued `critical` is ready, the batch holds
 * every such ticket first, and its spare slots (up to `max`) are filled with the oldest `normal`/`high` rider, ready
 * tickets whose OWN priority is `high`, then (E2L-NORMAL-STARVE a) lane-compatible `normal`, then `low` tickets (oldest
 * first; `piggybacked`). An age-boosted ticket never rides in a P0 batch by its boosted lane. merge-batch composes the
 * critical members first and, when the batch fails, ejects the piggybacked highs (re-gating the criticals alone at
 * once, settling the highs solo in parallel), so a high can never defer or split a P0. Queue order only: kernel
 * review, red lock and every gate still apply to the P0 batch.
 * Drum lane (TOC-SYSTEMS-V2: b): a ticket enqueued `high` that feeds the ACTIVE value-stream drum
 * (merge-train-drum.mts) claims in its own `drum` lane: critical > drum > high > normal > low. A drum batch holds the
 * drum tickets first, then piggybacked `high`, `normal`, then `low` tickets; a P0 batch piggybacks drum feeders before
 * plain highs. With no active drum (or no ready feeder) selection is exactly the four-lane one.
 * Starvation guard: when tickets ranked below the previous claimed batch's lane are ready, the next batch is the
 * lane of the OLDEST such ticket, so every lane down to `normal` gets a turn after at most one batch per higher lane.
 * It never passes a ticket that waited longer: while an older one, lifted by its age boost, ranks above that lane, the
 * highest lane leads as usual (on 2026-12-26 tickets of 5 to 15 minutes gated twice ahead of `high` ones of 40).
 * `low` never takes that turn from a higher lane (a burst of background fixes would lead every other batch while
 * `high` waits): it fills spare slots and leads when nothing higher is ready. Waiting never lifts a `low` ticket: who sets
 * it asks to land after everyone else.
 *
 * Overdue P0 lead (P0-FIX-ORDER a): with no ticket enqueued `critical` waiting, a ready ticket that claims an OPEN,
 * non-deferred post-merge P0 past its 60 min resolve target leads the next batch, head or stacked, oldest P0 first, ahead of the
 * lane, drum, starvation-turn, rest-before-kernel and gate-lane choices (`leadWithOverdueP0`, merge-train-overdue-p0.mts).
 * The oldest P0's ticket sets the kernel class, gate lane and Docker side; the other overdue tickets of both lead beside it, the
 * rest of the batch fills in the usual order, and overdue tickets of the other class lead a next batch. Queue
 * order only: nothing running is preempted, the ticket stays `high`, every gate is unchanged. A head that already
 * failed (`failedHeads`, merge-train-batch-size.mts) leads no more until its sha changes; an unreadable P0 ledger
 * leaves the usual order. Tickets joining a red batch's retest keep the usual order.
 *
 * Fleet lanes (FLEET-PRIORITY-LANES): `p0|p1|p2|p3` (any case) alias `critical|high|normal|low` everywhere a priority
 * is accepted (kovo-dispatch `--priority` / `--merge-priority`, DAG `priority` / `mergePriority`, the queue CLI,
 * run-batch job `priority`). Age boost: a ticket/job that has waited `KOVO_PRIORITY_AGE_BOOST_SEC` (default 20m;
 * 0 = off) climbs one lane per elapsed interval, never above P0, so P2/P3 work cannot starve behind a P0/P1 flood. A `low`
 * ticket of this queue does not climb (see above); a P3 job in the pool does.
 *
 * Critical-lane admission (`admitTicketLane`, applied by merge-train-queue-store.mts `enqueueBranch`): a branch whose
 * commits claim an OPEN post-merge P0 (`Fixes-post-merge:` trailers) is floored to `high`,
 * whatever lower lane the caller passed (stall re-own, orphan repair, manual re-dispatch): a post-merge review finding
 * is not an emergency (STRICT-CRITICAL). A requested `critical` is admitted only while `main-red.lock` is present,
 * with an operator `--critical-reason`, or for a merge-train tooling fix (`isTrainToolingDiff`, LINE-SKIP: a); any
 * other (e.g. a wave branch, or one whose only basis is an open P0) is capped to `high` (TRAIN-SPEED-2). Inside the
 * critical lane the tickets claim by admission class, then age: `main_red`, `operator`, then `train_tooling`
 * (RETRO-VELOCITY-FIXES b), so a main-red fix or an operator campaign ticket never waits behind tooling fixes.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { entryDrum } from './merge-train-drum.mts'
import { claimMates, gateLaneOrder, sameLaneAndDocker } from './merge-train-lane-hint.mts'
import { queueAgeStart, type QueueAged } from './merge-train-first-enqueue.mts'
import type { PassRateLane } from './merge-train-batch-size.mts'
import { openP0s, type OverdueP0Ticket } from './merge-train-overdue-p0.mts'

export const TICKET_PRIORITIES = Object.freeze(['critical', 'high', 'normal', 'low'] as const)
export type TicketPriority = (typeof TICKET_PRIORITIES)[number]

function isTicketPriority(v: unknown): v is TicketPriority {
  return (TICKET_PRIORITIES as readonly unknown[]).includes(v)
}

/** 0 = most urgent (`critical`). */
function rank(p: TicketPriority): number {
  return TICKET_PRIORITIES.indexOf(p)
}

/** `p0..p3` fleet aliases, index-aligned with TICKET_PRIORITIES (`p0` = `critical`). */
export const PRIORITY_ALIASES = Object.freeze(['p0', 'p1', 'p2', 'p3'] as const)

/**
 * Canonical lane for a case-insensitive lane name or `p0..p3` alias; any other value is returned unchanged so the
 * caller's own validator reports the operator's original input.
 */
export function normalizeTicketPriority(raw: unknown): unknown {
  if (typeof raw !== 'string') return raw
  const key = raw.trim().toLowerCase()
  const alias = (PRIORITY_ALIASES as readonly string[]).indexOf(key)
  if (alias >= 0) return TICKET_PRIORITIES[alias]
  return isTicketPriority(key) ? key : raw
}

/** Requested priority: `undefined`/`null` -> `null` (keep the previous one); anything else must be legal. */
export function parseTicketPriority(raw: unknown): TicketPriority | null {
  if (raw === undefined || raw === null) return null
  const p = normalizeTicketPriority(raw)
  if (isTicketPriority(p)) return p
  throw new Error(
    `merge-train priority must be one of ${TICKET_PRIORITIES.join('|')} (got '${String(raw)}'); aliases ${PRIORITY_ALIASES.join('|')}`,
  )
}

/** Default age-boost interval: one lane per 20 minutes of waiting. */
export const DEFAULT_PRIORITY_AGE_BOOST_MS = 20 * 60_000

/** `KOVO_PRIORITY_AGE_BOOST_SEC` (non-negative integer seconds; 0 disables the boost) in ms. Invalid -> throws. */
export function priorityAgeBoostMs(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number {
  const raw = env.KOVO_PRIORITY_AGE_BOOST_SEC
  if (raw === undefined || raw.trim() === '') return DEFAULT_PRIORITY_AGE_BOOST_MS
  if (!/^\d{1,7}$/.test(raw.trim()))
    throw new Error(`KOVO_PRIORITY_AGE_BOOST_SEC must be a non-negative integer (got '${raw}')`)
  return Number(raw.trim()) * 1000
}

/**
 * Effective rank (0 = P0) of a `priority` that has waited `waitedMs`: one lane up per `boostMs`, never above P0.
 * `boostMs` 0 disables the boost.
 */
export function effectiveRank(priority: TicketPriority, waitedMs: number, boostMs: number): number {
  const base = rank(priority)
  if (!(boostMs > 0) || !(waitedMs > 0)) return base
  return Math.max(0, base - Math.floor(waitedMs / boostMs))
}

/** Lane of `effectiveRank`. */
export function agedPriority(
  priority: TicketPriority,
  waitedMs: number,
  boostMs: number,
): TicketPriority {
  return TICKET_PRIORITIES[effectiveRank(priority, waitedMs, boostMs)]
}

/** Priority stored on a queue entry. Entries persisted before the field existed are `normal`. */
export function entryPriority(entry: { readonly priority?: unknown }): TicketPriority {
  if (!('priority' in entry) || entry.priority === undefined) return 'normal'
  if (isTicketPriority(entry.priority)) return entry.priority
  throw new Error(`merge-train queue entry has an illegal priority '${String(entry.priority)}'`)
}

/**
 * Claim lanes, most urgent first. `drum` = tickets enqueued `high` that feed the ACTIVE value-stream drum
 * (merge-train-drum.mts); every other ticket's claim lane is its (age-boosted) ticket lane.
 */
export const CLAIM_LANES = Object.freeze(['critical', 'drum', 'high', 'normal', 'low'] as const)
export type ClaimLane = (typeof CLAIM_LANES)[number]

function isClaimLane(v: unknown): v is ClaimLane {
  return (CLAIM_LANES as readonly unknown[]).includes(v)
}

/** 0 = most urgent (`critical`); `drum` ranks between `critical` and `high`. */
function laneRank(l: ClaimLane): number {
  return CLAIM_LANES.indexOf(l)
}

/** The next batch: a priority lane, the drum lane (its leads feed `drumId`), or overdue P0 fixes. */
export type LaneSelection<T> =
  | {
      readonly kind: 'priority'
      readonly lane: TicketPriority
      /** Claim order: the lead (a P0 batch's critical tickets, else the chosen lane's), then the piggybacked riders. */
      readonly picked: readonly T[]
      /** The riders filling the batch's spare slots (a suffix of `picked`; see the header's spare-slot rule). */
      readonly piggybacked: readonly T[]
      /**
       * A P0 batch's oldest-normal rider (NORMAL-LANE-STARVE: a): the oldest ticket enqueued `normal` or `high`, the
       * first piggybacked member, so a steady critical stream never starves the normal lane. Null when none rides.
       */
      readonly rider: T | null
    }
  | {
      readonly kind: 'drum'
      readonly lane: 'drum'
      readonly drumId: string
      /** Claim order: the drum tickets first, then the piggybacked `high`, `normal`, then `low` tickets. */
      readonly picked: readonly T[]
      /** The `high` / `normal` / `low` tickets filling the drum batch's spare slots (a suffix of `picked`). */
      readonly piggybacked: readonly T[]
    }
  | {
      readonly kind: 'overdue_p0'
      /** The first lead's own claim lane (the lane rotation counts this batch as that lane's). */
      readonly lane: ClaimLane
      /** The oldest overdue P0: the first lead fixes it. */
      readonly p0: string
      readonly p0AgeMs: number
      /** Claim order: the overdue tickets (oldest P0 first, both kernel classes), then every other one as usual. */
      readonly picked: readonly T[]
      readonly piggybacked: readonly T[]
    }

/** Age-boost inputs for a queue claim: `boostMs` (0 = off) and the queue's logical clock `nowMs`. */
export interface LaneAging {
  readonly boostMs: number
  readonly nowMs: number
}

export type QueuedTicket = QueueAged & { readonly priority?: unknown }

/**
 * Queue logical clock: the newest `enqueuedAt` of any entry (ms; NaN when none parses). A ticket can only starve
 * while NEWER tickets keep arriving and landing ahead of it, so its wait measured against the newest arrival is
 * its starvation age; an idle queue drains through the lane rotation without needing a boost.
 */
export function queueClockMs(entries: readonly QueuedTicket[]): number {
  return entries.reduce((m, e) => {
    const t = Date.parse(String(e.enqueuedAt ?? ''))
    return Number.isFinite(t) && !(t <= m) ? t : m
  }, Number.NaN)
}

/** Effective (age-boosted) lane of a queued ticket under `aging`, waiting since its `queueAgeStart`. `low` stays `low`. */
export function ticketLane(e: QueuedTicket, aging: LaneAging): TicketPriority {
  const at = Date.parse(queueAgeStart(e))
  const waited = Number.isFinite(at) && Number.isFinite(aging.nowMs) ? aging.nowMs - at : 0
  const own = entryPriority(e)
  return own === 'low' ? own : agedPriority(own, waited, aging.boostMs)
}

type DrumTagged = QueuedTicket & { readonly drum?: unknown; readonly laneAdmission?: unknown }

/** Does `e` (enqueued `high`) feed the active drum `activeDrum` (`null` = no active drum)? */
function feedsActiveDrum(e: DrumTagged, activeDrum: string | null): boolean {
  if (activeDrum === null || entryPriority(e) !== 'high') return false
  const tag = entryDrum(e)
  return tag.kind === 'feeds' && tag.drumId === activeDrum
}

/** Claim lane of a queued ticket: `drum` while it feeds the active drum un-boosted, else its aged ticket lane. */
export function claimLaneOf(e: DrumTagged, aging: LaneAging, activeDrum: string | null): ClaimLane {
  const aged = ticketLane(e, aging)
  return aged === 'high' && feedsActiveDrum(e, activeDrum) ? 'drum' : aged
}

/**
 * Choose the next batch from `ready` (already ordered oldest first) by claim lane: critical > active drum > high >
 * normal > low (age-boosted). `lastLane` is the lane of the previous claimed batch (`null` when none was recorded);
 * `activeDrum` the DBR engine's active drum id (`null` = none: drum tags rank as plain `high`, selection unchanged).
 */
export function selectPriorityBatch<T extends LaneClassified>(
  ready: readonly T[],
  lastLane: ClaimLane | null,
  max: number,
  aging: LaneAging,
  activeDrum: string | null,
): LaneSelection<T> {
  if (ready.length === 0)
    return { kind: 'priority', lane: 'normal', picked: [], piggybacked: [], rider: null }
  const laneOf = (e: T) => claimLaneOf(e, aging, activeDrum)
  // A ticket enqueued as critical (its OWN priority, not age-boosted) always takes the next batch: the anti-starvation
  // rotation must not hand a true P0's turn to a lower lane. Boosted tickets still fill the batch's spare slots.
  const trueP0 = ready.some(e => entryPriority(e) === 'critical')
  // Nor may it pass a ticket that waited longer: one lifted above the starved lane by its age, older than its lead.
  const passedOver =
    lastLane === null || trueP0
      ? -1
      : ready.findIndex(e => laneOf(e) !== 'low' && laneRank(laneOf(e)) > laneRank(lastLane))
  const candidate = ready[passedOver]
  const agedAhead = (lead: T) =>
    ready
      .slice(0, passedOver)
      .some(
        e =>
          ticketLane(e, aging) !== entryPriority(e) && laneRank(laneOf(e)) < laneRank(laneOf(lead)),
      )
  const starved = candidate && !agedAhead(candidate) ? candidate : undefined
  const lane: ClaimLane = starved
    ? laneOf(starved)
    : ready.map(laneOf).reduce((a, b) => (laneRank(b) < laneRank(a) ? b : a))
  const inLane = ready.filter(e => laneOf(e) === lane)
  if (lane === 'drum') {
    // Drum batch: the drum tickets (all enqueued `high`, never boosted) lead; spare slots go to tickets enqueued
    // `high`, `normal`, then `low` (oldest first; piggybacked, ejected first on a red gate by merge-batch).
    if (activeDrum === null) throw new Error('merge-train drum lane without an active drum')
    const own = inLane.slice(0, max)
    const rest = ready.filter(e => !inLane.includes(e))
    const piggybacked = [
      ...rest.filter(e => entryPriority(e) === 'high'),
      ...rest.filter(e => entryPriority(e) === 'normal'),
      ...rest.filter(e => entryPriority(e) === 'low'),
    ].slice(0, max - own.length)
    return { kind: 'drum', lane, drumId: activeDrum, picked: [...own, ...piggybacked], piggybacked }
  }
  // Within the chosen lane, tickets whose OWN priority is that lane go first (stable: oldest first): an age-boosted
  // backlog (e.g. after a red lock) must not crowd a true P0 out of its own lane. A true P0 batch holds its P0s, then
  // its spare slots go first to the oldest ticket enqueued `normal` or `high` (the rider: a steady P0 stream skips
  // the rotation above, so without it the normal lane never lands), then to tickets enqueued `high` (never an
  // age-boosted one), active-drum feeders first, then lane-compatible `normal` / `low` tickets (spareFill). The rider
  // counts against `max`; the P0s keep their order and slots.
  // A true P0 batch orders its P0s by admission class, then age (criticalClassOrder): a main-red fix first, then the
  // operator (campaign) tickets, then train tooling and open-P0 fix-forwards, so a flood of open-P0 tickets never
  // queues a campaign ticket behind it.
  const ownLane = inLane.filter(e => entryPriority(e) === lane)
  const own = (trueP0 ? criticalClassOrder(ownLane) : ownLane).slice(0, max)
  if (trueP0) {
    const spare = max - own.length
    const rider = spare > 0 ? (ready.find(isRiderTicket) ?? null) : null
    const highs = ready.filter(e => entryPriority(e) === 'high' && e !== rider)
    const feeders = highs.filter(e => feedsActiveDrum(e, activeDrum))
    const riders = [
      ...(rider ? [rider] : []),
      ...feeders,
      ...highs.filter(e => !feeders.includes(e)),
    ]
    const piggybacked = [...riders, ...spareFill(ready, own, riders)].slice(0, spare)
    return { kind: 'priority', lane, picked: [...own, ...piggybacked], piggybacked, rider }
  }
  // Any other batch (highest lane or starvation-guard lane): the chosen lane's tickets lead in their order, then the
  // spare slots up to `max` go to the remaining ready tickets in claim-lane order (higher lane first, oldest first
  // within a lane; piggybacked, ejected first on a red gate), so an age-boosted ticket alone in its lane never
  // shrinks the batch to one branch.
  const boosted = inLane.filter(e => entryPriority(e) !== lane)
  const lead = [...own, ...boosted].slice(0, max)
  const piggybacked = ready
    .filter(e => !lead.includes(e))
    .sort((a, b) => laneRank(laneOf(a)) - laneRank(laneOf(b)))
    .slice(0, max - lead.length)
  return { kind: 'priority', lane, picked: [...lead, ...piggybacked], piggybacked, rider: null }
}

/**
 * `sel` (an uncut selection over every ready ticket) led by the `overdue` P0 fixes among them (merge-train-overdue-p0.mts,
 * oldest P0 first; see the header), the others behind them in `sel`'s order. `sel` itself when none is overdue or a
 * ticket enqueued `critical` waits. `composeClaim` cuts it to the first lead's kernel class, gate lane and Docker side.
 */
export function leadWithOverdueP0<T extends LaneClassified>(
  sel: LaneSelection<T>,
  overdue: readonly OverdueP0Ticket<T>[],
  aging: LaneAging,
  activeDrum: string | null,
): LaneSelection<T> {
  const oldest = overdue[0]
  if (oldest === undefined || sel.picked.some(e => entryPriority(e) === 'critical')) return sel
  const leads = overdue.map(o => o.ticket)
  const piggybacked = sel.picked.filter(e => !leads.includes(e))
  return {
    kind: 'overdue_p0',
    lane: claimLaneOf(oldest.ticket, aging, activeDrum),
    p0: oldest.p0,
    p0AgeMs: oldest.ageMs,
    picked: [...leads, ...piggybacked],
    piggybacked,
  }
}

type LaneClassified = DrumTagged & {
  readonly nonKernel?: unknown
  readonly gateLane?: unknown
  readonly needsDocker?: unknown
}

/**
 * NORMAL-STARVE (E2L-NORMAL-STARVE a): the P0 batch's remaining spare slots go to the ready tickets enqueued
 * `normal`, then `low` (oldest first; never the rider), so a steady critical stream never parks the normal lane for
 * hours. A filler shares the critical lead's kernel class (a kernel batch never carries non-kernel tickets and vice
 * versa) and never splits the batch's gate lane (FULL vs scoped) or Docker side (unhinted tickets ride either). An
 * unverified filler is left queued by the claim's `isolateUnverified` (merge-train-batch-size.mts).
 */
function spareFill<T extends LaneClassified>(
  ready: readonly T[],
  own: readonly T[],
  riders: readonly T[],
): T[] {
  const first = own[0]
  if (first === undefined) return []
  const kernelLed = isKernelTicket(first)
  const mates = claimMates()
  for (const e of [...own, ...riders]) mates(e) // they ride whatever their lane; the first ones set the batch's
  const fill: T[] = []
  for (const p of ['normal', 'low'] as const) {
    for (const e of ready) {
      if (entryPriority(e) !== p || riders.includes(e) || isKernelTicket(e) !== kernelLed) continue
      if (mates(e)) fill.push(e)
    }
  }
  return fill
}

/**
 * Does `e` lead `sel`'s batch ahead of piggybacked riders that merge-batch ejects first on a red gate
 * (merge-batch-piggyback.mts `drumLeads`)? A drum batch's drum tickets, an overdue-P0 batch's overdue tickets, and the
 * chosen-lane tickets of a non-P0 priority batch that carries spare-slot riders. A true P0 batch's leads are its
 * `critical` tickets (never flagged).
 */
export function isPiggybackLead<T extends QueuedTicket>(sel: LaneSelection<T>, e: T): boolean {
  if (sel.piggybacked.includes(e)) return false
  if (sel.kind !== 'priority') return true
  return sel.piggybacked.length > 0 && !sel.picked.some(t => entryPriority(t) === 'critical')
}

/** Critical-lane claim order of an admission class (RETRO-VELOCITY-FIXES b): lower claims first. */
const CRITICAL_CLASS_RANK: Readonly<Record<CriticalAdmission['kind'], number>> = Object.freeze({
  main_red: 0,
  operator: 1,
  train_tooling: 2,
})

/**
 * Admission class of a queued critical ticket, read from its stored `laneAdmission` (admitTicketLane). An entry with
 * no stored critical admission (legacy ticket) claims last, beside `train_tooling`: never guessed into the campaign
 * class.
 */
function criticalAdmissionClass(entry: {
  readonly laneAdmission?: unknown
}): CriticalAdmission['kind'] {
  const a = entry.laneAdmission as { kind?: unknown; via?: { kind?: unknown } } | undefined | null
  if (!a || a.kind !== 'critical') return 'train_tooling'
  const kind = a.via?.kind
  if (typeof kind === 'string' && Object.hasOwn(CRITICAL_CLASS_RANK, kind))
    return kind as CriticalAdmission['kind']
  throw new Error(
    `merge-train queue entry has an illegal critical admission '${JSON.stringify(a)}'`,
  )
}

/**
 * Order of the tickets enqueued `critical` (stable, so oldest first inside a class): `main_red`, then `operator`,
 * then `train_tooling` (and legacy admission-less tickets). Every class ahead of `train_tooling` claims first and a
 * claim is only ever trimmed to a prefix, so a batch that holds any `train_tooling` ticket also holds the oldest
 * waiting `operator` ticket (its campaign slot, counted against max).
 */
function criticalClassOrder<T extends { readonly laneAdmission?: unknown }>(
  tickets: readonly T[],
): T[] {
  const rankOf = (e: T) => CRITICAL_CLASS_RANK[criticalAdmissionClass(e)]
  return [...tickets].sort((a, b) => rankOf(a) - rankOf(b))
}

/** A ticket that may ride a P0 batch as its oldest-normal rider: enqueued `normal` or `high` (its OWN priority). */
function isRiderTicket(e: QueuedTicket): boolean {
  const p = entryPriority(e)
  return p === 'normal' || p === 'high'
}

/** The rider `claimed` actually carries (null when the selection had none or sizing cut it). */
export function claimedRider<T>(claimed: readonly T[], sel: LaneSelection<T>): T | null {
  return sel.kind === 'priority' && sel.rider !== null && claimed.includes(sel.rider)
    ? sel.rider
    : null
}

/** The last claim's lane + rider, recorded on the queue file (`--status`): `null` before the first claim. */
interface LastClaim {
  readonly lane: ClaimLane
  readonly rider: string | null
  readonly at: string
}

/** `--status` line of the queue's last claim (`last_claim lane=<l> rider=<branch|->`); null before any claim. */
export function lastClaimStatusLine(q: { readonly lastClaim?: unknown }): string | null {
  const c = q.lastClaim
  if (c === undefined || c === null) return null
  const rec = c as Partial<LastClaim>
  if (!isClaimLane(rec.lane) || !(rec.rider === null || typeof rec.rider === 'string'))
    throw new Error(`merge-train queue has an illegal lastClaim '${JSON.stringify(c)}'`)
  return `  last_claim lane=${rec.lane} rider=${rec.rider ?? '-'} at=${String(rec.at)}`
}

/**
 * Non-kernel fast lane: inside the chosen lane, ready non-kernel tickets (`nonKernel: true`, classified at enqueue by
 * merge-train-git-facts.mts `isNonKernelBranch`; unclassified tickets count as kernel) form the batch without the lane's
 * kernel tickets, so they never wait on an R3-05 kernel review. Starvation guard: after NON_KERNEL_SWEEP_LIMIT
 * consecutive claims that passed over a ready kernel ticket the lane's kernel tickets form the batch alone (a kernel
 * batch never carries non-kernel tickets: GATE-KERNEL-LANE a); a ticket enqueued `critical` turns the fast lane off
 * (plain lane order: the P0s, then the piggybacked highs), so a true P0 is never delayed or crowded out of the sized
 * batch behind a piggybacked high.
 */
// Operator-specified fairness bound (THROUGHPUT-5X-C), not a truncation: kernel tickets wait at most 2 claims.
export const NON_KERNEL_SWEEP_LIMIT = 2 // kovo-cap: physical:MERGE_TRAIN_KERNEL_STARVATION_BOUND

type KernelClassified = QueuedTicket & { readonly nonKernel?: unknown }
/** A ticket not classified non-kernel at enqueue (legacy unclassified tickets count as kernel). */
export const isKernelTicket = (e: { readonly nonKernel?: unknown }): boolean => e.nonKernel !== true

/**
 * Where a claim stacks (REST-BEFORE-KERNEL-HEAD): on main as the next `head`, or `stacked` as the depth-2 speculative
 * candidate on the in-flight head batch of pass-rate lane `on` (merge-train-speculative.mts).
 */
export type ClaimRole =
  | { readonly kind: 'head' }
  | { readonly kind: 'stacked'; readonly on: PassRateLane }
export const HEAD_CLAIM: ClaimRole = Object.freeze({ kind: 'head' })

/** ` stacked_on=<lane>` claim-line tag of a speculative candidate's claim (empty for a head claim). */
export function claimRoleTag(role: ClaimRole): string {
  switch (role.kind) {
    case 'head':
      return ''
    case 'stacked':
      return ` stacked_on=${role.on}`
    default:
      return assertNever(role)
  }
}

/**
 * Does the chosen lane's kernel class lead a mixed claim? A head claim (and a candidate behind a kernel or critical
 * head) keeps the fast lane: the rest class leads until NON_KERNEL_SWEEP_LIMIT claims passed over a kernel ticket.
 * A candidate stacked on a REST head is the kernel class whenever one is ready (REST-BEFORE-KERNEL-HEAD): the fast,
 * likely-green rest head lands first and the slow, likely-red kernel batch gates beside it instead of heading in front
 * of more rest work, so a ready kernel ticket waits behind one rest head (its candidate slot).
 */
function kernelLeads(nonKernelSweeps: number, role: ClaimRole): boolean {
  switch (role.kind) {
    case 'head':
      return nonKernelSweeps >= NON_KERNEL_SWEEP_LIMIT
    case 'stacked':
      return role.on === 'rest' || nonKernelSweeps >= NON_KERNEL_SWEEP_LIMIT
    default:
      return assertNever(role)
  }
}

/** Claim order of the chosen lane's `picked` tickets under the fast lane and its starvation guard (one class). */
export function fastLaneOrder<T extends KernelClassified>(
  picked: readonly T[],
  nonKernelSweeps: number,
  role: ClaimRole,
): readonly T[] {
  const kernel = picked.filter(isKernelTicket)
  const fast = picked.filter(e => !isKernelTicket(e))
  if (!kernel.length || !fast.length || picked.some(e => entryPriority(e) === 'critical'))
    return picked
  return kernelLeads(nonKernelSweeps, role) ? kernel : fast
}

/** One claim before sizing: its ordered tickets and the pass-rate lane that sizes it (merge-train-batch-size.mts). */
export interface ComposedClaim<T> {
  readonly tickets: readonly T[]
  readonly lane: PassRateLane
}

/**
 * Compose `sel` (selectPriorityBatch) into one claim under the fast lane's `nonKernelSweeps` (GATE-KERNEL-LANE a)
 * and the gate-lane split's `fullSweeps` (merge-train-lane-hint.mts), for a claim of `role` (head or stacked
 * speculative candidate: `kernelLeads`). A true P0 claim (a ticket enqueued `critical`)
 * is unchanged: its tickets, then the piggybacked riders, sized by the `critical` lane. Any other claim is
 * homogeneous: `fastLaneOrder` picks the lead class, `gateLaneOrder` its gate lane (FULL vs scoped, same starvation
 * bound), its first ticket the Docker side (`sameLaneAndDocker`), only riders of that class, gate lane and side ride, and
 * it is sized by the `kernel` or `rest` lane of that class.
 * An overdue-P0 batch skips both choices: its first lead (the oldest P0's fix) sets the class, gate lane and side.
 */
export function composeClaim<T extends LaneClassified>(
  sel: LaneSelection<T>,
  sweeps: { readonly nonKernel: number; readonly full: number },
  role: ClaimRole,
): ComposedClaim<T> {
  if (sel.picked.some(e => entryPriority(e) === 'critical'))
    return { tickets: sel.picked, lane: 'critical' }
  const leads = sel.picked.filter(e => !sel.piggybacked.includes(e))
  const lead =
    sel.kind === 'overdue_p0'
      ? leads.filter(e => isKernelTicket(e) === isKernelTicket(leads[0] ?? e))
      : gateLaneOrder(
          fastLaneOrder(leads, sweeps.nonKernel, role),
          sweeps.full >= NON_KERNEL_SWEEP_LIMIT,
        )
  const first = lead[0]
  const kernelLed = first === undefined || isKernelTicket(first)
  const riders = sel.piggybacked.filter(e => isKernelTicket(e) === kernelLed)
  return { tickets: sameLaneAndDocker([...lead, ...riders]), lane: kernelLed ? 'kernel' : 'rest' }
}

/** Counter after claiming `claimed` (non-empty) from the lane's `picked`: 0 on a kernel claim, +1 when one waited. */
export function nextNonKernelSweeps(
  prev: number,
  picked: readonly KernelClassified[],
  claimed: readonly KernelClassified[],
): number {
  if (claimed.some(isKernelTicket)) return 0
  return picked.some(isKernelTicket) ? prev + 1 : prev
}

/** `consecutiveNonKernelSweeps` recorded on the queue file (0 when absent: queues written before the fast lane). */
export function queueNonKernelSweeps(q: { readonly consecutiveNonKernelSweeps?: unknown }): number {
  const n = q.consecutiveNonKernelSweeps
  if (n === undefined) return 0
  if (Number.isSafeInteger(n) && (n as number) >= 0) return n as number
  throw new Error(`merge-train queue has an illegal consecutiveNonKernelSweeps '${String(n)}'`)
}

/** Previous claim lane recorded on the queue file (absent on queues written before the priority lane). */
export function queueLastLane(q: { readonly lastLane?: unknown }): ClaimLane | null {
  if (q.lastLane === undefined || q.lastLane === null) return null
  if (isClaimLane(q.lastLane)) return q.lastLane
  throw new Error(`merge-train queue has an illegal lastLane '${String(q.lastLane)}'`)
}

/** ` priority=<lane>` log/status tag (empty for normal tickets). */
export function priorityTag(entry: { readonly priority?: unknown }): string {
  const p = entryPriority(entry)
  return p === 'normal' ? '' : ` priority=${p}`
}

/**
 * Claim log line: `claimed <branch>@<sha12>[ priority=<lane>] ...[ lane=<lane>[ (age-boosted)]` +
 * `[ n=<claimed> (+<k> high +<j> normal)[ rider=<branch>][ normal_fill=<f>]]][ non_kernel_sweeps=<n>]` (`f` = the
 * normal tickets a P0 batch carries beyond its rider; the lane tag shows when the
 * lead is age-boosted or riders ride); a drum batch reports
 * `lane=drum drum=<id> n=<claimed>[ (+<k> high[ +<j> normal])]`, a batch led by an overdue P0's fix
 * `lead=overdue_p0 p0=<id> p0_age_min=<m> lane=<lane> n=<claimed>[ (+...)]`. Riders = the selection's piggybacked
 * tickets.
 */
export function formatClaimLine<
  T extends KernelClassified & { readonly branch: string; readonly sha: string },
>(claimed: readonly T[], sel: LaneSelection<T>, nonKernelSweeps: number): string {
  const tickets = claimed.map(e => `${e.branch}@${e.sha.slice(0, 12)}${priorityTag(e)}`).join(' ')
  const riders = claimed.filter(e => sel.piggybacked.includes(e))
  const counts = TICKET_PRIORITIES.map(
    p => [p, riders.filter(e => entryPriority(e) === p).length] as const,
  )
  const riding = counts.filter(([, n]) => n > 0).map(([p, n]) => `+${n} ${p}`)
  const ride = riding.length ? ` (${riding.join(' ')})` : ''
  const boosted =
    sel.kind === 'priority' &&
    claimed.some(e => entryPriority(e) !== sel.lane && !sel.piggybacked.includes(e))
  const laneTag = ` lane=${sel.lane}${boosted ? ' (age-boosted)' : ''}`
  const rider = claimedRider(claimed, sel)
  // NORMAL-STARVE: the `normal` tickets a P0 batch carries beyond its rider (spareFill).
  const p0 = sel.kind === 'priority' && claimed.some(e => entryPriority(e) === 'critical')
  const fill = p0 ? riders.filter(e => entryPriority(e) === 'normal' && e !== rider).length : 0
  const lane =
    sel.kind === 'drum'
      ? ` lane=drum drum=${sel.drumId} n=${claimed.length}${ride}`
      : sel.kind === 'overdue_p0'
        ? ` lead=overdue_p0 p0=${sel.p0} p0_age_min=${Math.floor(sel.p0AgeMs / 60_000)}${laneTag} n=${claimed.length}${ride}`
        : riders.length > 0
          ? `${laneTag} n=${claimed.length}${ride}${rider ? ` rider=${rider.branch}` : ''}` +
            (fill ? ` normal_fill=${fill}` : '')
          : boosted
            ? laneTag
            : ''
  return `claimed ${tickets}${lane}${nonKernelSweeps > 0 ? ` non_kernel_sweeps=${nonKernelSweeps}` : ''}`
}

/**
 * One `status` line per ticket: `<branch> state=<s> sha=<12>[ priority=<lane>][ capped=critical reason=<r>]` +
 * `[ lane=docs-only]` (a docs-only ticket lands through the fast lane: merge-batch-docs-lane.mts).
 */
export function formatStatusLines(
  entries: readonly {
    readonly branch: string
    readonly sha: string
    readonly state: string
    readonly priority?: unknown
    readonly laneAdmission?: unknown
    readonly docsOnly?: unknown
  }[],
): string {
  return entries
    .map(e => {
      const docs = e.docsOnly === true ? ' lane=docs-only' : ''
      return `${e.branch} state=${e.state} sha=${e.sha.slice(0, 12)}${priorityTag(e)}${cappedTag(e)}${docs}\n`
    })
    .join('')
}

/** Operator reasons for the explicit critical lane (queue CLI `--priority critical --critical-reason <r>`). */
export const CRITICAL_REASONS = Object.freeze(['merge-infra', 'main-red', 'p0'] as const)
export type CriticalReason = (typeof CRITICAL_REASONS)[number]

/** `--critical-reason`: `undefined`/`null` -> `null` (no operator lane); anything else must be legal. */
export function parseCriticalReason(raw: unknown): CriticalReason | null {
  if (raw === undefined || raw === null) return null
  if ((CRITICAL_REASONS as readonly unknown[]).includes(raw)) return raw as CriticalReason
  throw new Error(
    `merge-train critical reason must be one of ${CRITICAL_REASONS.join('|')} (got '${String(raw)}')`,
  )
}

/**
 * Why a ticket rides the critical lane: the only three fix-forward admissions. An open post-merge P0 is NOT one
 * (STRICT-CRITICAL): it floors to `high` (`LaneAdmission` `p0_floor`).
 */
export type CriticalAdmission =
  | { readonly kind: 'main_red' }
  | { readonly kind: 'operator'; readonly reason: CriticalReason }
  | { readonly kind: 'train_tooling' }

/** Merge-train tooling files (LINE-SKIP: a): exact paths, then path prefixes. */
const TRAIN_TOOLING_FILES: ReadonlySet<string> = new Set([
  'scripts/merge-batch.mjs',
  'scripts/merge-queue-daemon.mjs',
  'scripts/merge-stream.sh',
  'scripts/worker-gate.sh',
  'scripts/lib/test-impact.ts',
])
const TRAIN_TOOLING_PREFIXES = Object.freeze([
  'scripts/lib/merge-train-',
  'scripts/lib/merge-queue-',
  'scripts/lib/pre-enqueue-',
  'scripts/lib/post-merge-review',
  'scripts/lib/post-merge-p0-',
] as const)
const TESTS_PREFIX = 'tests/'
const isTrainToolingFile = (p: string): boolean =>
  TRAIN_TOOLING_FILES.has(p) || TRAIN_TOOLING_PREFIXES.some(prefix => p.startsWith(prefix))

/**
 * Is a branch's whole diff (vs base, `git diff --name-only base...head`) a merge-train tooling fix: every path is a
 * train tooling file or under `tests/`, and at least one is a tooling file (a tests-only diff fixes no train)?
 * The caller ANDs it with the kernel classification (a kernel-manifest test file is never train tooling).
 */
export function isTrainToolingDiff(changed: readonly string[]): boolean {
  return (
    changed.some(isTrainToolingFile) &&
    changed.every(p => isTrainToolingFile(p) || p.startsWith(TESTS_PREFIX))
  )
}

/** May these paths change nothing but tests? No path at all names no scope: false. */
export function isTestsOnlyDiff(changed: readonly string[]): boolean {
  return changed.length > 0 && changed.every(p => p.startsWith(TESTS_PREFIX))
}

/** Lane a ticket is enqueued at, with the typed reason (stored on the ticket as `laneAdmission`). */
export type LaneAdmission =
  | { readonly kind: 'as_requested'; readonly priority: Exclude<TicketPriority, 'critical'> }
  | {
      readonly kind: 'critical'
      readonly priority: 'critical'
      readonly from: TicketPriority
      readonly via: CriticalAdmission
    }
  /** The head claims an open post-merge P0: floored (or, from a bare `critical`, capped) to `high`. */
  | {
      readonly kind: 'p0_floor'
      readonly priority: 'high'
      readonly from: TicketPriority
      readonly id: string
    }
  | {
      readonly kind: 'capped'
      readonly priority: 'high'
      readonly from: 'critical'
      readonly reason: 'not_fix_forward'
    }

/** Log line for an admission that changed or claimed the lane (`null` = as requested, nothing to log). */
export function laneAdmissionLine(branch: string, a: LaneAdmission): string | null {
  switch (a.kind) {
    case 'as_requested':
      return null
    case 'capped':
      return `PRIORITY_CAPPED branch=${branch} from=${a.from} to=${a.priority} reason=${a.reason}`
    case 'p0_floor':
      if (a.from === 'high') return null
      return a.from === 'critical'
        ? `PRIORITY_CAPPED branch=${branch} from=critical to=high reason=open_p0 id=${a.id}`
        : `PRIORITY_FLOOR branch=${branch} from=${a.from} to=high reason=open_p0 id=${a.id}`
    case 'critical':
      switch (a.via.kind) {
        case 'main_red':
          return `PRIORITY_ADMITTED branch=${branch} to=critical reason=main_red`
        case 'operator':
          return `PRIORITY_ADMITTED branch=${branch} to=critical reason=operator:${a.via.reason}`
        case 'train_tooling':
          return `PRIORITY_ADMITTED branch=${branch} to=critical reason=train_tooling`
        default:
          return assertNever(a.via)
      }
    default:
      return assertNever(a)
  }
}

function assertNever(x: never): never {
  throw new Error(`merge-train lane admission: unexpected ${JSON.stringify(x)}`)
}

/**
 * The first P0 id the ticket's commits claim (`claimedP0s`: `Fixes-post-merge:` trailers,
 * computed by the enqueuer from the real commits) that is an OPEN, non-deferred post-merge P0, else null.
 */
export function openP0Of(claimedP0s: readonly string[], env: NodeJS.ProcessEnv): string | null {
  if (claimedP0s.length === 0) return null
  const open = openP0s(env)
  return claimedP0s.find(id => open.has(id)) ?? null
}

/** The operator reason a re-enqueue or an orphan repair keeps from the ticket's stored `laneAdmission` (else null). */
export function keptOperatorReason(
  kept: { readonly laneAdmission?: unknown } | null,
): CriticalReason | null {
  const via = (kept?.laneAdmission as { via?: { kind?: unknown; reason?: unknown } } | undefined)
    ?.via
  return via?.kind === 'operator' ? parseCriticalReason(via.reason) : null
}

/**
 * The single critical-lane admission point (applied by merge-train-queue-store.mts `enqueueBranch` to every enqueue path).
 * `requested` is the already-resolved lane (explicit, kept, or `normal`). Critical = fix-forwards that repair main:
 *   (a) `critical` requested while `main-red.lock` is present in the gate state dir (a main-red fix-forward);
 *   (b) `critical` requested with an explicit operator `criticalReason` (queue CLI `--critical-reason`); a
 *       lane-less re-enqueue (`kept` = the current ticket) keeps a stored operator reason. A stated reason wins over
 *       (a): a `merge-infra` fix queued while main is red never lands as the red's fix;
 *   (c) `critical` requested by a non-kernel branch whose whole diff is merge-train tooling (`ticket.trainTooling`,
 *       computed by the enqueuer from the real diff via `isTrainToolingDiff`, never from the branch name).
 * Otherwise a head whose commits claim an OPEN, non-deferred post-merge P0 (`ticket.claimedP0s`: `Fixes-post-merge:`
 * trailers, computed by the enqueuer from the real commits, never from the branch or stream
 * name) floors to `high` (`p0_floor`; a requested `critical` with only that basis is capped to `high`): a post-merge
 * review finding is not an emergency (STRICT-CRITICAL). Any other requested `critical` is capped to `high`
 * (`PRIORITY_CAPPED ... reason=not_fix_forward`).
 */
export function admitTicketLane(
  ticket: {
    readonly criticalReason?: unknown
    readonly trainTooling?: boolean
    readonly claimedP0s: readonly string[]
  },
  requested: TicketPriority,
  kept: { readonly laneAdmission?: unknown } | null,
  env: NodeJS.ProcessEnv,
): LaneAdmission {
  const criticalReason =
    parseCriticalReason(ticket.criticalReason ?? null) ?? keptOperatorReason(kept)
  const via: CriticalAdmission | null =
    requested !== 'critical'
      ? null
      : criticalReason
        ? { kind: 'operator', reason: criticalReason }
        : existsSync(join(resolveKovoStatePath('gate', env), 'main-red.lock'))
          ? { kind: 'main_red' }
          : ticket.trainTooling === true
            ? { kind: 'train_tooling' }
            : null
  if (via) return { kind: 'critical', priority: 'critical', from: requested, via }
  const p0 = openP0Of(ticket.claimedP0s, env)
  if (p0) return { kind: 'p0_floor', priority: 'high', from: requested, id: p0 }
  if (requested !== 'critical') return { kind: 'as_requested', priority: requested }
  return { kind: 'capped', priority: 'high', from: 'critical', reason: 'not_fix_forward' }
}

/** ` capped=critical reason=not_fix_forward` for a ticket whose stored admission capped its lane, else ''. */
function cappedTag(entry: { readonly laneAdmission?: unknown }): string {
  const a = entry.laneAdmission
  if (!a || typeof a !== 'object') return ''
  const { kind, from, reason } = a as { kind?: unknown; from?: unknown; reason?: unknown }
  return kind === 'capped' ? ` capped=${String(from)} reason=${String(reason)}` : ''
}
