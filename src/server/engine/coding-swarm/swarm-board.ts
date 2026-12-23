/**
 * `SwarmBoard` (C43 W0): the regex-free, append-only shared facts board of the Coordinator + Dynamic Workers spine.
 *
 * Three raw event kinds, each frozen and sequence-numbered once appended (never rewritten, reordered or bucketed):
 *   - `note`      — free text a worker or the host posts with an explicit `SwarmNoteAudience` (bounded at the
 *                   registered `SWARM_BOARD_ENTRY_TEXT_MAX_BYTES` ceiling; every cut is reported to the truncation
 *                   sink and marked inline);
 *   - `lifecycle` — a worker was `spawned` in a `RootWorkerMode` on an area or `stopped` with its raw stop reason;
 *   - `confirmed` — a kernel-settled confirmation, deduplicated STRICTLY by its host-minted receipt id and, when the
 *                   caller has one, by `oracle` + kernel `operationKey`. No route families, path regexes or text
 *                   parsing: two confirmations are the same only when the kernel says so. Each NEW confirmation
 *                   writes its scrubbed `/kovo-shared/receipts/<receiptId>.json` capsule + `confirmed-findings.jsonl`
 *                   line through the run receipt plane (`bindReceiptPlane`, `shared-plane-receipts.ts`) and its
 *                   line names the capsule: `[severity cvss · primitive] -> /kovo-shared/receipts/<id>.json`.
 *
 * C54 M5: a `fact` note (`postFact`, the `kovo-board fact` verb) is the cross-worker shared fact: exact-value scrubbed of
 * Kovo vault values in memory by the REQUIRED fact plane (`bindFactPlane`, fail closed when unbound), exact-text
 * deduplicated, delivered to every sibling worker's scoped view, and mirrored by the plane to the durable
 * `/kovo-shared/shared-facts.jsonl` (full `redact()` there). A fact never targets an area and is never a lead.
 *
 * `readDeltaSince(cursor)` returns only the events appended after the caller's cursor, so a consumer appends the
 * delta to its own history and every earlier turn (its KV-cache prefix) stays byte-identical. A cursor outside
 * `[0, head]` is a caller bug and throws (never a silent full replay). `dispose()` drops all run-scoped state.
 *
 * C47-MWPI W0-S5: `readScopedDeltaFor(workerId, cursor)` is the O(N) per-worker view (confirmations, notes addressed
 * to that worker via `postMessage`, and lifecycle events of workers whose lease overlaps its own), and
 * `claimLease` applies the canonical whole-segment path-prefix lease rule the Root's `spawn_worker` enforces, keyed on
 * the composite `(area, lens, lane)` (`LeaseLane`): distinct lenses and the k slots of one pass@k attempt group lease
 * the same area concurrently; a confirmation by one attempt posts an `attempt_group` host fact to its running siblings.
 *
 * C44 cutover: this is the ONE swarm board of the production engine. Workers, the Coordinator, the deterministic
 * floor and the worker pool all post to it; it owns the exclusive area leases (one folded `Map`), and `listen()`
 * binds the single append listener (the worker pool's wake signal). `renderSwarmBoardEvent` is the one line format
 * every consumer (worker deltas, Coordinator footers, handoff seeds) renders.
 */
import { createHash } from 'node:crypto'
import type { Finding } from '../../../domain.ts'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { matchesTemplate } from '../../core/url/route-shape.ts'
import { redactExactValues, type NamedSecret } from '../../redact.ts'
import { BoardReadCursors } from './board-read-cursors.ts'
import type { LeaseLens, RootWorkerMode } from './coordinator-tool-surface.ts'
import { assertNever } from './seam-contracts.ts'
import {
  confirmationSeverityOf,
  type ConfirmedCapsule,
  type HostConfirmedProof,
  type SwarmBoardReceiptPlane,
  type SwarmConfirmationInput,
} from './shared-plane-receipts.ts'

/**
 * Trim and bound one board text at the registered `SWARM_BOARD_ENTRY_TEXT_MAX_BYTES` ceiling (shared by every swarm
 * board): a cut is reported to `onTruncated` with the omitted byte count and marked inline.
 */
export function boundBoardEntryText(
  text: string,
  onTruncated: (omittedBytes: number) => void,
): string {
  const buf = Buffer.from(text.trim(), 'utf8')
  if (buf.byteLength <= SWARM_BOARD_ENTRY_TEXT_MAX_BYTES) return buf.toString('utf8')
  const omitted = buf.byteLength - SWARM_BOARD_ENTRY_TEXT_MAX_BYTES
  onTruncated(omitted)
  const head = buf.subarray(0, SWARM_BOARD_ENTRY_TEXT_MAX_BYTES).toString('utf8')
  return `${head}… [${omitted} bytes omitted at the board entry ceiling]`
}

/**
 * Who a `note` is for — the explicit discriminant scoped deltas switch on (never inferred from text or key presence):
 *   - `board`       — an untargeted note (`kovo-board note`, floor summaries): full-board readers (the Root) only;
 *   - `fact`        — a vault-scrubbed shared fact (`kovo-board fact`): delivered to every sibling worker (no area);
 *   - `worker`      — addressed to one worker (`postMessage`): delivered to `toWorkerId` only;
 *   - `lead`        — a `kovo-board lead` hand-off for the canonical `targetArea` (optionally anchored to one exact
 *                     `route` / `oracle`, {@link LeadAnchor}): delivered ONLY to other non-`audit` workers whose own
 *                     area overlaps it (the Root reads the full board), deduplicated by area + route + text hash;
 *   - `all_workers` — a host system alert (e.g. `[auth_degraded]`): delivered to every worker;
 *   - `attempt_group` — the host fact that one pass@k attempt confirmed: delivered to the group's running siblings
 *                     (`toWorkerIds`, snapshotted at the confirmation) and, like every note, to the Root.
 */
export type SwarmNoteAudience =
  | { readonly audience: 'board' }
  | { readonly audience: 'fact' }
  | { readonly audience: 'worker'; readonly toWorkerId: string }
  | ({ readonly audience: 'lead'; readonly targetArea: string } & LeadAnchor)
  | { readonly audience: 'all_workers' }
  | {
      readonly audience: 'attempt_group'
      readonly group: string
      readonly toWorkerIds: readonly string[]
    }

/**
 * The exact operation a lead names (`kovo-board lead <area> --route "METHOD /path" --oracle X`): `route` is the
 * canonical `METHOD /path/template` ({@link leadRouteOf}), `null` when the lead names no operation. Only a confirmation
 * whose `operationKey` is that operation (and whose oracle matches a non-null `oracle`) settles the lead.
 */
export interface LeadAnchor {
  readonly route: string | null
  readonly oracle: string | null
}

/** A lead naming no exact operation (a free-text hand-off): never settled by a confirmation. */
export const UNANCHORED_LEAD: LeadAnchor = { route: null, oracle: null }

/** `postLead` result: the appended lead, or the earlier identical lead (same area + route + normalized text hash). */
export type LeadPost =
  | { readonly kind: 'posted'; readonly event: SwarmBoardEvent }
  | { readonly kind: 'duplicate'; readonly event: SwarmBoardEvent }

/** `METHOD /path` -> `{ method, template }` (canonical method, normalized path template); `null` for any other shape. */
function routeOf(raw: string): { readonly method: string; readonly template: string } | null {
  const text = raw.trim()
  const space = text.indexOf(' ')
  if (space <= 0) return null
  const path = text.slice(space + 1).trim()
  if (!path.startsWith('/') || path.includes(' ')) return null
  return { method: canonicalMethod(text.slice(0, space)), template: normalizePathTemplate(path) }
}

/** Canonical lead route `METHOD /path/template`, or `null` when `raw` is not the exact `METHOD /path` shape. */
export function leadRouteOf(raw: string): string | null {
  const r = routeOf(raw)
  return r === null ? null : `${r.method} ${r.template}`
}

/**
 * Whether a confirmation's `operationKey` is the lead's exact route: method-exact, and the same path template (or one
 * template matching the other's concrete path). A key that is not `METHOD /path` (an oracle name, a bare path, an
 * absolute URL) never matches: an unrelated confirmation never settles a lead.
 */
export function operationMatchesLeadRoute(route: string, operationKey: string): boolean {
  const a = routeOf(route)
  const b = routeOf(operationKey)
  if (a === null || b === null || a.method !== b.method) return false
  const [x, y] = [a.template, b.template]
  return x === y || matchesTemplate(x, y) || matchesTemplate(y, x)
}

/** sha256 of a lead text with whitespace runs folded (the lead dedup key's text part). */
const leadTextHash = (text: string): string =>
  createHash('sha256').update(text.split(/\s+/).filter(Boolean).join(' ')).digest('hex')

export type SwarmBoardEvent =
  | ({
      readonly seq: number
      readonly kind: 'note'
      readonly workerId: string
      readonly text: string
    } & SwarmNoteAudience)
  | {
      readonly seq: number
      readonly kind: 'lifecycle'
      readonly workerId: string
      readonly phase: 'spawned'
      readonly mode: RootWorkerMode
      readonly area: string
    }
  | {
      readonly seq: number
      readonly kind: 'lifecycle'
      readonly workerId: string
      readonly phase: 'stopped'
      readonly reason: string
    }
  | {
      readonly seq: number
      readonly kind: 'confirmed'
      readonly workerId: string
      readonly oracle: string
      readonly receiptId: string
      readonly operationKey?: string
      /** The row's scrubbed receipt capsule (`withheld` names why none was written). */
      readonly capsule: ConfirmedCapsule
    }

export type SwarmWorkerLifecycle =
  | { readonly phase: 'spawned'; readonly mode: RootWorkerMode; readonly area: string }
  | { readonly phase: 'stopped'; readonly reason: string }

export interface SwarmBoardDelta {
  /** Head sequence number after this delta; pass it back as the next cursor. */
  readonly cursor: number
  readonly events: readonly SwarmBoardEvent[]
}

type EventInput = SwarmBoardEvent extends infer E
  ? E extends unknown
    ? Omit<E, 'seq'>
    : never
  : never

/** One posted shared fact as the durable mirror receives it (already exact-scrubbed and bounded by the board). */
export interface SwarmSharedFact {
  readonly seq: number
  readonly workerId: string
  readonly text: string
}

/** Exact-value scrubber over Kovo-held values (vault, persona credentials, operator keys, minted values). */
export interface BoardVaultScrubber {
  /** Distinct exact values the scrubber matches (reported as `board.vault_scrubber_exact_values`). */
  readonly exactValues: number
  readonly scrub: (text: string) => string
}

/** `redactExactValues` over the given Kovo-held values: exact matches only, never a secret-name regex. */
export function buildBoardVaultScrubber(secrets: readonly NamedSecret[]): BoardVaultScrubber {
  const values = [...secrets]
  return {
    exactValues: new Set(values.map(s => s.value)).size,
    scrub: text => redactExactValues(text, values),
  }
}

/** The REQUIRED fact plane of a run's board: in-memory vault scrub, run counters and the durable fact mirror. */
export interface SwarmBoardFactPlane {
  readonly scrubber: BoardVaultScrubber
  /** Run counter sink (`coding_swarm.board.fact_*`, `coding_swarm.board.vault_scrubber_*`). */
  readonly count: (name: string, delta?: number) => void
  /** Durable mirror of one posted fact (`/kovo-shared/shared-facts.jsonl`, full `redact()` applied there). */
  readonly mirror: (fact: SwarmSharedFact) => void
}

type ReceiptPlaneState =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly plane: SwarmBoardReceiptPlane }

type FactPlaneState =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly plane: SwarmBoardFactPlane }

/**
 * Canonical lease area: trimmed, `\` folded to `/`, empty and `.` segments dropped (`./src//api/` -> `src/api`).
 * `null` for an empty area or one that climbs out of the repo (`..`): such an area can never be leased.
 */
export function canonicalLeaseArea(raw: string): string | null {
  const segments = raw
    .trim()
    .replaceAll('\\', '/')
    .split('/')
    .filter(s => s !== '' && s !== '.')
  if (segments.length === 0 || segments.includes('..')) return null
  return segments.join('/')
}

/** W5-5: the whole-target wildcard area (the Root's own and its host wire-fact leads'): it overlaps every area. */
export const WHOLE_TARGET_LEASE_AREA = 'whole-target'

/** The area of a host lead no worker's delta carries: only the Root (a full-board reader) sees it. */
export const ROOT_ONLY_LEAD_AREA = 'root-only'

/** Is `area` the whole-target wildcard (canonical or trimmed legacy text)? */
export const isWholeTargetArea = (area: string): boolean =>
  (canonicalLeaseArea(area) ?? area.trim()) === WHOLE_TARGET_LEASE_AREA

/**
 * Two lease areas conflict when one is a whole-segment prefix of the other (`src/api` vs `src/api/users`, never
 * `src/api` vs `src/apiv2`), or when either is the `WHOLE_TARGET_LEASE_AREA` wildcard. A non-canonical (legacy label)
 * area compares by its trimmed text.
 */
export function leaseAreasOverlap(a: string, b: string): boolean {
  if (isWholeTargetArea(a) || isWholeTargetArea(b)) return true
  const sa = (canonicalLeaseArea(a) ?? a.trim()).split('/')
  const sb = (canonicalLeaseArea(b) ?? b.trim()).split('/')
  const shared = Math.min(sa.length, sb.length)
  for (let i = 0; i < shared; i += 1) if (sa[i] !== sb[i]) return false
  return true
}

/**
 * One raw board event as a single deterministic line (worker deltas, Coordinator footers, handoff seeds). The lines a
 * worker can post name the `kovo-board` verb that posts them (`#N note`, `#N fact`, `#N lead`; `KOVO_BOARD_USAGE`).
 */
export function renderSwarmBoardEvent(e: SwarmBoardEvent): string {
  switch (e.kind) {
    case 'note':
      switch (e.audience) {
        case 'board':
          return `#${e.seq} note (${e.workerId}) ${e.text}`
        case 'fact':
          return `#${e.seq} fact (${e.workerId}) ${e.text}`
        case 'worker':
          return `#${e.seq} note (${e.workerId} -> ${e.toWorkerId}) ${e.text}`
        case 'lead': {
          const anchor = [e.route, e.oracle].filter(v => v !== null).join(' ')
          const at = anchor === '' ? '' : ` [${anchor}]`
          return `#${e.seq} lead (${e.workerId}) -> ${e.targetArea}${at}: ${e.text}`
        }
        case 'all_workers':
          return `#${e.seq} alert (${e.workerId}) ${e.text}`
        case 'attempt_group':
          return `#${e.seq} attempt_group ${e.group} (${e.workerId} -> ${e.toWorkerIds.join(' ')}) ${e.text}`
        default:
          return assertNever(e, 'SwarmNoteAudience')
      }
    case 'lifecycle':
      return e.phase === 'spawned'
        ? `#${e.seq} ${e.workerId} spawned (${e.mode}) on ${e.area}`
        : `#${e.seq} ${e.workerId} stopped: ${e.reason}`
    case 'confirmed': {
      const op = e.operationKey === undefined ? '' : ` on ${e.operationKey}`
      const capsule = e.capsule.kind === 'written' ? ` ${e.capsule.label} -> ${e.capsule.path}` : ''
      return `#${e.seq} confirmed ${e.oracle}${op} by ${e.workerId} (receipt ${e.receiptId})${capsule}`
    }
    default:
      return assertNever(e, 'SwarmBoardEvent')
  }
}

/**
 * Whether a note reaches `workerId`'s scoped view (exhaustive over {@link SwarmNoteAudience}); `leadReaches` decides
 * a lead (overlapping non-`audit` recipients only).
 */
function noteReaches(
  e: SwarmNoteAudience & { readonly workerId: string },
  workerId: string,
  leadReaches: (targetArea: string) => boolean,
): boolean {
  switch (e.audience) {
    case 'board':
      return false
    case 'worker':
      return e.toWorkerId === workerId
    case 'lead':
      return e.workerId !== workerId && leadReaches(e.targetArea)
    case 'fact':
      return e.workerId !== workerId
    case 'all_workers':
      return true
    case 'attempt_group':
      return e.toWorkerIds.includes(workerId)
    default:
      return assertNever(e, 'SwarmNoteAudience')
  }
}

/**
 * The lane a `verify` lease occupies on its area besides its lens: `primary` (one worker per overlapping area + lens)
 * or one of the `k` slots of a pass@k attempt `group` (the board assigns the lowest free slot).
 */
export type LeaseLane =
  | { readonly kind: 'primary'; readonly lens: LeaseLens }
  | {
      readonly kind: 'attempt'
      readonly lens: LeaseLens
      readonly group: string
      readonly k: number
    }

/** The lane of a spawn naming no lens and no attempt (the exclusive pre-lens lease). */
export const GENERAL_LANE: LeaseLane = { kind: 'primary', lens: 'general' }

/** One held lease: its canonical area, lens and lane slot (`slot` is `0` on the primary lane, else `1..k`). */
export interface HeldLease {
  readonly owner: string
  readonly area: string
  readonly lane: LeaseLane
  readonly slot: number
}

/** `claimLease` result: claimed (with the assigned slot), or the raw fact that refused it. */
export type LeaseClaim =
  | { readonly kind: 'claimed'; readonly lease: HeldLease }
  | { readonly kind: 'conflict'; readonly held: HeldLease }
  | { readonly kind: 'attempt_k_mismatch'; readonly group: string; readonly k: number }

/** `primary` or `<group>#<slot>/<k>`: the lane part of a lease key and of host fact lines. */
export function leaseLaneLabel(lane: LeaseLane, slot: number): string {
  switch (lane.kind) {
    case 'primary':
      return 'primary'
    case 'attempt':
      return `${lane.group}#${slot}/${lane.k}`
    default:
      return assertNever(lane, 'LeaseLane')
  }
}

/** Two leases collide on overlapping areas only in the same lens and the same lane slot. */
const sameLaneSlot = (a: HeldLease, lane: LeaseLane, slot: number): boolean =>
  a.lane.lens === lane.lens && leaseLaneLabel(a.lane, a.slot) === leaseLaneLabel(lane, slot)

/** Board poster id of host-authored attempt-group facts (never the Root's own id: it wakes `wait_for_workers`). */
const ATTEMPT_GROUP_HOST_ID = 'host'

/** Board confirmations by calibrated severity (`uncalibrated`: a floor / unpublished receipt). */
type SeverityBucket = Finding['severity'] | 'uncalibrated'
type ConfirmedBySeverity = Readonly<Record<SeverityBucket, number>>

/** The append listener bound by {@link SwarmBoard.listen} (the worker pool's wake signal). */
export type SwarmBoardListener = (event: SwarmBoardEvent) => void

export class SwarmBoard {
  /** Per-session read cursors: the seq each session's latest served turn had in context. */
  readonly reads = new BoardReadCursors()
  private readonly log: SwarmBoardEvent[] = []
  /** Held `verify` leases keyed on `area \0 lens \0 lane slot` (the composite lease key). */
  private readonly leases = new Map<string, HeldLease>()
  /** `k` each pass@k attempt group declared on its first claim (a later claim with another `k` is refused). */
  private readonly attemptGroupK = new Map<string, number>()
  private readonly receipts = new Set<string>()
  private readonly operations = new Set<string>()
  /** Distinct confirmations by calibrated receipt severity. */
  private readonly bySeverity: Record<SeverityBucket, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
    uncalibrated: 0,
  }
  /** Area each worker was spawned on (scoped deltas resolve a `stopped` event's lease through it). */
  private readonly spawnAreas = new Map<string, string>()
  /** Mode each worker was spawned in: an `audit` worker never receives a lead (it cannot verify one). */
  private readonly spawnModes = new Map<string, RootWorkerMode>()
  /** Lead dedup keys (`area route textHash`) -> the first such lead: a repeat post appends nothing. */
  private readonly leadKeys = new Map<string, SwarmBoardEvent>()
  /** Exact (scrubbed, bounded) text of every fact on the board: a repeat post is a no-op. */
  private readonly factTexts = new Set<string>()
  private factPlane: FactPlaneState = { kind: 'unbound' }
  private receiptPlane: ReceiptPlaneState = { kind: 'unbound' }
  private readonly onTruncated: (omittedBytes: number) => void
  private listener: SwarmBoardListener | null = null
  private disposed = false

  /** `onTruncated` reports every note cut at the registered ceiling (wired to run telemetry by the engine). */
  constructor(onTruncated: (omittedBytes: number) => void) {
    this.onTruncated = onTruncated
  }

  /** Current head sequence number (0 = empty board). */
  get head(): number {
    return this.log.length
  }

  /** Kernel-settled confirmations on the board (each one distinct receipt). */
  get confirmedCount(): number {
    return this.receipts.size
  }

  /** Distinct confirmations by calibrated severity (`uncalibrated`: floor / unpublished receipts). */
  get confirmedBySeverity(): ConfirmedBySeverity {
    return { ...this.bySeverity }
  }

  /** The pass@k attempt group of `workerId`'s held lease (`null`: no attempt-lane lease). */
  attemptGroupOf(workerId: string): string | null {
    for (const l of this.leases.values())
      if (l.owner === workerId && l.lane.kind === 'attempt') return l.lane.group
    return null
  }

  /** Bind the single append listener (replaces any earlier one); it sees every event after it is appended. */
  listen(listener: SwarmBoardListener): void {
    this.assertLive()
    this.listener = listener
  }

  /**
   * Bind the run's ONE fact plane (vault scrubber, counters, durable mirror); `postFact` refuses (throws) until it is
   * bound, so an unscrubbed fact never reaches a sibling. A second binding is a caller bug.
   */
  bindFactPlane(plane: SwarmBoardFactPlane): void {
    this.assertLive()
    if (this.factPlane.kind === 'bound') throw new Error('SwarmBoard.bindFactPlane: already bound')
    this.factPlane = { kind: 'bound', plane }
    plane.count('board.vault_scrubber_bound')
    plane.count('board.vault_scrubber_exact_values', plane.scrubber.exactValues)
  }

  /** Bind the run's ONE receipt plane (capsule writer + host proof hand-off); a second binding is a caller bug. */
  bindReceiptPlane(plane: SwarmBoardReceiptPlane): void {
    this.assertLive()
    if (this.receiptPlane.kind === 'bound')
      throw new Error('SwarmBoard.bindReceiptPlane: already bound')
    this.receiptPlane = { kind: 'bound', plane }
  }

  /** The seam-published proof of an agentic receipt (consumed once); `null` without one or without a plane. */
  takeHostProof(receiptId: string): HostConfirmedProof | null {
    this.assertLive()
    return this.receiptPlane.kind === 'bound'
      ? this.receiptPlane.plane.takeHostProof(receiptId)
      : null
  }

  /** The general-lane lease on `area` ({@link claimLease}); only the holder may reclaim or release it. */
  claimArea(workerId: string, area: string): boolean {
    return this.claimLease(workerId, area, GENERAL_LANE).kind === 'claimed'
  }

  /**
   * Claim a `verify` lease on the composite key `(area, lens, lane slot)`: refused (`conflict`) when another worker
   * holds an overlapping area (canonical whole-segment path prefix, `src/api` vs `src/api/users`) in the same lens and
   * slot. An attempt lane takes the lowest slot `1..k` free on that area + lens (every slot held: the last conflict),
   * and a group's `k` is fixed by its first claim (`attempt_k_mismatch`). The holder's re-claim is a no-op.
   */
  claimLease(workerId: string, area: string, lane: LeaseLane): LeaseClaim {
    this.assertLive()
    for (const held of this.leases.values())
      if (held.owner === workerId && held.area === area && held.lane.lens === lane.lens)
        return { kind: 'claimed', lease: held }
    const slots = lane.kind === 'primary' ? [0] : [...Array(lane.k).keys()].map(i => i + 1)
    if (lane.kind === 'attempt') {
      const declared = this.attemptGroupK.get(lane.group)
      if (declared !== undefined && declared !== lane.k)
        return { kind: 'attempt_k_mismatch', group: lane.group, k: declared }
    }
    let conflict: HeldLease | null = null
    for (const slot of slots) {
      conflict = this.slotConflict(workerId, area, lane, slot)
      if (conflict !== null) continue
      const lease: HeldLease = { owner: workerId, area, lane, slot }
      this.leases.set(`${area}\u0000${lane.lens}\u0000${leaseLaneLabel(lane, slot)}`, lease)
      if (lane.kind === 'attempt') this.attemptGroupK.set(lane.group, lane.k)
      return { kind: 'claimed', lease }
    }
    if (conflict === null) throw new Error('SwarmBoard.claimLease: an attempt lane needs k >= 1')
    return { kind: 'conflict', held: conflict }
  }

  /** Another worker's lease overlapping `area` on the same lens and lane slot, or `null`. */
  private slotConflict(
    workerId: string,
    area: string,
    lane: LeaseLane,
    slot: number,
  ): HeldLease | null {
    for (const held of this.leases.values())
      if (
        held.owner !== workerId &&
        sameLaneSlot(held, lane, slot) &&
        leaseAreasOverlap(held.area, area)
      )
        return held
    return null
  }

  /** Release every lease `workerId` holds on `area` (a worker holds one; a non-holder's release is a no-op). */
  releaseArea(workerId: string, area: string): void {
    this.assertLive()
    for (const [key, held] of this.leases)
      if (held.owner === workerId && held.area === area) this.leases.delete(key)
  }

  /** Holder of the general-lane lease on exactly `area`. */
  areaOwner(area: string): string | undefined {
    this.assertLive()
    return this.leases.get(`${area}\u0000${GENERAL_LANE.lens}\u0000primary`)?.owner
  }

  /**
   * A `lead` hand-off for `targetArea`, delivered to every other non-`audit` worker whose area overlaps it. The area is
   * canonicalized to a whole-segment path prefix ({@link canonicalLeaseArea}, no whitespace inside a segment); any
   * other (label-style) area falls back to the poster's spawn area, so a lead never starves on a label no lease can
   * overlap (`board.lead_area_fallback`). An identical lead (same canonical area, route and whitespace-folded text
   * hash) is not re-appended (`board.lead_duplicate`). A non-null `anchor.route` must be the `METHOD /path` shape.
   */
  postLead(
    workerId: string,
    targetArea: string,
    text: string,
    anchor: LeadAnchor = UNANCHORED_LEAD,
  ): LeadPost {
    this.assertLive()
    const raw = targetArea.trim()
    if (raw.length === 0) throw new Error('SwarmBoard.postLead: target area is required')
    const route = anchor.route === null ? null : leadRouteOf(anchor.route)
    if (anchor.route !== null && route === null)
      throw new Error(`SwarmBoard.postLead: route '${anchor.route}' is not 'METHOD /path'`)
    const oracle = anchor.oracle?.trim() || null
    const area = this.leadAreaOf(workerId, raw)
    const body = boundBoardEntryText(text, this.onTruncated)
    if (body.length === 0) throw new Error('SwarmBoard.postLead: text must be non-empty')
    const key = `${area}\u0000${route ?? ''}\u0000${oracle ?? ''}\u0000${leadTextHash(body)}`
    const prior = this.leadKeys.get(key)
    if (prior !== undefined) {
      this.count('board.lead_duplicate')
      return { kind: 'duplicate', event: prior }
    }
    const event = this.append({
      kind: 'note',
      workerId,
      text: body,
      audience: 'lead',
      targetArea: area,
      route,
      oracle,
    })
    this.leadKeys.set(key, event)
    return { kind: 'posted', event }
  }

  /** A canonical whitespace-free path prefix as given, else the poster's spawn area, else the trimmed raw area. */
  private leadAreaOf(workerId: string, raw: string): string {
    const canonical = canonicalLeaseArea(raw)
    if (canonical !== null && !/\s/.test(canonical)) return canonical
    const spawned = this.spawnAreas.get(workerId)
    this.count(spawned === undefined ? 'board.lead_area_unanchored' : 'board.lead_area_fallback')
    return spawned ?? raw
  }

  /** Board counters ride the run counter sink of the bound fact plane (the engine binds it before any lead post). */
  private count(name: string): void {
    if (this.factPlane.kind === 'bound') this.factPlane.plane.count(name)
  }

  /** `true` once `dispose()` ran: a late host writer checks it instead of throwing into its caller's path. */
  isDisposed(): boolean {
    return this.disposed
  }

  /** An untargeted Root-only note: full-board readers (the Root) see it; scoped worker deltas do not. */
  postNote(workerId: string, text: string): SwarmBoardEvent {
    return this.appendNote('postNote', workerId, text, { audience: 'board' })
  }

  /**
   * A cross-worker shared fact: vault-scrubbed (exact values) before it lands in memory, delivered to every sibling
   * worker, mirrored to the durable plane. `null` when the identical (scrubbed) text is already on the board.
   */
  postFact(workerId: string, text: string): SwarmBoardEvent | null {
    this.assertLive()
    if (this.factPlane.kind === 'unbound')
      throw new Error('SwarmBoard.postFact: no vault scrubber bound (fail closed)')
    const { plane } = this.factPlane
    const body = boundBoardEntryText(plane.scrubber.scrub(text), this.onTruncated)
    if (body.length === 0) throw new Error('SwarmBoard.postFact: text must be non-empty')
    if (this.factTexts.has(body)) {
      plane.count('board.fact_duplicate')
      return null
    }
    this.factTexts.add(body)
    const event = this.append({ kind: 'note', workerId, text: body, audience: 'fact' })
    plane.count('board.fact_posted')
    plane.mirror({ seq: event.seq, workerId, text: body })
    return event
  }

  /** A host system alert (e.g. `[auth_degraded]`): `readScopedDeltaFor` delivers it to every worker. */
  postSystemAlert(workerId: string, text: string): SwarmBoardEvent {
    return this.appendNote('postSystemAlert', workerId, text, { audience: 'all_workers' })
  }

  /** One note addressed to `toWorkerId`: `readScopedDeltaFor` delivers it to that worker only. */
  postMessage(workerId: string, toWorkerId: string, text: string): SwarmBoardEvent {
    if (toWorkerId.trim().length === 0)
      throw new Error('SwarmBoard.postMessage: recipient worker id is required')
    return this.appendNote('postMessage', workerId, text, { audience: 'worker', toWorkerId })
  }

  recordWorkerLifecycle(workerId: string, event: SwarmWorkerLifecycle): SwarmBoardEvent {
    if (event.phase === 'spawned') {
      this.assertLive()
      this.spawnAreas.set(workerId, event.area)
      this.spawnModes.set(workerId, event.mode)
    }
    return this.append({ kind: 'lifecycle', workerId, ...event })
  }

  /**
   * Record a kernel-settled confirmation (floor or agentic); `null` when its receipt id (or its `oracle` +
   * `operationKey`) is already on the board, so one evidence set never scores twice. A NEW row writes its capsule
   * through the receipt plane first; a write the disk refuses is `withheld` on the row, never a lost confirmation.
   */
  markConfirmed(c: SwarmConfirmationInput): SwarmBoardEvent | null {
    this.assertLive()
    if (c.receiptId.length === 0)
      throw new Error('SwarmBoard.markConfirmed: a kernel receipt id is required')
    const op = c.operationKey === null ? null : `${c.oracle}\u0000${c.operationKey}`
    if (this.receipts.has(c.receiptId) || (op !== null && this.operations.has(op))) return null
    const capsule: ConfirmedCapsule =
      this.receiptPlane.kind === 'bound'
        ? this.receiptPlane.plane.record({ seq: this.log.length + 1, input: c })
        : { kind: 'withheld', reason: 'receipt_plane_unbound' }
    this.receipts.add(c.receiptId)
    if (op !== null) this.operations.add(op)
    this.bySeverity[confirmationSeverityOf(c) ?? 'uncalibrated'] += 1
    const { workerId, oracle, receiptId } = c
    const opKey = c.operationKey === null ? {} : { operationKey: c.operationKey }
    const event = this.append({ kind: 'confirmed', workerId, oracle, receiptId, ...opKey, capsule })
    this.postAttemptGroupConfirmed(event)
    return event
  }

  /**
   * One pass@k attempt confirmed: post the raw host fact (group, slot, oracle, operation, receipt, running siblings) to
   * the group's other running attempts and the Root, so siblings pivot or stop. No-op outside an attempt lane.
   */
  private postAttemptGroupConfirmed(e: SwarmBoardEvent): void {
    if (e.kind !== 'confirmed') return
    const own = [...this.leases.values()].find(
      l => l.owner === e.workerId && l.lane.kind === 'attempt',
    )
    if (own === undefined || own.lane.kind !== 'attempt') return
    const { group } = own.lane
    const siblings = [...this.leases.values()]
      .filter(l => l.owner !== e.workerId && l.lane.kind === 'attempt' && l.lane.group === group)
      .map(l => l.owner)
    const toWorkerIds = [...new Set(siblings)]
    const op = e.operationKey === undefined ? '' : ` on ${e.operationKey}`
    this.count('board.attempt_group_confirmed')
    this.append({
      kind: 'note',
      workerId: ATTEMPT_GROUP_HOST_ID,
      audience: 'attempt_group',
      group,
      toWorkerIds,
      text:
        `[attempt_group ${group}] ${e.workerId} (slot ${leaseLaneLabel(own.lane, own.slot)}, area ${own.area}, lens ` +
        `${own.lane.lens}) confirmed ${e.oracle}${op} (receipt ${e.receiptId}); running siblings: ` +
        `${toWorkerIds.join(' ') || 'none'}`,
    })
  }

  /** Events with `seq > cursor`, in append order (earlier events are immutable, so deltas compose). */
  readDeltaSince(cursor: number): SwarmBoardDelta {
    this.assertLive()
    if (!Number.isInteger(cursor) || cursor < 0 || cursor > this.log.length) {
      throw new RangeError(
        `SwarmBoard.readDeltaSince: cursor ${cursor} outside [0, ${this.log.length}]`,
      )
    }
    return { cursor: this.log.length, events: this.log.slice(cursor) }
  }

  /**
   * O(N) worker view of the events with `seq > cursor`: every confirmation by another worker, notes addressed to
   * `workerId`, every host system alert, every other worker's lead whose target area overlaps the worker's own (never
   * to an `audit` worker: it cannot verify one), and lifecycle events of other workers whose
   * (canonical) lease overlaps the worker's own, and every sibling's shared `fact`. Untargeted Root-only `board` notes
   * and the worker's own events are skipped (a checkpoint resume re-reads its own posts from `readDeltaSince(0)`); the
   * returned cursor is the board head (deltas compose). Delivered facts count `board.fact_delivered`.
   */
  readScopedDeltaFor(workerId: string, cursor: number): SwarmBoardDelta {
    const { cursor: head, events } = this.readDeltaSince(cursor)
    const own = [...this.leases.values()].filter(l => l.owner === workerId).map(l => l.area)
    const spawned = this.spawnAreas.get(workerId)
    if (spawned !== undefined) own.push(spawned)
    const overlapsOwn = (area: string | undefined): boolean =>
      area !== undefined && own.some(a => leaseAreasOverlap(a, area))
    const verifies = this.spawnModes.get(workerId) !== 'audit'
    const leadReaches = (targetArea: string): boolean =>
      verifies && targetArea !== ROOT_ONLY_LEAD_AREA && overlapsOwn(targetArea)
    const relevant = (e: SwarmBoardEvent): boolean => {
      if (e.kind === 'note') return noteReaches(e, workerId, leadReaches)
      if (e.workerId === workerId) return false
      if (e.kind === 'confirmed') return true
      return overlapsOwn(e.phase === 'spawned' ? e.area : this.spawnAreas.get(e.workerId))
    }
    const delivered = events.filter(relevant)
    const facts = delivered.filter(e => e.kind === 'note' && e.audience === 'fact').length
    if (facts > 0 && this.factPlane.kind === 'bound')
      this.factPlane.plane.count('board.fact_delivered', facts)
    return { cursor: head, events: delivered }
  }

  /** Drop all run-scoped state; the board refuses further use afterwards. */
  dispose(): void {
    this.disposed = true
    this.log.length = 0
    this.reads.clear()
    this.leases.clear()
    this.attemptGroupK.clear()
    this.receipts.clear()
    this.operations.clear()
    this.spawnAreas.clear()
    this.spawnModes.clear()
    this.leadKeys.clear()
    this.factTexts.clear()
    this.factPlane = { kind: 'unbound' }
    this.receiptPlane = { kind: 'unbound' }
    this.listener = null
  }

  private appendNote(
    method: string,
    workerId: string,
    text: string,
    audience: SwarmNoteAudience,
  ): SwarmBoardEvent {
    const body = boundBoardEntryText(text, this.onTruncated)
    if (body.length === 0) throw new Error(`SwarmBoard.${method}: text must be non-empty`)
    return this.append({ kind: 'note', workerId, text: body, ...audience })
  }

  private append(input: EventInput): SwarmBoardEvent {
    this.assertLive()
    const event = Object.freeze({ ...input, seq: this.log.length + 1 }) as SwarmBoardEvent
    this.log.push(event)
    this.listener?.(event)
    return event
  }

  private assertLive(): void {
    if (this.disposed) throw new Error('SwarmBoard used after dispose()')
  }
}
