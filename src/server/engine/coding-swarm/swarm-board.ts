/**
 * `SwarmBoard` (C43 W0): the regex-free, append-only shared facts board of the Coordinator + Dynamic Workers spine.
 *
 * Three raw event kinds, each frozen and sequence-numbered once appended (never rewritten, reordered or bucketed):
 *   - `note`      — free text a worker or the host posts with an explicit `SwarmNoteAudience` (bounded at the
 *                   registered `SWARM_BOARD_ENTRY_TEXT_MAX_BYTES` ceiling; every cut is reported to the truncation
 *                   sink and marked inline);
 *   - `lifecycle` — a worker was `spawned` on an area or `stopped` with its raw stop reason;
 *   - `confirmed` — a kernel-settled confirmation, deduplicated STRICTLY by its host-minted receipt id and, when the
 *                   caller has one, by `oracle` + kernel `operationKey`. No route families, path regexes or text
 *                   parsing: two confirmations are the same only when the kernel says so.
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
 * `leaseConflict` applies the canonical whole-segment path-prefix lease rule the Root's `spawn_worker` enforces.
 *
 * C44 cutover: this is the ONE swarm board of the production engine. Workers, the Coordinator, the deterministic
 * floor and the worker pool all post to it; it owns the exclusive area leases (one folded `Map`), and `listen()`
 * binds the single append listener (the worker pool's wake signal). `renderSwarmBoardEvent` is the one line format
 * every consumer (worker deltas, Coordinator footers, handoff seeds) renders.
 */
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../../core/budgets/run-safety-budgets-swarm.ts'
import { redactExactValues, type NamedSecret } from '../../redact.ts'
import { leaseAreasOverlap } from './root-orchestration.ts'
import { assertNever } from './seam-contracts.ts'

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
 *   - `lead`        — a `kovo-board lead` hand-off for `targetArea`: delivered to every other worker;
 *   - `all_workers` — a host system alert (e.g. `[auth_degraded]`): delivered to every worker.
 */
export type SwarmNoteAudience =
  | { readonly audience: 'board' }
  | { readonly audience: 'fact' }
  | { readonly audience: 'worker'; readonly toWorkerId: string }
  | { readonly audience: 'lead'; readonly targetArea: string }
  | { readonly audience: 'all_workers' }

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
    }

export type SwarmWorkerLifecycle =
  | { readonly phase: 'spawned'; readonly area: string }
  | { readonly phase: 'stopped'; readonly reason: string }

export interface SwarmBoardConfirmation {
  readonly workerId: string
  readonly oracle: string
  /** Host-minted kernel receipt id: a confirmation without one is refused (fail closed). */
  readonly receiptId: string
  /** Kernel operation key of the confirmed operation, when the settling path reports one. */
  readonly operationKey?: string
}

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
  /** Run counter sink (`coding_swarm.board.fact_*`, `coding_swarm.board.scoped_delivery`). */
  readonly count: (name: string, delta?: number) => void
  /** Durable mirror of one posted fact (`/kovo-shared/shared-facts.jsonl`, full `redact()` applied there). */
  readonly mirror: (fact: SwarmSharedFact) => void
}

type FactPlaneState =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'bound'; readonly plane: SwarmBoardFactPlane }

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
        case 'lead':
          return `#${e.seq} lead (${e.workerId}) -> ${e.targetArea}: ${e.text}`
        case 'all_workers':
          return `#${e.seq} alert (${e.workerId}) ${e.text}`
        default:
          return assertNever(e, 'SwarmNoteAudience')
      }
    case 'lifecycle':
      return e.phase === 'spawned'
        ? `#${e.seq} ${e.workerId} spawned on ${e.area}`
        : `#${e.seq} ${e.workerId} stopped: ${e.reason}`
    case 'confirmed': {
      const op = e.operationKey === undefined ? '' : ` on ${e.operationKey}`
      return `#${e.seq} confirmed ${e.oracle}${op} by ${e.workerId} (receipt ${e.receiptId})`
    }
    default:
      return assertNever(e, 'SwarmBoardEvent')
  }
}

/**
 * Whether a note reaches `workerId`'s scoped view (exhaustive over {@link SwarmNoteAudience}); `includeOwn` (checkpoint
 * resume) keeps the worker's own leads / facts.
 */
function noteReaches(
  e: SwarmNoteAudience & { readonly workerId: string },
  workerId: string,
  includeOwn: boolean,
): boolean {
  switch (e.audience) {
    case 'board':
      return false
    case 'worker':
      return e.toWorkerId === workerId
    case 'lead':
    case 'fact':
      return includeOwn || e.workerId !== workerId
    case 'all_workers':
      return true
    default:
      return assertNever(e, 'SwarmNoteAudience')
  }
}

/** The append listener bound by {@link SwarmBoard.listen} (the worker pool's wake signal). */
export type SwarmBoardListener = (event: SwarmBoardEvent) => void

export class SwarmBoard {
  private readonly log: SwarmBoardEvent[] = []
  private readonly leases = new Map<string, string>()
  private readonly receipts = new Set<string>()
  private readonly operations = new Set<string>()
  /** Area each worker was spawned on (scoped deltas resolve a `stopped` event's lease through it). */
  private readonly spawnAreas = new Map<string, string>()
  /** Exact (scrubbed, bounded) text of every fact on the board: a repeat post is a no-op. */
  private readonly factTexts = new Set<string>()
  private factPlane: FactPlaneState = { kind: 'unbound' }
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

  /** Exclusive raw area labels; only the holder may reclaim or release an area. */
  claimArea(workerId: string, area: string): boolean {
    this.assertLive()
    const owner = this.leases.get(area)
    if (owner === workerId) return true
    if (owner !== undefined) return false
    this.leases.set(area, workerId)
    return true
  }

  releaseArea(workerId: string, area: string): void {
    this.assertLive()
    if (this.leases.get(area) === workerId) this.leases.delete(area)
  }

  areaOwner(area: string): string | undefined {
    this.assertLive()
    return this.leases.get(area)
  }

  /**
   * The lease another worker holds that overlaps `area` under the canonical whole-segment path-prefix rule
   * (`src/api` vs `src/api/users`), or `null` when `workerId` may lease it.
   */
  leaseConflict(
    workerId: string,
    area: string,
  ): { readonly area: string; readonly owner: string } | null {
    this.assertLive()
    for (const [held, owner] of this.leases)
      if (owner !== workerId && leaseAreasOverlap(held, area)) return { area: held, owner }
    return null
  }

  /** A `lead` hand-off for `targetArea` (kept explicit, no word/route inspection): every other worker receives it. */
  postLead(workerId: string, targetArea: string, text: string): SwarmBoardEvent {
    const area = targetArea.trim()
    if (area.length === 0) throw new Error('SwarmBoard.postLead: target area is required')
    return this.appendNote('postLead', workerId, text, { audience: 'lead', targetArea: area })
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
    }
    return this.append({ kind: 'lifecycle', workerId, ...event })
  }

  /**
   * Record a kernel-settled confirmation; `null` when its receipt id (or its `oracle` + `operationKey`) is already on
   * the board, so one evidence set never scores twice.
   */
  markConfirmed(c: SwarmBoardConfirmation): SwarmBoardEvent | null {
    this.assertLive()
    if (c.receiptId.length === 0)
      throw new Error('SwarmBoard.markConfirmed: a kernel receipt id is required')
    const op = c.operationKey === undefined ? null : `${c.oracle}\u0000${c.operationKey}`
    if (this.receipts.has(c.receiptId) || (op !== null && this.operations.has(op))) return null
    this.receipts.add(c.receiptId)
    if (op !== null) this.operations.add(op)
    const { workerId, oracle, receiptId } = c
    const opKey = c.operationKey === undefined ? {} : { operationKey: c.operationKey }
    return this.append({ kind: 'confirmed', workerId, oracle, receiptId, ...opKey })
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
   * `workerId`, every host system alert, every other worker's lead, and lifecycle events of other workers whose
   * (canonical) lease overlaps the worker's own, and every sibling's shared `fact`. Untargeted Root-only `board` notes
   * are skipped, and so are the worker's own events unless `includeOwn` (a checkpoint resume re-reading its own
   * history); the returned cursor is the board head (deltas compose).
   */
  readScopedDeltaFor(
    workerId: string,
    cursor: number,
    opts?: { readonly includeOwn?: boolean },
  ): SwarmBoardDelta {
    const includeOwn = opts?.includeOwn === true
    const { cursor: head, events } = this.readDeltaSince(cursor)
    const own = [...this.leases].filter(([, owner]) => owner === workerId).map(([area]) => area)
    const spawned = this.spawnAreas.get(workerId)
    if (spawned !== undefined) own.push(spawned)
    const overlapsOwn = (area: string | undefined): boolean =>
      area !== undefined && own.some(a => leaseAreasOverlap(a, area))
    const relevant = (e: SwarmBoardEvent): boolean => {
      if (e.kind === 'note') return noteReaches(e, workerId, includeOwn)
      if (e.workerId === workerId) return includeOwn
      if (e.kind === 'confirmed') return true
      return overlapsOwn(e.phase === 'spawned' ? e.area : this.spawnAreas.get(e.workerId))
    }
    const delivered = events.filter(relevant)
    if (this.factPlane.kind === 'bound' && delivered.length > 0) {
      const facts = delivered.filter(e => e.kind === 'note' && e.audience === 'fact').length
      this.factPlane.plane.count('board.scoped_delivery', delivered.length)
      if (facts > 0) this.factPlane.plane.count('board.fact_delivered', facts)
    }
    return { cursor: head, events: delivered }
  }

  /** Drop all run-scoped state; the board refuses further use afterwards. */
  dispose(): void {
    this.disposed = true
    this.log.length = 0
    this.leases.clear()
    this.receipts.clear()
    this.operations.clear()
    this.spawnAreas.clear()
    this.factTexts.clear()
    this.factPlane = { kind: 'unbound' }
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
