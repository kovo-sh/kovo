/**
 * `SwarmBoard` (C43 W0): the regex-free, append-only shared facts board of the Coordinator + Dynamic Workers spine.
 *
 * Three raw event kinds, each frozen and sequence-numbered once appended (never rewritten, reordered or bucketed):
 *   - `note`      — free text a worker or the host posts (bounded at the registered `SWARM_BOARD_ENTRY_TEXT_MAX_BYTES`
 *                   ceiling; every cut is reported to the truncation sink and marked inline);
 *   - `lifecycle` — a worker was `spawned` on an area or `stopped` with its raw stop reason;
 *   - `confirmed` — a kernel-settled confirmation, deduplicated STRICTLY by its host-minted receipt id and, when the
 *                   caller has one, by `oracle` + kernel `operationKey`. No route families, path regexes or text
 *                   parsing: two confirmations are the same only when the kernel says so.
 *
 * `readDeltaSince(cursor)` returns only the events appended after the caller's cursor, so a consumer appends the
 * delta to its own history and every earlier turn (its KV-cache prefix) stays byte-identical. A cursor outside
 * `[0, head]` is a caller bug and throws (never a silent full replay). `dispose()` drops all run-scoped state.
 *
 * C44 cutover: this is the ONE swarm board of the production engine. Workers, the Coordinator, the deterministic
 * floor and the worker pool all post to it; it owns the exclusive area leases (one folded `Map`), and `listen()`
 * binds the single append listener (the worker pool's wake signal). `renderSwarmBoardEvent` is the one line format
 * every consumer (worker deltas, Coordinator footers, handoff seeds) renders.
 */
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../../core/budgets/run-safety-budgets-swarm.ts'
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

export type SwarmBoardEvent =
  | {
      readonly seq: number
      readonly kind: 'note'
      readonly workerId: string
      readonly text: string
    }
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

/** One raw board event as a single deterministic line (worker deltas, Coordinator footers, handoff seeds). */
export function renderSwarmBoardEvent(e: SwarmBoardEvent): string {
  switch (e.kind) {
    case 'note':
      return `#${e.seq} note (${e.workerId}) ${e.text}`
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

/** The append listener bound by {@link SwarmBoard.listen} (the worker pool's wake signal). */
export type SwarmBoardListener = (event: SwarmBoardEvent) => void

export class SwarmBoard {
  private readonly log: SwarmBoardEvent[] = []
  private readonly leases = new Map<string, string>()
  private readonly receipts = new Set<string>()
  private readonly operations = new Set<string>()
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

  /** Keep lead target and text explicit, without inspecting words or route shapes. */
  postLead(workerId: string, targetArea: string, text: string): SwarmBoardEvent {
    if (targetArea.trim().length === 0)
      throw new Error('SwarmBoard.postLead: target area is required')
    return this.postNote(workerId, `lead -> ${targetArea}: ${text}`)
  }

  postNote(workerId: string, text: string): SwarmBoardEvent {
    const body = boundBoardEntryText(text, this.onTruncated)
    if (body.length === 0) throw new Error('SwarmBoard.postNote: text must be non-empty')
    return this.append({ kind: 'note', workerId, text: body })
  }

  recordWorkerLifecycle(workerId: string, event: SwarmWorkerLifecycle): SwarmBoardEvent {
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

  /** Drop all run-scoped state; the board refuses further use afterwards. */
  dispose(): void {
    this.disposed = true
    this.log.length = 0
    this.leases.clear()
    this.receipts.clear()
    this.operations.clear()
    this.listener = null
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
