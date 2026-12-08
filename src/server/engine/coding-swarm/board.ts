/**
 * Experiment `coding-swarm-minimal` — prefix-stable facts & leads board with disjoint area leases.
 *
 * The board is an append-only, sequence-numbered log: an entry is never rewritten or reordered once posted, so a
 * worker that has seen everything up to `seq` only ever needs `snapshotDelta(seq)` — a compact increment it can
 * append to its own message history without touching any earlier turn (KV-cache prefix stays byte-identical).
 * Area leases are exclusive: at most one live worker owns an area at a time, so concurrent workers never
 * duplicate an investigation. Confirmations are recorded only from kernel outcomes (`markConfirmed`), never from
 * worker self-assertion.
 */
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../../core/budgets/run-safety-budgets-swarm.ts'

export type MinimalBoardEntryKind = 'fact' | 'lead' | 'confirmed'

export interface MinimalBoardEntry {
  readonly seq: number
  readonly kind: MinimalBoardEntryKind
  readonly workerId: string
  readonly area: string
  readonly text: string
  /** Lead only: the area a follow-up worker should investigate. */
  readonly targetArea?: string
  /** Confirmed only: the kernel oracle and receipt that settled the verdict. */
  readonly oracle?: string
  readonly receiptId?: string
}

export interface MinimalBoardDelta {
  /** Highest sequence number included; pass it back as `sinceSeq` next time. */
  readonly seq: number
  readonly entries: readonly MinimalBoardEntry[]
}

export interface MinimalConfirmation {
  readonly oracle: string
  readonly subject: string
  /** Host-minted kernel receipt: a confirmation without one is never recorded (fail closed). */
  readonly receiptId: string
}

/** Reports one board-text cut at the registered ceiling (`omittedBytes` > 0); wired to run telemetry by the engine. */
export type BoardTruncationSink = (omittedBytes: number) => void

export class MinimalSwarmBoard {
  private readonly log: MinimalBoardEntry[] = []
  private readonly leases = new Map<string, string>()
  private readonly confirmedKeys = new Set<string>()
  /** Canonical receipt ids already scored (run-wide, floor included): one evidence set scores once. */
  private readonly confirmedReceipts = new Set<string>()
  private disposed = false
  private readonly onTruncated: BoardTruncationSink

  constructor(onTruncated: BoardTruncationSink) {
    this.onTruncated = onTruncated
  }

  /** Current head sequence number (0 = empty board). */
  get seq(): number {
    return this.log.length
  }

  /** Claim `area` for `workerId`; `false` when another worker already holds it (re-claim by the owner is ok). */
  claimArea(workerId: string, area: string): boolean {
    this.assertLive()
    const owner = this.leases.get(area)
    if (owner !== undefined && owner !== workerId) return false
    this.leases.set(area, workerId)
    return true
  }

  /** Release `area` if `workerId` holds it; releasing a lease held by another worker is a no-op. */
  releaseArea(workerId: string, area: string): void {
    if (this.leases.get(area) === workerId) this.leases.delete(area)
  }

  postFact(workerId: string, area: string, text: string): MinimalBoardEntry {
    return this.append({ kind: 'fact', workerId, area, text: this.boundText(text) })
  }

  postLead(workerId: string, area: string, targetArea: string, text: string): MinimalBoardEntry {
    const target = targetArea.trim()
    if (target.length === 0) throw new Error('postLead: targetArea must be non-empty')
    return this.append({
      kind: 'lead',
      workerId,
      area,
      targetArea: target,
      text: this.boundText(text),
    })
  }

  /**
   * Record a kernel-settled confirmation. Returns `null` when the same canonical receipt (one evidence set, whatever
   * oracle alias proved it) or the same oracle + subject was already confirmed, so a duplicate proof never inflates
   * the run's confirmed count.
   */
  markConfirmed(workerId: string, area: string, c: MinimalConfirmation): MinimalBoardEntry | null {
    const key = `${c.oracle}\u0000${c.subject}`
    if (this.confirmedReceipts.has(c.receiptId) || this.confirmedKeys.has(key)) return null
    this.confirmedReceipts.add(c.receiptId)
    this.confirmedKeys.add(key)
    return this.append({
      kind: 'confirmed',
      workerId,
      area,
      text: this.boundText(c.subject),
      oracle: c.oracle,
      receiptId: c.receiptId,
    })
  }

  /** Entries with `seq > sinceSeq`, in posting order. Earlier entries are immutable, so deltas compose. */
  snapshotDelta(sinceSeq: number): MinimalBoardDelta {
    const from = Math.max(0, Math.floor(sinceSeq))
    return { seq: this.log.length, entries: this.log.slice(from) }
  }

  /** Every confirmation on the board (kernel-settled only). */
  confirmations(): MinimalBoardEntry[] {
    return this.log.filter(e => e.kind === 'confirmed')
  }

  /** Drop all run-scoped state; the board refuses further writes afterwards. */
  dispose(): void {
    this.disposed = true
    this.log.length = 0
    this.leases.clear()
    this.confirmedKeys.clear()
    this.confirmedReceipts.clear()
  }

  private append(input: Omit<MinimalBoardEntry, 'seq'>): MinimalBoardEntry {
    this.assertLive()
    const entry: MinimalBoardEntry = Object.freeze({ ...input, seq: this.log.length + 1 })
    this.log.push(entry)
    return entry
  }

  /** Registered per-entry ceiling (`SWARM_BOARD_ENTRY_TEXT_MAX_BYTES`); a cut is reported and marked inline. */
  private boundText(text: string): string {
    const buf = Buffer.from(text.trim(), 'utf8')
    if (buf.byteLength <= SWARM_BOARD_ENTRY_TEXT_MAX_BYTES) return buf.toString('utf8')
    const omitted = buf.byteLength - SWARM_BOARD_ENTRY_TEXT_MAX_BYTES
    this.onTruncated(omitted)
    const head = buf.subarray(0, SWARM_BOARD_ENTRY_TEXT_MAX_BYTES).toString('utf8')
    return `${head}… [${omitted} bytes omitted at the board entry ceiling]`
  }

  private assertLive(): void {
    if (this.disposed) throw new Error('MinimalSwarmBoard used after dispose()')
  }
}

/** One board entry as a single deterministic line (confirmations cite their kernel receipt id). */
export function renderBoardEntry(e: MinimalBoardEntry): string {
  const tag =
    e.kind === 'lead'
      ? `lead -> ${e.targetArea}`
      : e.kind === 'confirmed'
        ? `confirmed ${e.oracle} receipt ${e.receiptId}`
        : 'fact'
  return `#${e.seq} [${tag}] (${e.workerId} @ ${e.area}) ${e.text}`
}

/** Render a delta as one compact, deterministic text block for appending to a worker's history. */
export function renderBoardDelta(delta: MinimalBoardDelta, sinceSeq: number): string {
  const lines = delta.entries.map(renderBoardEntry)
  return [`Board update (seq ${sinceSeq + 1}..${delta.seq}):`, ...lines].join('\n')
}
