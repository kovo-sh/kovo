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
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import { extractRouteFamily } from '../../core/coverage/obligation-priority.ts'

export type MinimalBoardEntryKind = 'fact' | 'lead' | 'confirmed'

/** Per-family sibling activity aggregated from board leases, explicit touches, and entries. */
export interface BoardFamilyPeerStatus {
  readonly touchedBy: readonly string[]
  readonly confirmedBy: readonly string[]
  readonly confirmedCount: number
}

const OBLIGATION_AREA_RE = /^obligation:[A-Za-z]+:(\/\S+?)@/
const METHOD_PATH_RE = /^[A-Z]+\s+(\/\S+)/
const PATH_TOKEN_RE = /(?:^|[\s([{"'`])(\/[A-Za-z0-9._~:/?#[\]@!$&*+,;=%-]+)/g
/** Board areas that carry run-wide host diagnostics rather than a worker's active investigation claim. */
const DIAGNOSTIC_BOARD_AREAS = new Set(['route-triage', 'deterministic-floor'])

/** Extract a normalized route family from a board area/subject label, or `null` when non-route / static asset. */
export function extractBoardRouteFamily(label: string): string | null {
  const trimmed = label.trim()
  if (trimmed.length === 0) return null
  let rawPath: string | null = null
  const obl = OBLIGATION_AREA_RE.exec(trimmed)
  if (obl) rawPath = obl[1]!
  else if (trimmed.startsWith('focus:/')) rawPath = trimmed.slice('focus:'.length)
  else if (trimmed.startsWith('http:/')) rawPath = trimmed.slice('http:'.length)
  else {
    const mp = METHOD_PATH_RE.exec(trimmed)
    if (mp) rawPath = mp[1]!
    else if (trimmed.startsWith('/')) rawPath = trimmed.split(/\s/, 1)[0]!
  }
  if (rawPath === null || hasStaticAssetExtension(rawPath)) return null
  return extractRouteFamily(rawPath, undefined)
}

function extractPathFamiliesFromText(text: string): string[] {
  const out = new Set<string>()
  for (const m of text.matchAll(PATH_TOKEN_RE)) {
    const token = m[1]!.replace(/[.,;:!?)'"`\]]+$/, '')
    if (token.length === 0 || hasStaticAssetExtension(token)) continue
    out.add(extractRouteFamily(token, undefined))
  }
  return [...out]
}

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
  /** Route families actively claimed or probed by workers (peer dedup without mutating the append-only log). */
  private readonly familyTouches = new Map<string, Set<string>>()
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

  /** Record that `workerId` has started on or probed `familyOrPath` (peer dedup index; never mutates `log`). */
  touchFamily(workerId: string, familyOrPath: string): void {
    this.assertLive()
    const family = extractBoardRouteFamily(familyOrPath)
    if (family === null) return
    let workers = this.familyTouches.get(family)
    if (workers === undefined) {
      workers = new Set()
      this.familyTouches.set(family, workers)
    }
    workers.add(workerId)
  }

  /**
   * Aggregate sibling touch and confirmation counts per route family across explicit touches, active leases, and
   * board entries. Optional `opIdsByFamily` also resolves RPC / GraphQL / Server-Action confirmations keyed by `opId`.
   */
  familyPeerStatus(
    opIdsByFamily?: ReadonlyMap<string, readonly string[]>,
  ): Map<string, BoardFamilyPeerStatus> {
    const acc = new Map<
      string,
      { touched: Set<string>; confirmed: Set<string>; confirmedCount: number }
    >()
    const ensure = (family: string) => {
      let row = acc.get(family)
      if (row === undefined) {
        row = { touched: new Set(), confirmed: new Set(), confirmedCount: 0 }
        acc.set(family, row)
      }
      return row
    }
    const opIdIndex = new Map<string, string[]>()
    if (opIdsByFamily) {
      for (const [family, opIds] of opIdsByFamily) {
        for (const opId of opIds) {
          if (!opId) continue
          const list = opIdIndex.get(opId)
          if (list) list.push(family)
          else opIdIndex.set(opId, [family])
        }
      }
    }
    for (const [family, workers] of this.familyTouches) {
      const row = ensure(family)
      for (const w of workers) row.touched.add(w)
    }
    for (const [area, workerId] of this.leases) {
      const family = extractBoardRouteFamily(area)
      if (family !== null) ensure(family).touched.add(workerId)
    }
    for (const entry of this.log) {
      if (entry.kind !== 'confirmed' && DIAGNOSTIC_BOARD_AREAS.has(entry.area)) continue
      const matched = new Set<string>()
      const areaFamily = extractBoardRouteFamily(entry.area)
      if (areaFamily !== null) matched.add(areaFamily)
      if (entry.targetArea) {
        const targetFamily = extractBoardRouteFamily(entry.targetArea)
        if (targetFamily !== null) matched.add(targetFamily)
      }
      const textFamily = extractBoardRouteFamily(entry.text)
      if (textFamily !== null) matched.add(textFamily)
      for (const f of extractPathFamiliesFromText(entry.text)) matched.add(f)
      const byExactOp = opIdIndex.get(entry.text.trim())
      if (byExactOp) for (const f of byExactOp) matched.add(f)
      if (opIdIndex.size > 0) {
        for (const tok of entry.text.split(/[\s,;:()[\]{}"'`=]+/)) {
          const byOp = opIdIndex.get(tok)
          if (byOp) for (const f of byOp) matched.add(f)
        }
      }
      for (const family of matched) {
        const row = ensure(family)
        row.touched.add(entry.workerId)
        if (entry.kind === 'confirmed') {
          row.confirmed.add(entry.workerId)
          row.confirmedCount += 1
        }
      }
    }
    const out = new Map<string, BoardFamilyPeerStatus>()
    for (const [family, row] of acc) {
      out.set(family, {
        touchedBy: [...row.touched].sort(),
        confirmedBy: [...row.confirmed].sort(),
        confirmedCount: row.confirmedCount,
      })
    }
    return out
  }

  /** Drop all run-scoped state; the board refuses further writes afterwards. */
  dispose(): void {
    this.disposed = true
    this.log.length = 0
    this.leases.clear()
    this.familyTouches.clear()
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
