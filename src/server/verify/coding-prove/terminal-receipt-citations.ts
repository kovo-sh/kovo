/**
 * Bounded terminal receipt citations (`layer: verify`). The kernel's `ProofReceipt` schema (and every composite hop
 * built from a v8 family call) bounds every pointer receipt (cited `exchangeIds`, `claimedDelta` prose); a round
 * over a bound used to fail that schema inside the kernel as an opaque `receipt_unbuildable`. The
 * bounds are read from the kernel's own schema (never a host copy), and:
 *   - an over-cap exchange list cites only the round's custody-bearing exchanges, selected by rank: every `anchor`
 *     (the receipt target, every role:'control' exchange and every kernel role-field binding) is
 *     always cited; the remaining slots go to the other role-tagged exchanges, then to untagged reads on the target's
 *     method + path, each rank newest first (a 120-poll round keeps its final polls). Cited ids keep round order, and
 *     untagged exchanges on OTHER routes (exploration) are never cited over the cap;
 *   - anchors alone over the cap fail closed BEFORE the kernel with the typed
 *     `receipt_citations_over_cap` and an actionable hint (a control is never dropped: it may carry the veto);
 *   - `claimedDelta` (hypothesis prose the kernel only echoes as `observed`, never a verdict input) is clamped to the
 *     schema's length with an in-band `[clamped from N chars]` marker (visible truncation, never silent).
 */
import { z } from 'zod'
import { proofReceiptSchema } from '../../core/receipts/receipt-schemas.ts'

/** The kernel schema's `maxItems` on the cited exchanges (fails closed at load if the schema stops bounding them). */
function schemaMaxItems(): number {
  const cited = z.toJSONSchema(proofReceiptSchema.shape.exchangeIds, { io: 'input' })
  const max = (cited as { maxItems?: unknown }).maxItems
  if (typeof max !== 'number' || !Number.isSafeInteger(max) || max <= 0)
    throw new Error(
      `terminal-receipt-citations: ProofReceipt.exchangeIds carries no maxItems bound`,
    )
  return max
}

const MAX_CITED_EXCHANGES = schemaMaxItems()
const MAX_CLAIMED_DELTA_CHARS = (() => {
  const max = proofReceiptSchema.shape.claimedDelta.maxLength
  if (max === null || !Number.isSafeInteger(max) || max <= 0)
    throw new Error(
      'terminal-receipt-citations: ProofReceipt.claimedDelta carries no maxLength bound',
    )
  return max
})()

const RECEIPT_CITATIONS_OVER_CAP = 'receipt_citations_over_cap'

/** The receipt's cited exchanges within the kernel schema's bound, or the anchors over it. */
type TerminalReceiptCitations =
  | {
      readonly kind: 'bounded'
      readonly exchangeIds: readonly string[]
      /** Recorded exchanges left uncited to fit the bound (0: every exchange is cited). */
      readonly uncited: number
    }
  | {
      readonly kind: 'over_cap'
      readonly reasonCode: typeof RECEIPT_CITATIONS_OVER_CAP
      readonly hint: string
    }

/**
 * How a recorded exchange bears custody: `anchor` (never dropped), `tagged` (another role tag), `same_route` (an
 * untagged read the kernel may weigh as a probe), or `exploration` (untagged, off the target's route).
 */
export type ReceiptCitationRank = 'anchor' | 'tagged' | 'same_route' | 'exploration'
const FILL_ORDER = ['tagged', 'same_route'] as const

/** One recorded round exchange as the citation bound reads it (round order). */
interface ReceiptCitationCandidate {
  readonly exchangeId: string
  readonly rank: ReceiptCitationRank
}

/**
 * Bound a receipt's cited exchanges. An exchange list over the cap cites every anchor plus the newest custody-bearing
 * exchanges of each fill rank that still fit (round order kept); anchors over the cap are rejected (never truncated).
 */
export function boundTerminalReceiptCitations(
  oracle: string,
  exchanges: readonly ReceiptCitationCandidate[],
): TerminalReceiptCitations {
  const max = MAX_CITED_EXCHANGES
  const anchors = exchanges.filter(e => e.rank === 'anchor')
  if (anchors.length > max) {
    return {
      kind: 'over_cap',
      reasonCode: RECEIPT_CITATIONS_OVER_CAP,
      hint:
        `Oracle "${oracle}": this round recorded ${anchors.length} exchanges the receipt must cite (the probe, ` +
        `its control twins and kernel slot steps), but a receipt cites at most ${max}. Re-run a round ` +
        `with at most ${max} such kovo.http / user.fetch requests: keep the kovo.diff probe arm and one ` +
        'control twin per arm, and drop repeated controls.',
    }
  }
  const all = exchanges.map(e => e.exchangeId)
  if (all.length <= max) return { kind: 'bounded', exchangeIds: all, uncited: 0 }
  const cited = new Set(anchors.map(e => e.exchangeId))
  for (const rank of FILL_ORDER) {
    const ofRank = exchanges.filter(e => e.rank === rank)
    for (let i = ofRank.length - 1; i >= 0 && cited.size < max; i--)
      cited.add(ofRank[i]!.exchangeId)
  }
  const exchangeIds = all.filter(id => cited.has(id))
  return { kind: 'bounded', exchangeIds, uncited: all.length - exchangeIds.length }
}

/**
 * The receipt's `claimedDelta`: the trimmed hypothesis (else `Verified <oracle>`) within the kernel schema's length.
 * An over-long hypothesis keeps its head plus an in-band `[clamped from N chars]` marker.
 */
export function clampedClaimedDelta(oracle: string, hypothesis: string | undefined): string {
  const text = hypothesis?.trim() || `Verified ${oracle}`
  if (text.length <= MAX_CLAIMED_DELTA_CHARS) return text
  const marker = ` [clamped from ${text.length} chars]`
  let head = text.slice(0, MAX_CLAIMED_DELTA_CHARS - marker.length)
  // Never end on a lone high surrogate (a split astral code point).
  const last = head.charCodeAt(head.length - 1)
  if (last >= 0xd800 && last <= 0xdbff) head = head.slice(0, -1)
  return `${head.trimEnd()}${marker}`
}
