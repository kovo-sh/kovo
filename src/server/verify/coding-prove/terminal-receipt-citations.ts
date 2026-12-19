/**
 * Bounded single-hop terminal receipt citations (`layer: verify`). The kernel's `ProofReceipt` schema bounds every
 * pointer receipt (cited `exchangeIds`, cited `oobEventIds`, `claimedDelta` prose); a round over a bound used to fail
 * that schema inside the kernel as an opaque `receipt_unbuildable`. The bounds are read from the kernel's own schema
 * (never a host copy), and:
 *   - an over-cap exchange list deterministically cites only the round's custody-bearing exchanges (in round order):
 *     every role-tagged exchange (controls, probes, readbacks, auxiliary and kernel role-field hops), the receipt
 *     target, and every untagged exchange on the target's method + path. Only untagged exchanges on OTHER routes
 *     (exploration) are left uncited, so no recorded control or same-route read is ever hidden from the kernel;
 *   - a custody-bearing set still over the cap, or an over-cap OOB event list, fails closed BEFORE the kernel with the
 *     typed `receipt_citations_over_cap` and an actionable hint (custody is never truncated);
 *   - `claimedDelta` (hypothesis prose the kernel only echoes as `observed`, never a verdict input) is clamped to the
 *     schema's length with an in-band `[clamped from N chars]` marker (visible truncation, never silent).
 */
import { z } from 'zod'
import { proofReceiptSchema } from '../../proof-receipt.ts'

/** The kernel schema's `maxItems` on one citation list (fails closed at load if the schema stops bounding it). */
function schemaMaxItems(field: 'exchangeIds' | 'oobEventIds'): number {
  const max = (
    z.toJSONSchema(proofReceiptSchema.shape[field], { io: 'input' }) as { maxItems?: unknown }
  ).maxItems
  if (typeof max !== 'number' || !Number.isSafeInteger(max) || max <= 0)
    throw new Error(`terminal-receipt-citations: ProofReceipt.${field} carries no maxItems bound`)
  return max
}

const MAX_CITED = {
  exchangeIds: schemaMaxItems('exchangeIds'),
  oobEventIds: schemaMaxItems('oobEventIds'),
} as const
const MAX_CLAIMED_DELTA_CHARS = (() => {
  const max = proofReceiptSchema.shape.claimedDelta.maxLength
  if (max === null || !Number.isSafeInteger(max) || max <= 0)
    throw new Error(
      'terminal-receipt-citations: ProofReceipt.claimedDelta carries no maxLength bound',
    )
  return max
})()

const RECEIPT_CITATIONS_OVER_CAP = 'receipt_citations_over_cap'

/** The single-hop receipt citation planes, within the kernel schema's bounds, or the first plane over its cap. */
type TerminalReceiptCitations =
  | {
      readonly kind: 'bounded'
      readonly exchangeIds: readonly string[]
      readonly oobEventIds: readonly string[]
      /** Recorded untagged off-target-route exchanges left uncited to fit the bound (0: every exchange is cited). */
      readonly uncitedExploration: number
    }
  | {
      readonly kind: 'over_cap'
      readonly reasonCode: typeof RECEIPT_CITATIONS_OVER_CAP
      readonly hint: string
    }

/** One recorded round exchange as the citation bound reads it (round order). */
interface ReceiptCitationCandidate {
  readonly exchangeId: string
  /** Whether the exchange bears custody (role-tagged, the target, or on the target's route): it is never dropped. */
  readonly custody: boolean
}

/**
 * Bound a single-hop receipt's citation planes. An exchange list over the cap cites only its custody-bearing
 * exchanges (round order kept); custody over the cap, or an OOB event list over its cap, is rejected (never truncated).
 */
export function boundTerminalReceiptCitations(
  oracle: string,
  exchanges: readonly ReceiptCitationCandidate[],
  oobEventIds: readonly string[],
): TerminalReceiptCitations {
  const all = exchanges.map(e => e.exchangeId)
  const exchangeIds =
    all.length > MAX_CITED.exchangeIds
      ? exchanges.filter(e => e.custody).map(e => e.exchangeId)
      : all
  if (exchangeIds.length > MAX_CITED.exchangeIds) {
    return {
      kind: 'over_cap',
      reasonCode: RECEIPT_CITATIONS_OVER_CAP,
      hint:
        `Oracle "${oracle}": this round recorded ${all.length} exchanges, ${exchangeIds.length} of them role-tagged ` +
        `or on the probe's method + path, but a single-hop receipt cites at most ${MAX_CITED.exchangeIds}. Re-run a ` +
        `round with at most ${MAX_CITED.exchangeIds} such kovo.http / user.fetch requests: keep the role:'probe' ` +
        "request and its role:'control' twins, and drop repeated ones.",
    }
  }
  if (oobEventIds.length > MAX_CITED.oobEventIds) {
    return {
      kind: 'over_cap',
      reasonCode: RECEIPT_CITATIONS_OVER_CAP,
      hint:
        `Oracle "${oracle}": the host attested ${oobEventIds.length} OOB callback events for this round, but a ` +
        `single-hop receipt cites at most ${MAX_CITED.oobEventIds}. Re-run with one live kovo.mint('oobCanary') ` +
        'carrier sent once in the probe (plus its inert control twin).',
    }
  }
  return {
    kind: 'bounded',
    exchangeIds,
    oobEventIds,
    uncitedExploration: all.length - exchangeIds.length,
  }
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
