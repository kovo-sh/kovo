/**
 * Post-merge P0 finding ids: the ONE parser for the two id families the P0 dispatcher owns.
 *   - `pmr`: an 8-Rule post-merge review finding, `pmr-<12 hex>` (post-merge-review.mts);
 *   - `kernel`: an async R3-05 kernel review finding, `kernel-<review-id>-p0-<digest>` (kernel-post-merge-review.mts,
 *     `<review-id>` a concrete `Post-review: pending` id, `<digest>` 10 hex of sha256 over the review id and the
 *     finding row's anchor: file, line, edge and whitespace-normalized proof). Content-addressed: a re-run of the same
 *     review that re-finds a finding at the same anchor mints the SAME id (the ledger fold never reopens a closed id,
 *     so a fixed re-find stays deduped), a distinct finding a new one. Fail closed: two gaps that cite one invariant in
 *     one file but differ in line or edge get two ids (a drifted re-find may mint a duplicate the coalescer folds; a
 *     collapsed id would drop the second gap unfiled). Legacy ordinal ids `kernel-<review-id>-p0-<n>` (1-based) still parse: open and
 *     closed findings filed before content ids, and their `Fixes-post-merge:` trailers, keep resolving.
 * Each family keeps its own exact grammar; a string that matches neither is not a P0 id.
 *
 * Dispatchability invariant: every id this module mints or accepts names fix-forward streams (`fix-p0-<id>` and the
 * widened retry `fix-p0-<id>-w`, post-merge-p0-superseded.mts) inside kovo-dispatch's stream grammar
 * (`DISPATCH_STREAM_RE`). A review id may be up to 64 chars, so `kernelP0Id` compacts a long one to
 * `<prefix>-<sha256 12 hex of the full review id>` (merge-train-stream-key.mts compactStreamSlug); the ledger
 * finding keeps the full id in its `reviewId` field.
 */
import { createHash } from 'node:crypto'
import { isConcreteReviewId } from './kernel-post-review.ts'
import { DISPATCH_STREAM_RE, compactStreamSlug } from './merge-train-stream-key.mts'
import type { FindingRecord } from './post-merge-review-ledger.mts'

export type P0Id =
  | { readonly kind: 'pmr'; readonly id: string }
  | { readonly kind: 'kernel'; readonly id: string }

const PMR_ID_RE = /^pmr-[0-9a-f]{12}$/
/** Tail: a content digest (10 hex) or a legacy 1-based ordinal. */
const KERNEL_P0_ID_RE = /^kernel-(.+)-p0-([0-9a-f]{10}|[1-9][0-9]*)$/
const DIGEST_HEX = 10

/** The longest stream a P0 id owns (post-merge-p0-superseded.mts `p0WidenedStream`) fits kovo-dispatch's grammar. */
const streamsDispatchable = (id: string): boolean => DISPATCH_STREAM_RE.test(`fix-p0-${id}-w`)

/** The finding row fields that locate one gap: every one of them enters the digest (all required, no defaults). */
type KernelP0Anchor = Pick<FindingRecord, 'file' | 'line' | 'edge' | 'proof'>

/** Whitespace-normalized prose: reflowed or re-indented text of one proof digests identically. */
const normalizeProse = (text: string): string =>
  text.normalize('NFC').split(/\s+/).filter(Boolean).join(' ')

/** The finding's content digest: review id plus its whole anchor (file, line, edge, normalized proof). */
const findingDigest = (reviewId: string, a: KernelP0Anchor): string =>
  createHash('sha256')
    .update(JSON.stringify([reviewId, a.file, a.line, a.edge, normalizeProse(a.proof)]))
    .digest('hex')
    .slice(0, DIGEST_HEX)

/**
 * The finding id an async kernel review of `reviewId` files for one P0 at `anchor` (the finding row's file, line,
 * edge and proof): verbatim review id when its streams fit kovo-dispatch's grammar, else compacted to its longest
 * fitting prefix plus a digest of the full review id.
 */
export function kernelP0Id(reviewId: string, anchor: KernelP0Anchor): string {
  const tail = findingDigest(reviewId, anchor)
  const id = `kernel-${compactStreamSlug('fix-p0-kernel-', reviewId, `-p0-${tail}-w`)}-p0-${tail}`
  if (streamsDispatchable(id) && parseP0Id(id)) return id
  throw new Error(`kernelP0Id: no dispatchable fix-forward stream for ${reviewId} ${anchor.file}`)
}

/**
 * Parse a P0 finding id; null when it is neither a pmr id nor a kernel finding id, or when its fix-forward streams
 * would be refused by kovo-dispatch (fail closed at the parser, not at dispatch).
 */
export function parseP0Id(raw: string): P0Id | null {
  if (PMR_ID_RE.test(raw)) return { kind: 'pmr', id: raw }
  const m = KERNEL_P0_ID_RE.exec(raw)
  if (!m || !isConcreteReviewId(m[1]!) || !streamsDispatchable(raw)) return null
  return { kind: 'kernel', id: raw }
}
