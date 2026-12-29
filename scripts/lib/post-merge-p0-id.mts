/**
 * Post-merge P0 finding ids: the ONE parser for the two id families the P0 dispatcher owns.
 *   - `pmr`: an 8-Rule post-merge review finding, `pmr-<12 hex>` (post-merge-review.mts);
 *   - `kernel`: an old finding of an after-landing kernel review, `kernel-<review-id>-p0-<10 hex or 1-based ordinal>`.
 *     None is filed any more (kernel changes are reviewed before landing); the ids in the ledger and in
 *     `Fixes-post-merge:` trailers keep resolving.
 * Each family keeps its own exact grammar; a string that matches neither is not a P0 id.
 *
 * Dispatchability invariant: every accepted id names fix-forward streams (`fix-p0-<id>` and the widened retry
 * `fix-p0-<id>-w`, post-merge-p0-superseded.mts) inside kovo-dispatch's stream grammar (`DISPATCH_STREAM_RE`).
 */
import { isConcreteReviewId } from './kernel-post-review.ts'
import { DISPATCH_STREAM_RE } from './merge-train-stream-key.mts'

export type P0Id =
  | { readonly kind: 'pmr'; readonly id: string }
  | { readonly kind: 'kernel'; readonly id: string }

const PMR_ID_RE = /^pmr-[0-9a-f]{12}$/
/** Tail: a content digest (10 hex) or a legacy 1-based ordinal. */
const KERNEL_P0_ID_RE = /^kernel-(.+)-p0-([0-9a-f]{10}|[1-9][0-9]*)$/

/** The longest stream a P0 id owns (post-merge-p0-superseded.mts `p0WidenedStream`) fits kovo-dispatch's grammar. */
const streamsDispatchable = (id: string): boolean => DISPATCH_STREAM_RE.test(`fix-p0-${id}-w`)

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
