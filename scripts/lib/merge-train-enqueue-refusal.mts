/**
 * What one refused merge-train enqueue means (QA b6536c6c8): `enqueueBranch` returns `refused` for several causes and
 * only a real refusal (an operator-park binding, a failed pre-enqueue standing) is a `REPAIR_ENQUEUE_REFUSED` ledger
 * row that settles the node DROPPED. A SHA another branch's ticket already carries is no refusal of the work:
 *   - `same_sha_in_flight`: a no-op that keeps the live ticket; the waiter follows that ticket to its verdict;
 *   - `same_sha_landed`: the commit is already on main; the node settles NOOP (landed).
 */
import { assertNever } from './merge-infra-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { recordRepairEnqueueRefusal } from './merge-train-repair-binding.mts'
import type { SameShaHolder } from './merge-train-reslice.mts'

type Env = Record<string, string | undefined>

export type EnqueueRefusal =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'same_sha_in_flight'; readonly holder: string }
  | { readonly kind: 'same_sha_landed'; readonly holder: string }
  | { readonly kind: 'refused'; readonly message: string }

/** Classify an `enqueueBranch` result by the typed cause of its refusal. */
export function enqueueRefusalOf(ticket: {
  readonly refused?: unknown
  readonly sameSha?: SameShaHolder | null
}): EnqueueRefusal {
  if (!ticket.refused) return { kind: 'admitted' }
  const same = ticket.sameSha
  if (!same) return { kind: 'refused', message: String(ticket.refused) }
  switch (same.state) {
    case 'in_flight':
      return { kind: 'same_sha_in_flight', holder: same.holder }
    case 'landed':
      return { kind: 'same_sha_landed', holder: same.holder }
    default:
      return assertNever(same.state)
  }
}

/** The dispatcher's merge-train hooks one refused enqueue settles through (createDagMergeTrain). */
export interface RefusalSettleDeps<O> {
  readonly env: Env
  readonly say: (line: string) => void
  readonly wait: (branch: string, sha: string) => Promise<O>
  readonly outcome: (branch: string, status: string, exit: number, note: string) => O
}

/** Settle a non-admitted enqueue of `branch` at `sha` by its cause; only a real refusal is ledgered. */
export async function settleEnqueueRefusal<O>(
  refusal: Exclude<EnqueueRefusal, { kind: 'admitted' }>,
  head: { readonly branch: string; readonly sha: string; readonly stream: string },
  deps: RefusalSettleDeps<O>,
): Promise<O> {
  const { branch, sha, stream } = head
  switch (refusal.kind) {
    case 'same_sha_in_flight':
      deps.say(
        `[kovo-dispatch] MERGE_SAME_SHA_LIVE job=${stream} sha=${sha.slice(0, 12)} holder=${refusal.holder} ` +
          '(no-op: following the live ticket at this SHA)',
      )
      return deps.wait(refusal.holder, sha)
    case 'same_sha_landed':
      return deps.outcome(branch, MERGE_STATUS.NOOP, 0, `sha already landed via ${refusal.holder}`)
    case 'refused':
      await recordRepairEnqueueRefusal(
        deps.env,
        { branch, sha, stream, message: refusal.message },
        deps.say,
      )
      return deps.outcome(
        branch,
        MERGE_STATUS.DROPPED,
        1,
        `repair enqueue refused: ${refusal.message}`,
      )
    default:
      return assertNever(refusal)
  }
}
