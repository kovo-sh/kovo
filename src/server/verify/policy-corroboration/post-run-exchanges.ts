/**
 * The Defense-Attorney's own live requests (`kovo-run` over the post-worker adjudicator), sealed as `post_run`.
 *
 * They are sent after the scan ended, so they say nothing about what was restricted when the probe ran: records, roles
 * and sessions may have changed since. Each explore round is sealed as it ends (`PostRunRoundSeal`: the broker exchange
 * ids and one SHA-256 over the rows), and the run store leaves sealed ids out of the recorded rows that lead admission,
 * the observed-denial index and explore-lead snapshots read (`listRunBrokerOriginRows`), so a resumed run's next Judged
 * pass can never read one as a probe-time denial. The rows reach the span-claim check only in their own list.
 */
import { createHash } from 'node:crypto'
import type { PostWorkerAdjudicator } from '../../core/ports/post-worker-adjudicator.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import type { AttorneyInvocation } from './attorney-runner.ts'

/** One live response the attorney observed after the scan. */
export interface PostRunExchange {
  readonly phase: 'post_run'
  /** The run's `broker_exchanges` row id. */
  readonly exchangeId: string
  readonly method: string
  readonly path: string
  readonly status: number
  /** `sha256:<hex>` of the full scrubbed response body. */
  readonly bodyDigest: string
}

/** One explore round's seal (the durable run event's payload). */
export interface PostRunRoundSeal {
  readonly phase: 'post_run'
  readonly leadId: string
  readonly exchangeIds: readonly string[]
  /** SHA-256 of the round's `PostRunExchange` rows as JSON, in send order. */
  readonly sha256: string
}

type LiveAdjudicator = Extract<PostWorkerAdjudicator, { kind: 'live' }>

/** The first line of every live explore result the attorney reads. */
export const POST_RUN_NOTICE =
  '[post_run] observed after the scan: never evidence of what was restricted when the probe ran.'

export interface PostRunRecorder {
  /** The conversation's adjudicator: `live` rounds are sealed as they end. */
  readonly adjudicator: PostWorkerAdjudicator
  /** The live exchanges the conversation has made so far, in send order. */
  readonly exchanges: () => readonly PostRunExchange[]
}

/** A Tier 2 conversation's end carrying the live exchanges it made (unchanged when it made none). */
export const settlePostRun = (
  invocation: AttorneyInvocation,
  postRun: readonly PostRunExchange[],
): AttorneyInvocation =>
  invocation.kind === 'submitted' && postRun.length > 0
    ? { kind: 'submitted_after_live', args: invocation.args, postRun }
    : invocation

/** Record one attorney conversation's live rounds; `onSealed` persists each round's seal. */
export function createPostRunRecorder(
  adjudicator: PostWorkerAdjudicator,
  secrets: readonly NamedSecret[],
  onSealed: (seal: PostRunRoundSeal) => void,
): PostRunRecorder {
  const exchanges: PostRunExchange[] = []
  const explore: LiveAdjudicator['explore'] | null =
    adjudicator.kind === 'live'
      ? async req => {
          const res = await adjudicator.explore(req)
          if (res.kind !== 'ran' || res.outcome.exchanges.length === 0) return res
          const round = res.outcome.exchanges.map(
            ({ exchangeId, method, path, status, bodyDigest }): PostRunExchange => ({
              phase: 'post_run',
              exchangeId,
              method,
              path: redact(path, secrets),
              status,
              bodyDigest,
            }),
          )
          exchanges.push(...round)
          onSealed({
            phase: 'post_run',
            leadId: req.leadId,
            exchangeIds: round.map(x => x.exchangeId),
            sha256: createHash('sha256').update(JSON.stringify(round)).digest('hex'),
          })
          return res
        }
      : null
  return {
    adjudicator:
      adjudicator.kind === 'live' && explore !== null ? { ...adjudicator, explore } : adjudicator,
    exchanges: () => [...exchanges],
  }
}
