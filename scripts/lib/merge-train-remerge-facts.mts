/**
 * Merge train re-merge ticket facts (QA bug hunt 658c20706). A re-merge (createDagMergeTrain `remerge`, after an
 * auto-repair or a red-main wait) re-enqueues the branch's current tip with the SAME ticket facts its first enqueue
 * declared: stream, lease globs + allowLedgers, priority, landing. Sources, in order:
 *   1. this train's own first enqueue of the branch (in-process, run-scoped);
 *   2. the branch's queue ticket, which records the facts the owning DAG node's first enqueue declared in whatever
 *      process made it (a remerge after an orphan repair / a restarted dispatcher);
 *   3. with no queue ticket at all, the owning DAG node's own declared ticket facts (`DeclaredNodeTicket`, kovo-dispatch-dag-lease.mjs
 *      `nodeTicketFacts`): a node whose pre-enqueue check failed has no ticket anywhere, yet its red-main wait,
 *      rebase / oxfmt repair and flake re-merge must still land it (QA bug hunt 5f6f7f95e).
 * None (a branch no DAG node declares, never enqueued): a typed refusal (the caller ledgers it as a repair-enqueue refusal). There is no `{ stream }` fallback:
 * it would enqueue an unleased ticket, and the orphan sweep then escalates every later gate failure as
 * `unleased_branch` instead of repairing it.
 */
import { streamKeyOf } from './merge-train-stream-key.mts'
import type { LeaseSource } from './merge-train-lease-source.mts'

/** The enqueue options createDagMergeTrain's first enqueue takes (kovo-dispatch's ticket). */
export interface RemergeTicketOpts {
  readonly stream: string
  readonly preflightVerified: boolean
  readonly priority: string | undefined
  /** Value-stream drum id (merge-train-drum.mts); null = none requested (a re-enqueue keeps the recorded tag). */
  readonly drum: string | null
  /** Typed lease source (merge-train-lease-source.mts); undefined = declared unleased. */
  readonly lease: LeaseSource | undefined
  readonly landing: unknown
  readonly resliceOf: string | null
}

/** The queue-ticket fields a re-merge carries (merge-train-queue entries). */
export interface RecordedTicket {
  readonly stream?: unknown
  readonly priority?: unknown
  /** `{ globs, allowLedgers }` = leased, null = recorded unleased, undefined = never recorded (legacy). */
  readonly lease?: unknown
  readonly landing?: unknown
}

/**
 * The ticket facts a DAG node declares for its branch (the same facts its first enqueue carries): stream, landing
 * lease globs + effective allowLedgers (both undefined = declared unleased), merge priority and re-slice lineage.
 */
export interface DeclaredNodeTicket {
  readonly stream: string
  readonly priority: string | undefined
  readonly drum: string | null
  /** Typed lease source (owner, or a derived orphan-repair scope); undefined = declared unleased. */
  readonly lease: LeaseSource | undefined
  readonly resliceOf: string | null
}

export type RemergeFacts =
  | { readonly kind: 'enqueued'; readonly opts: RemergeTicketOpts }
  | { readonly kind: 'queue_ticket'; readonly opts: RemergeTicketOpts }
  | { readonly kind: 'node_declared'; readonly opts: RemergeTicketOpts }
  | { readonly kind: 'refused'; readonly stream: string; readonly message: string }

function recordedLease(lease: unknown): { globs: string[]; allowLedgers: boolean } | null | string {
  if (lease === null) return null
  const l = lease as { globs?: unknown; allowLedgers?: unknown } | undefined
  const globs = l?.globs
  if (
    !Array.isArray(globs) ||
    globs.length === 0 ||
    !globs.every(g => typeof g === 'string' && g.trim()) ||
    typeof l?.allowLedgers !== 'boolean'
  )
    return lease === undefined
      ? 'its lease was never recorded'
      : `malformed lease ${JSON.stringify(lease)}`
  return { globs: [...globs], allowLedgers: l.allowLedgers }
}

/**
 * The ticket facts a re-merge of `branch` enqueues with. `enqueued` = this train's first-enqueue opts (null when
 * this process never enqueued the branch); `ticket` = the branch's current queue entry (null when absent);
 * `node` = the owning DAG node's declared facts (null when no DAG node declares the branch). A recorded queue
 * ticket outranks `node`: it is what the node's first enqueue actually stored (landing, slice) and stays authoritative.
 */
export function remergeFacts(
  branch: string,
  enqueued: RemergeTicketOpts | null,
  ticket: RecordedTicket | null,
  node: DeclaredNodeTicket | null,
): RemergeFacts {
  if (enqueued) return { kind: 'enqueued', opts: enqueued }
  // No ticket anywhere (its pre-enqueue check failed): the owning node's declaration is its first-enqueue facts.
  if (!ticket && node)
    return {
      kind: 'node_declared',
      opts: { ...node, preflightVerified: false, landing: undefined },
    }
  const stream = streamKeyOf(branch)
  const refuse = (why: string): RemergeFacts => ({
    kind: 'refused',
    stream,
    message: `remerge of ${branch}: no first-enqueue ticket facts (${why}); refusing an unleased re-enqueue`,
  })
  if (!ticket)
    return refuse(
      'no DAG node declares it, this dispatcher never enqueued it and the queue has no ticket',
    )
  const lease = recordedLease(ticket.lease)
  if (typeof lease === 'string') return refuse(`queue ticket: ${lease}`)
  const recordedStream = typeof ticket.stream === 'string' && ticket.stream ? ticket.stream : stream
  return {
    kind: 'queue_ticket',
    opts: {
      stream: recordedStream,
      preflightVerified: false, // an attestation never crosses processes: the tip re-earns it
      priority: typeof ticket.priority === 'string' ? ticket.priority : undefined,
      drum: null, // enqueueBranch keeps the ticket's recorded drum tag while it stays high
      lease: lease ? { kind: 'owner', ...lease } : undefined, // the recorded `lease` is always the owner's
      landing: ticket.landing ?? undefined,
      resliceOf: null, // enqueueBranch keeps the ticket's recorded slice (a re-declaration would renumber it)
    },
  }
}
