/**
 * The host's proof that an owner readback sent as `POST` is a read (`layer: verify`). An RPC app answers `POST /rpc/getDoc`
 * and `POST /rpc/saveDoc` alike, so the wire alone must count both as writes and no readback of such an app witnesses a
 * change. On a round's own lab fork the host can tell: it digests every database of the fork right before the request
 * leaves and right after its answer landed, and seals the exchange only when both digests are the same.
 *
 * Only an explicit observation is bracketed: a `POST` sent by an `observe` / `before` / `after` readback, by
 * `kovo.control('beforeRead' | 'afterRead', fn)`, or by a host arm under one of those tags. A setup, a probe, any other
 * control, an explore hop, a hop on the live target, a fork with no database port and a `POST` its own protocol already
 * declares a read (a GraphQL query) digest nothing.
 *
 * The digests alone cannot tell a quiet window from two writes that cancel out, so a read counts only while no other
 * state-changing exchange of the round overlapped its bracket ({@link zeroMutationPostPlaneOf}).
 */
import {
  zeroMutationPostReadOf,
  type KisZeroMutationPostPlane,
  type SealedZeroMutationPostRead,
} from '../replay/kis-zero-mutation-post-codec.ts'
import { heldSnapshotPort, type BoundDbSnapshotPort } from './prove-db-snapshot-hold.ts'
import { snapshotPortOn } from './prove-db-universe-port.ts'
import { inDiffReadback } from './prove-diff.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { nextHostTick } from './prove-host-order.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isReadOperationRequest } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { tryParseJson } from './prove-sandbox-api.ts'

const COUNTER = 'coding_prove.post_read_bracket'

/** The bracket of one hop: `none` (it is no bracketed observation), or open on the digest read before it was sent. */
export type PostReadBracket =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'open'
      readonly port: BoundDbSnapshotPort
      readonly forkId: string
      readonly preDigest: string
      /** The host tick before the first digest was asked for. */
      readonly openedAt: number
    }

/** One sealed read and the host ticks its whole bracket spans. */
export interface BracketedPostRead {
  readonly read: SealedZeroMutationPostRead
  readonly openedAt: number
  readonly closedAt: number
}

const NO_BRACKET: PostReadBracket = Object.freeze({ kind: 'none' })

const isReadbackTag = (tag: string | undefined): boolean =>
  tag === 'beforeRead' || tag === 'afterRead'

/** The protocol itself declares the request a read, so no digest is needed to tell. */
const isProtocolRead = (hop: PreparedExchange): boolean =>
  isReadOperationRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    // A `POST` states its operation in the body; one named by its query alone is bracketed like any other.
    query: {},
    requestHeaders: hop.resolvedHeaders,
    requestBody: hop.resolvedBody,
    requestJson: tryParseJson(hop.resolvedBody),
  })

/** Digest the fork right before an explicit `POST` observation leaves (every other hop reads nothing). */
export async function openPostReadBracket(
  core: ProveHostCore,
  state: RoundState,
  hop: PreparedExchange,
): Promise<PostReadBracket> {
  const { dial } = hop
  if (hop.method !== 'POST' || dial.kind !== 'fork' || state.explore || hop.wireArm !== 'hop')
    return NO_BRACKET
  if (!isReadbackTag(hop.hopRole) && !inDiffReadback()) return NO_BRACKET
  if (isProtocolRead(hop)) return NO_BRACKET
  const own = snapshotPortOn(core, state, dial)
  if (own === null) return NO_BRACKET
  const port = heldSnapshotPort(core, state.clock, own)
  const openedAt = nextHostTick(state)
  const pre = await port.digestScope(hop.signal)
  if (pre.kind !== 'attested') {
    core.onCounter?.(`${COUNTER}.unattested.${pre.reason}`)
    return NO_BRACKET
  }
  return { kind: 'open', port, forkId: dial.fork.forkId, preDigest: pre.digest, openedAt }
}

/** Digest the fork again once the observation was answered, and seal it as a read when nothing changed. */
export async function sealPostReadBracket(
  core: ProveHostCore,
  state: RoundState,
  bracket: PostReadBracket,
  { exchangeId }: RecordedProveExchange,
  signal: AbortSignal,
): Promise<void> {
  if (bracket.kind === 'none') return
  const { port, forkId, preDigest, openedAt } = bracket
  const post = await port.digestScope(signal)
  const closedAt = nextHostTick(state)
  if (post.kind !== 'attested') {
    core.onCounter?.(`${COUNTER}.unattested.${post.reason}`)
    return
  }
  const custody = { kind: 'fork_db_digest', forkId, preDigest, postDigest: post.digest } as const
  const read = zeroMutationPostReadOf({ exchangeId, custody })
  if (typeof read === 'string') {
    core.onCounter?.(`${COUNTER}.refused.${read}`)
    return
  }
  state.postReads.push({ read, openedAt, closedAt })
  core.onCounter?.(`${COUNTER}.sealed`)
}

/** No other exchange of the round that may have written overlapped the bracket (one the round no longer shows may have). */
function isUndisturbed(
  state: Pick<RoundState, 'exchanges' | 'hostClock'>,
  { read, openedAt, closedAt }: BracketedPostRead,
): boolean {
  const shown = new Map(state.exchanges.map(e => [e.exchangeId, e]))
  return [...state.hostClock.byId].every(([id, { sentOrder, doneOrder }]) => {
    if (id === read.exchangeId) return true
    const isApart =
      sentOrder !== null && doneOrder !== null && (doneOrder < openedAt || sentOrder > closedAt)
    const other = shown.get(id)
    return isApart || (other !== undefined && isReadOperationRequest(other))
  })
}

/**
 * The `POST` reads the host attested in this round, as its capsules record them: each one still in the round's transcript,
 * undisturbed, and not `probeId` (a round with no tagged probe may be judged on its last exchange, the readback itself).
 */
export function zeroMutationPostPlaneOf(
  state: Pick<RoundState, 'exchanges' | 'hostClock' | 'postReads'>,
  probeId: string,
): KisZeroMutationPostPlane {
  const recorded = new Set(state.exchanges.map(e => e.exchangeId))
  const reads = state.postReads.filter(
    p =>
      p.read.exchangeId !== probeId && recorded.has(p.read.exchangeId) && isUndisturbed(state, p),
  )
  return reads.length === 0 ? {} : { zeroMutationPostReads: reads.map(p => p.read) }
}
