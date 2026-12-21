/**
 * `collection_read_gate` owner replay (`layer: verify`; selection + one host-brokered read, the untouched kernel judges).
 *
 * The live dynamic premise's `collection_read_gate` scope needs a role-denial ledger PAIR on the probe's parent
 * collection: the probe persona refused (`403`) and an outranking same-tenant owner served on the EXACT same request.
 * When the round (or the ledger's complete same-origin transcript: an earlier round's exploration) already carries the
 * probe persona's `403` on a one-segment-up prefix collection read (e.g. `GET /api/items?size=5 -> 403` beside a probe
 * on `/api/items/7`) and no owner `200` pairs it (neither in the ledger, the round nor the transcript), the host replays
 * that exact recorded `pathAndQuery` at most ONCE per run per peer (the shared owner-replay seam `replayReadAsOwner`,
 * so a read the dominance pairing already replayed is never sent again) under the ordered replay peers
 * (`dominanceReplayPeersOf`: witnessed outranking, declared above, flat-elevated / opaque, platform scope), stopping on
 * the first `2xx`. The ledger pairs the two (or not: a peer refused too is no denial witness, so the kernel rejects).
 * The resolver admits only witnesses sealed BEFORE a probe, so the pair arms the NEXT round's premise (the re-prove),
 * never this one. No path, key or value is guessed: the request is the recorded one.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  norm,
  pathSegs,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises-helpers.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import { replayReadAsOwner } from './prove-rbac-dominance-pair.ts'
import { dominanceReplayPeersOf, type ReplayPeerPersona } from './prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Outcome of the owner replay of an unpaired same-actor prefix-collection denial. */
export type CollectionGateOwnerReplay =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | {
      readonly kind: 'skipped'
      readonly reason: 'no_unpaired_collection_denial' | 'no_outranking_owner' | 'already_replayed'
    }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

export const collectionGateReplayLabel = (r: CollectionGateOwnerReplay): string =>
  r.kind === 'skipped' ? r.reason : r.kind

/** `collection` names the probe's parent collection: exactly one path segment above the probe's own path. */
function isParentCollection(collection: string, probe: string): boolean {
  const c = pathSegs(collection)
  const p = pathSegs(probe)
  return c.length > 0 && p.length === c.length + 1 && c.every((s, i) => s === p[i])
}

/** One recorded read the denial scan reads: a round exchange, or a hop of the ledger's same-origin transcript. */
interface CollectionRead {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string
  readonly status: number
}

const is2xx = (status: number): boolean => status >= 200 && status <= 299

/**
 * The latest `403` of the probe persona on a `GET` of the probe's parent collection (the round's own exchanges first,
 * then the ledger's complete same-origin transcript) that no outranking persona was served `2xx` on (ledger witness,
 * round exchange or transcript hop), else `undefined`.
 */
function unpairedCollectionDenialOf(
  probe: RecordedProveExchange,
  reads: readonly CollectionRead[],
  witnesses: readonly LiveDynamicDenialWitness[],
  outranksProbe: (persona: string) => boolean,
): CollectionRead | undefined {
  const member = norm(probe.actorPersona)
  const sameOrigin = (e: CollectionRead): boolean => norm(e.origin) === norm(probe.origin)
  const served = (pathAndQuery: string): boolean =>
    witnesses.some(
      w => norm(w.memberExchange.persona) === member && w.pathAndQuery === pathAndQuery,
    ) ||
    reads.some(
      e =>
        sameOrigin(e) &&
        e.method.toUpperCase() === 'GET' &&
        e.pathAndQuery === pathAndQuery &&
        is2xx(e.status) &&
        outranksProbe(e.persona),
    )
  return reads.findLast(
    e =>
      e.exchangeId !== probe.exchangeId &&
      sameOrigin(e) &&
      norm(e.persona) === member &&
      e.method.toUpperCase() === 'GET' &&
      e.status === 403 &&
      isParentCollection(e.pathAndQuery, probe.path) &&
      !served(e.pathAndQuery),
  )
}

/**
 * Replay the unpaired prefix-collection denial's exact request as each nominated same-tenant replay peer
 * (`dominanceReplayPeersOf`) in order, until one is served `2xx` (each exact request at most once per run).
 */
export async function replayCollectionGateOwner(input: {
  /** The run-scoped object shared with every other owner replay (the once-per-run key of {@link replayReadAsOwner}). */
  readonly runScope: object
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly probe: RecordedProveExchange
  /** The probe principal's tenant (the settlement's resolved tenant: replay peers are same-tenant). */
  readonly tenant: string
  readonly exchanges: readonly RecordedProveExchange[]
  /** The ledger's complete same-origin transcript of the probe origin (`[]`: truncated or none). */
  readonly transcript: readonly RecordedRequestExchange[]
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly personas: readonly ReplayPeerPersona[]
  /** The probe persona's configured facts (its declared rank orders the nomination). */
  readonly actor: ReplayPeerPersona
  readonly outranksProbe: (persona: string) => boolean
}): Promise<CollectionGateOwnerReplay> {
  const { port, probe } = input
  const reads: CollectionRead[] = [
    ...input.transcript.map(e => ({ ...e, persona: e.persona ?? '' })),
    ...input.exchanges.map(e => ({ ...e, persona: e.actorPersona })),
  ]
  const denial = unpairedCollectionDenialOf(probe, reads, input.witnesses, input.outranksProbe)
  if (denial === undefined) return { kind: 'skipped', reason: 'no_unpaired_collection_denial' }
  const peers = dominanceReplayPeersOf({
    personas: input.personas,
    actor: input.actor,
    tenant: input.tenant,
    outranksProbe: input.outranksProbe,
  })
  if (peers.length === 0) return { kind: 'skipped', reason: 'no_outranking_owner' }
  let last: CollectionGateOwnerReplay = { kind: 'skipped', reason: 'already_replayed' }
  for (const peer of peers) {
    const out = await replayReadAsOwner({
      runScope: input.runScope,
      port,
      origin: denial.origin,
      owner: peer.id,
      pathAndQuery: denial.pathAndQuery,
    })
    if (out.kind === 'already_replayed') continue
    if (out.kind === 'budget_exhausted') return out
    last = out
    if (is2xx(out.exchange.status)) return out
  }
  return last
}
