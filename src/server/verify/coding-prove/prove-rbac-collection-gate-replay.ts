/**
 * `collection_read_gate` owner replay (`layer: verify`; selection + one host-brokered read, the untouched kernel judges).
 *
 * The live dynamic premise's `collection_read_gate` scope needs a role-denial ledger PAIR on the probe's parent
 * collection: the probe persona refused (`403`) and an outranking same-tenant owner served on the EXACT same request.
 * When the round already carries the probe persona's `403` on a one-segment-up prefix collection read (e.g.
 * `GET /api/items?size=5 -> 403` beside a probe on `/api/items/7`) and no owner `200` pairs it (neither in the ledger nor
 * in the round), the host replays that exact recorded `pathAndQuery` ONCE per run (the shared owner-replay seam
 * `replayReadAsOwner`, so a read the dominance pairing already replayed is never sent again) under the first
 * configured outranking same-tenant owner. The ledger pairs the two (or not: an owner refused too is no denial witness, so the kernel rejects).
 * The resolver admits only witnesses sealed BEFORE a probe, so the pair arms the NEXT round's premise (the re-prove),
 * never this one. No path, key or value is guessed: the request is the recorded one; the owner is the first persona the
 * witnessed order ranks above the probe persona, else (no pair witnessed yet) the declared role ladder does.
 */
import {
  declaredPersonaRankOf,
  type TypedPersonaPrivilege,
} from '../../core/auth/persona-rank.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  norm,
  pathSegs,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises-helpers.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import { replayReadAsOwner } from './prove-rbac-dominance-pair.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Outcome of the one owner replay of an unpaired same-actor prefix-collection denial. */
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

/**
 * The latest round `403` of the probe persona on a `GET` of the probe's parent collection that no outranking persona
 * was served `2xx` on (ledger witness or round exchange), else `undefined`.
 */
function unpairedCollectionDenialOf(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  witnesses: readonly LiveDynamicDenialWitness[],
  outranksProbe: (persona: string) => boolean,
): RecordedProveExchange | undefined {
  const member = norm(probe.actorPersona)
  const served = (pathAndQuery: string): boolean =>
    witnesses.some(
      w => norm(w.memberExchange.persona) === member && w.pathAndQuery === pathAndQuery,
    ) ||
    exchanges.some(
      e =>
        e.origin === probe.origin &&
        e.method.toUpperCase() === 'GET' &&
        e.pathAndQuery === pathAndQuery &&
        e.status >= 200 &&
        e.status <= 299 &&
        outranksProbe(e.actorPersona),
    )
  return exchanges.findLast(
    e =>
      e.exchangeId !== probe.exchangeId &&
      e.origin === probe.origin &&
      norm(e.actorPersona) === member &&
      e.method.toUpperCase() === 'GET' &&
      e.status === 403 &&
      isParentCollection(e.path, probe.path) &&
      !served(e.pathAndQuery),
  )
}

interface CollectionGatePersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly tenant: string | null
}

/**
 * The first configured same-tenant persona ranked above the probe persona: by the witnessed order (`outranksProbe`),
 * else by both declared roles on the ladder (no pair is witnessed before the first replay forms one).
 */
function outrankingOwnerOf(
  personas: readonly CollectionGatePersona[],
  probe: RecordedProveExchange,
  outranksProbe: (persona: string) => boolean,
): string | undefined {
  const actor = norm(probe.actorPersona)
  const configured = personas.find(p => norm(p.id) === actor)
  const actorRank = declaredPersonaRankOf(configured ?? { role: probe.actorRole })
  const same = personas.filter(
    p => norm(p.id) !== actor && p.tenant !== null && norm(p.tenant) === norm(probe.actorTenant),
  )
  return (
    same.find(p => outranksProbe(p.id)) ??
    same.find(p => actorRank >= 0 && declaredPersonaRankOf(p) > actorRank)
  )?.id
}

/** Replay the unpaired prefix-collection denial's exact request ONCE as an outranking same-tenant owner. */
export async function replayCollectionGateOwner(input: {
  /** The run-scoped object shared with every other owner replay (the once-per-run key of {@link replayReadAsOwner}). */
  readonly runScope: object
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly probe: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly personas: readonly CollectionGatePersona[]
  readonly outranksProbe: (persona: string) => boolean
}): Promise<CollectionGateOwnerReplay> {
  const { port, probe } = input
  const owner = outrankingOwnerOf(input.personas, probe, input.outranksProbe)
  const denial = unpairedCollectionDenialOf(
    probe,
    input.exchanges,
    input.witnesses,
    input.outranksProbe,
  )
  if (denial === undefined) return { kind: 'skipped', reason: 'no_unpaired_collection_denial' }
  if (owner === undefined) return { kind: 'skipped', reason: 'no_outranking_owner' }
  const out = await replayReadAsOwner({
    runScope: input.runScope,
    port,
    origin: denial.origin,
    owner,
    pathAndQuery: denial.pathAndQuery,
  })
  return out.kind === 'already_replayed' ? { kind: 'skipped', reason: 'already_replayed' } : out
}
