/**
 * The pure reads `RunSurfaceAdapter` folds with: what one exchange, hop or roster says, as a value. Nothing here keeps
 * state, writes a file or bumps a counter; the adapter owns the ledger and every effect.
 */
import type { OperationIdentity } from '../../core/coverage/operation-identity.ts'
import type { SurfaceOperationRecord } from '../../core/coverage/surface-ledger-types.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { locationTemplateOf } from '../../core/http/redirect-location.ts'
import type { RedirectTargetFact } from '../../core/http/redirect-target-types.ts'
import type {
  ExploreForeignCanaryHit,
  ExploreScriptExchange,
} from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { graphqlOperationSuffix } from '../../discovery/declared-spec-operation.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import type { SentParams } from '../../protocol/sent-params.ts'
import { verticalCanaryHitsOf } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import { wasSent } from './method-sibling-frontier.ts'
import type { WireAnomaly } from './seam-surface-anomaly.ts'
import type { RouteLedgerFold } from './surface-rows.ts'
import { hopSpellingOf, transportOf } from './surface-spelling.ts'
import { graphqlErrorsOf, hopFactsOf, type RouteHop } from './swarm-hop-tap.ts'

/** The round an explored exchange belongs to. */
type FoldedRound = Pick<RouteLedgerFold, 'workerId' | 'roundId'>

/** An anomaly before the adapter binds it to the operation and origin that served it. */
export type UnboundAnomaly = Omit<WireAnomaly, 'servedBy' | 'route'>

/** Whether an identity names a bare transport (a browser frame without a protocol op) some sent operation rides on. */
export function isTransportSent(
  { key, operation }: OperationIdentity,
  operations: readonly SurfaceOperationRecord[],
): boolean {
  if (operation.dispatch !== '' || operation.opId !== '') return false
  return operations.some(o => transportOf(o.identity.key) === key && wasSent(o))
}

/** The attested auth tag a persona's sighting is shown with. */
export const authTagOf = (authenticated: ReadonlySet<string>, persona: string | null): string =>
  persona !== null && authenticated.has(persona) ? ':auth' : ':unauth'

/** The roster personas an answer's canary hits name (a seed several personas hold names each of them). */
export function canaryOwnersOf(
  personas: readonly string[],
  hits: readonly ExploreForeignCanaryHit[],
): string[] {
  const named = new Set(hits.flatMap(h => [h.persona, ...h.persona.split(',')]))
  return personas.filter(id => named.has(id))
}

/** The highest-ranked authenticated persona; `seen` among equals, and when the roster signs nobody in. */
export function signedInPersonaOf(
  personas: readonly string[],
  authenticated: ReadonlySet<string>,
  rankOf: (persona: string) => number | null,
  seen: string,
): string {
  const rank = (id: string): number => (authenticated.has(id) ? (rankOf(id) ?? -1) : -Infinity)
  return personas.reduce((best, id) => (rank(id) > rank(best) ? id : best), seen)
}

/** One explored exchange as its raw `route-ledger.jsonl` line (the method as sent, no override carrier applied). */
export function routeLedgerLineOf(
  { workerId, roundId }: FoldedRound,
  { method, persona, status, bytes, bodyDigest }: ExploreScriptExchange,
  hop: RouteHop | undefined,
  read: {
    readonly url: URL
    readonly redirectTarget: RedirectTargetFact | null
    readonly attestedOwners: readonly string[]
  },
): string {
  return JSON.stringify({
    workerId,
    roundId,
    method: canonicalMethod(method),
    pathTemplate: normalizePathTemplate(read.url.pathname),
    persona,
    status,
    bytes,
    bodyDigest,
    redirectLocationTemplate: locationTemplateOf(read.redirectTarget),
    redirectTarget: read.redirectTarget,
    attestedOwners: read.attestedOwners,
    ...hopFactsOf(hop),
    origin: read.url.origin,
  })
}

/** One exchange's structural wire signals: a full-body foreign canary and a `3xx` to the minted redirect canary. */
export function exchangeAnomaliesOf(
  ex: ExploreScriptExchange,
  { workerId, roundId }: FoldedRound,
  authenticated: ReadonlySet<string>,
): readonly UnboundAnomaly[] {
  const found: UnboundAnomaly[] = []
  const origin = { kind: 'round', workerId, roundId } as const
  const actor = `actor=${ex.persona}${authTagOf(authenticated, ex.persona)} status=${ex.status}`
  const exchangeIds = [ex.exchangeId]
  const vertical = verticalCanaryHitsOf(ex.foreignCanaryHits)
  const tiers = [...new Set(vertical.map(h => h.actorPrivilege))].sort().join(',')
  for (const kind of ['foreign_canary', 'vertical_canary'] as const) {
    const hits =
      kind === 'vertical_canary' ? vertical : ex.foreignCanaryHits.filter(h => h.relation === kind)
    if (hits.length === 0) continue
    const owners = [...new Set(hits.map(h => `${h.persona}(${h.source})`))].sort()
    const tier = kind === 'vertical_canary' ? ` actor_privilege=${tiers}` : ''
    const detail = `${actor} ${kind}_owners=${owners.join(',')}${tier}`
    found.push({ kind, exchangeIds, origin, detail })
  }
  if (ex.redirectCanaryOrigin !== undefined) {
    const detail = `${actor} redirect_canary_origin=${ex.redirectCanaryOrigin}`
    found.push({ kind: 'redirect_canary', exchangeIds, origin, detail })
  }
  return found
}

/** One operation a request's parameters count for. */
interface SentOperation {
  readonly path: string
  readonly entry: readonly SentParams[]
  /** The target refused this operation, whatever it did with the others of the request. */
  readonly isRefused: boolean
}

/** The operations one hop's parameters count for: the request itself, then each GraphQL root field it asked for. */
export function sentOperationsOf(hop: RouteHop, sent: readonly SentParams[]): SentOperation[] {
  const spelled = hopSpellingOf(hop).path
  const { path } = splitOperationSuffix(spelled)
  const beside = sent.filter(s => s.rootField === null)
  const errors = graphqlErrorsOf(hop)
  const fields = sent.flatMap(entry => {
    if (entry.rootField === null) return []
    const { opType, field } = entry.rootField
    const isRefused = errors?.erroredFields.includes(field) === true
    const at = `${path}${graphqlOperationSuffix(opType, field)}`
    return [{ path: at, entry: [entry, ...beside], isRefused }]
  })
  return [{ path: spelled, entry: beside, isRefused: errors?.kind === 'refused' }, ...fields]
}
