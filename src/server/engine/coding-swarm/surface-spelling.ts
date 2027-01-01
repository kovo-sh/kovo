/**
 * How one operation of the run's surface is spelled: a named route or a tapped hop on its own origin, the transport and
 * published spec row behind a key, and the live answers and path that show it. Pure: no ledger state.
 */
import type {
  OperationSpelling,
  ScopedOperationKey,
} from '../../core/coverage/operation-identity.ts'
import {
  NO_CREDENTIAL,
  type SurfaceAnswer,
  type SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { foldSecretSegments } from '../../core/redact/redact-path-projection.ts'
import type { ExploreScriptExchange } from '../../core/ports/kovo-scan-runtime.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import type { RedirectTargetFact } from '../../core/http/redirect-target-types.ts'
import { numericSlotPathOf } from '../../core/url/mount-prefix.ts'
import {
  declaredMultiplexOf,
  multiplexSuffixOf,
} from '../../discovery/route-ir/declared-spec-routes.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { graphqlErrorsOf, type RouteHop } from './swarm-hop-tap.ts'

/** One route named by its method and path template (a declared-spec row or a source-read route). */
export interface NamedRoute {
  readonly method: string
  /** A rooted template, or an absolute one for an operation off the run's target. */
  readonly pathTemplate: string
}

/** The live answers of one operation: any other cites an exchange this session cannot replay. */
export const liveAnswersOf = (o: SurfaceOperationRecord): SurfaceAnswer[] =>
  o.answers.filter(a => a.phase === 'live')

/** `route` without its dispatch query and protocol op: the transport several operations may share. */
export const transportOf = (key: string): string => splitOperationSuffix(key).path.split('?', 1)[0]!

/** One named route on its own origin (`target` for a rooted template); its placeholders stay as spelled. */
export function spellingOf(
  { method, pathTemplate }: NamedRoute,
  target: string,
): OperationSpelling {
  const scheme = pathTemplate.startsWith('/') ? -1 : pathTemplate.indexOf('://')
  if (scheme < 0) return { origin: target, method, path: pathTemplate }
  // Sliced, never parsed: a URL parse would percent-encode `{id}`.
  const slash = pathTemplate.indexOf('/', scheme + 3)
  return slash < 0
    ? { origin: pathTemplate, method, path: '/' }
    : { origin: pathTemplate.slice(0, slash), method, path: pathTemplate.slice(slash) }
}

/** A spec row's identity: the ledger key drops a query no wire request is keyed by, the row's own suffix keeps it. */
export const publishedSpecKeyOf = (key: ScopedOperationKey, { pathTemplate }: NamedRoute): string =>
  `${key} ${multiplexSuffixOf(declaredMultiplexOf(pathTemplate))}`

/** The operation a tapped hop was stamped with, on the origin it reached. */
export const hopSpellingOf = (hop: RouteHop): OperationSpelling => ({
  origin: hop.origin,
  method: hop.method,
  path: hop.surfacePath,
})

/**
 * Where one explored exchange went (`null`: unparsable). The tapped hop's scrubbed route wins: `ex.path` is the resolved
 * wire path, which may spell a round mint, so only its secrets are folded here.
 */
export const exploredUrlOf = (
  ex: ExploreScriptExchange,
  hop: RouteHop | undefined,
  target: string,
): URL | null =>
  URL.parse(
    hop === undefined ? foldSecretSegments(ex.path) : `${hop.origin}${hop.wireRoute}`,
    target,
  )

/** Where an explored exchange's `3xx` answer pointed, without a secret of its path. */
export function exploredRedirectOf(
  ex: ExploreScriptExchange,
  hop: RouteHop | undefined,
): RedirectTargetFact | null {
  const to = hop === undefined ? (ex.redirectTarget ?? null) : hop.redirectTarget
  return to?.kind === 'route' ? { ...to, pathTemplate: foldSecretSegments(to.pathTemplate) } : to
}

/** What a tapped hop showed beside its answer's status and `Location` template. */
export function answerFactsOf(
  hop: RouteHop | undefined,
): Pick<
  SurfaceAnswer,
  | 'locationCarriesValue'
  | 'redirectTarget'
  | 'credentialBearing'
  | 'requestAuth'
  | 'anonymousCarriers'
  | 'graphqlErrors'
> {
  const graphqlErrors = graphqlErrorsOf(hop)
  const requestAuth = hop?.requestAuth ?? 'unattested'
  const anonymousCarriers = hop?.anonymousCarriers ?? null
  return {
    ...redirectFactsOf(hop),
    ...(requestAuth === 'unattested' ? {} : { requestAuth }),
    ...(anonymousCarriers === null ? {} : { anonymousCarriers }),
    credentialBearing: hop?.credentialBearing ?? NO_CREDENTIAL,
    ...(graphqlErrors === null ? {} : { graphqlErrors }),
  }
}

/** What its `Location` showed beside its template. */
function redirectFactsOf(
  hop: RouteHop | undefined,
): Pick<SurfaceAnswer, 'locationCarriesValue' | 'redirectTarget'> {
  const to = hop?.redirectTarget ?? null
  if (to === null || to.kind === 'unparsable') return {}
  return {
    ...(to.carriesValue ? { locationCarriesValue: true } : {}),
    ...(to.kind === 'route'
      ? { redirectTarget: { relation: to.relation, effect: to.effect } }
      : {}),
  }
}

/** The concrete path a tapped hop proves live (`null`: not a `2xx`, a lab fork's, or a host value was scrubbed out of it). */
export const liveExemplarOf = (hop: RouteHop): string | null =>
  hop.fork.kind === 'canonical' ? servedPathOf(hop) : null

const isServed = ({ status }: RouteHop): boolean => status >= 200 && status < 300

/** The concrete path a hop got a `2xx` on, on the target or a lab fork of it (`null`: none, or a host value was scrubbed out). */
export function servedPathOf(hop: RouteHop): string | null {
  if (!isServed(hop)) return null
  return hop.wireRoute.split('/').includes(':id') ? null : hop.wireRoute
}

/**
 * What a `2xx` hop, on the target or a lab fork of it, shows of a numeric mount (`numericSlotPathOf`). A host value scrubbed
 * out past the number hides nothing of it. Evidence only: unlike {@link servedPathOf}, never a path to send or export.
 */
export const mountPathOf = (hop: RouteHop): string | null =>
  isServed(hop) ? numericSlotPathOf(hop.wireRoute) : null

/** One canonical `METHOD /path` key split into the method and path that spell it. */
export function spelledOperation(key: CanonicalOperationKey): Omit<OperationSpelling, 'origin'> {
  const at = key.indexOf(' ')
  return { method: key.slice(0, at), path: key.slice(at + 1) }
}
