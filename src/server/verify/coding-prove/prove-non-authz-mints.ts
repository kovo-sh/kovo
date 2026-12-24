/**
 * The host mints that name a non-AuthZ claim (`layer: verify`, pure), derived from the oracle registry and never a name
 * list: a mint kind counts when a route that {@link routeSettlesNonAuthz} either requires it in one of its modes or
 * admits a universal round sealed with that mint alone (`browserExecNonce`, `booleanOperands`: no mode row names them).
 * A new non-AuthZ route row joins the set by its own declarations.
 *
 * It lives beside `prove-sealed-round-facts.ts`, not in it: every route row imports that leaf, so the leaf can never read
 * the registry the rows compile into. The settlement seals the set's reading into the round facts instead.
 */
import { ROUTE_ORACLE_SPECS, SDK_MINT_SPECS } from './oracle-spec-registry.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from './oracles/generated-oracle-specs.ts'
import type { ProveMintKind } from './prove-dialects-catalog.ts'
import { routeSettlesNonAuthz } from './prove-oracle-routing.ts'
import { sealedRoundFactsOf } from './prove-sealed-round-facts.ts'

/** The two AuthZ canaries: a non-AuthZ mode may carry one too, so neither ever names a non-AuthZ claim. */
const AUTHZ_CANARIES: ReadonlySet<string> = new Set([
  'victimCanary',
  'mutationCanary',
] satisfies readonly ProveMintKind[])

/** The sealed facts of a round holding one mint of `kind` and nothing else. */
const mintOnlyFacts = (kind: string) =>
  sealedRoundFactsOf(
    {
      mints: new Map([[kind, { kind }]]),
      oobMints: [],
      browserExecNonces: [],
      exchanges: [],
      proveCalls: [],
      settleSeries: [],
    },
    new Map(),
    [],
    new Set(),
  )

/** Every mint kind that names a non-AuthZ claim (module doc). */
export const NON_AUTHZ_PREMISE_MINTS: ReadonlySet<string> = new Set(
  ROUTE_ORACLE_SPECS.filter(spec => routeSettlesNonAuthz({ spec }))
    .flatMap(spec => [
      ...spec.modes.flatMap(m => m.requiredMints),
      ...Object.keys(SDK_MINT_SPECS).filter(kind =>
        GENERATED_ROUTE_CAN_SETTLE[spec.canonicalName]?.(mintOnlyFacts(kind)),
      ),
    ])
    .filter(kind => !AUTHZ_CANARIES.has(kind)),
)
