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
import { routeSettlesNonAuthz } from './prove-oracle-routing.ts'
import {
  AUTHZ_CANARIES,
  NO_CLAIM_FACTS,
  NO_CROSS_SITE_SURFACE,
  SILENT_HOST_SENSORS,
  sealedRoundFactsOf,
} from './prove-sealed-round-facts.ts'

/** The sealed facts of a round holding one mint of `kind` and nothing else. */
const mintOnlyFacts = (kind: string) =>
  sealedRoundFactsOf(
    {
      mints: new Map([[kind, { kind }]]),
      oobMints: [],
      browserExecNonces: [],
      webauthnMints: [],
      exchanges: [],
      proveCalls: [],
      settleSeries: [],
    },
    new Map(),
    [],
    new Set(),
    NO_CROSS_SITE_SURFACE,
    NO_CLAIM_FACTS,
    SILENT_HOST_SENSORS,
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
