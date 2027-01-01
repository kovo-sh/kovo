/**
 * The run's open work as `kovo-board open` prints it and `kovo-board claim` takes it: one typed list of raw host facts
 * (Harness Law 3), the same rows `route-coverage.json` spells as `open_operations`, `unsent_allowed_methods`,
 * `unplaced_graphql_operations` and `get_only_paths`, plus the unsent operations a page's `<form>`
 * declared and the unretired wire anomalies off public reads, which only this list names. Nothing is ranked, clipped,
 * assigned or gated: each kind keeps the order the run first saw its rows in.
 *
 * Who holds a row lives in the board's one lease table (`BoardLeadLifecycle`), and what a lease is called in
 * `board-claim-names.ts`. An operation claim always names its origin and its parsed route, so a claim on no operation
 * cannot be built.
 */
import { namesDispatch } from '../../core/coverage/operation-identity.ts'
import type { SurfaceOperationRecord } from '../../core/coverage/surface-ledger-types.ts'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
  type SurfaceOperation,
} from '../../core/url/lead-operation-key.ts'
import { is2xx, showsRoute } from './catch-all-projection.ts'
import {
  claimNameOf,
  operationNameOf,
  type BoardClaimTarget,
  type FrontierOperation,
} from './board-claim-names.ts'
import { groupUnsentParamNames, type ParamKnowledge } from './param-frontier.ts'
import { assertNever } from './seam-contracts.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type {
  GetOnlyPathRow,
  Sibling2xxReader,
  UnsentAllowedRow,
  UnsentFormRow,
} from './method-sibling-frontier.ts'
import type { OpenWireAnomaly } from './seam-surface-anomaly.ts'
import { isSameParams, spelledServedIdParamsOf, withServedIdParams } from './served-id-params.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import {
  unplacedGraphqlCells,
  unplacedGraphqlNamed,
  unplacedGraphqlNameOf,
  type UnplacedGraphqlRow,
} from './unplaced-graphql-frontier.ts'
import type { OpenOperationRow, ProberOwnerPair } from './unproved-operations.ts'

/** One exchange as the ledger sighted it: the operation it reached and the persona that sent it. */
interface SightedOperation extends FrontierOperation {
  readonly persona: string
}

/** A marker one persona's accepted write stored and a later read showed (`tracedSinksOf`). */
export interface TracedSink {
  readonly write: SightedOperation
  readonly sink: SightedOperation
}

/** What on the wire declared an operation nothing else named, and the exchange that shows it. */
type SiblingBasis =
  /** The `Allow` header of a `405` / `OPTIONS` answer. */
  | { readonly kind: 'allow_header'; readonly exchangeId: string }
  /** A `<form>` of an answered HTML page. */
  | { readonly kind: 'html_form_action'; readonly exchangeId: string }

/** One row of open work. */
export type FrontierItem =
  /** An operation with a proof family still open. */
  | {
      readonly kind: 'operation'
      readonly op: FrontierOperation
      readonly row: OpenOperationRow
      /** Who another operation on the same path answered `2xx`, whether or not this one was sent (`Sibling2xxReader`). */
      readonly sibling2xxPersonas: readonly string[]
      /** The run's personas no request of this one was answered as. */
      readonly untestedPersonas: readonly string[]
      /** The `GET` of a path no state-changing method was sent to. */
      readonly isGetOnly: boolean
      /** The served owners there whose declared rank is above the persona's that was served (`rankOf`). */
      readonly crossRankServed: readonly ProberOwnerPair[]
      /** The traced pairs this operation is the write or the read of. */
      readonly tracedSinks: readonly TracedSink[]
      /** The first exchange whose page declared it in a `<form>`, while no request reached it (`null`: none did). */
      readonly unsentFormExchangeId: string | null
      readonly wireAnomalies: readonly OpenWireAnomaly[]
    }
  /** An operation the server's own answer declared, which nothing else named and no request used. */
  | {
      readonly kind: 'unsent_sibling'
      readonly op: FrontierOperation
      readonly basis: SiblingBasis
      /** What a form, spec or schema offers there. */
      readonly params: ParamKnowledge
    }
  /** A path only `GET` was sent to, whose `GET` is no open operation (settled, or unnamed and `404` to every persona or failed). */
  | {
      readonly kind: 'get_only_path'
      readonly op: FrontierOperation
      /** Each distinct status `GET` drew there. */
      readonly statuses: readonly number[]
      readonly wireAnomalies: readonly OpenWireAnomaly[]
    }
  /** An operation no other row names whose unretired anomalies are still open work (`RouteLedgerSettlement.openOn`). */
  | {
      readonly kind: 'wire_anomaly'
      readonly op: FrontierOperation
      readonly wireAnomalies: readonly OpenWireAnomaly[]
    }
  /** A root field the repo's GraphQL schema declares and no answered request has shown the path of. */
  | ({ readonly kind: 'unplaced_graphql' } & UnplacedGraphqlRow)

type OperationItem = Extract<FrontierItem, { readonly kind: 'operation' }>
type SiblingItem = Extract<FrontierItem, { readonly kind: 'unsent_sibling' }>

/** The operation of an open row, and its spelling read back into parts (`null`: its path spells none). */
export function openOperationOf(
  row: OpenOperationRow,
): { readonly op: FrontierOperation; readonly at: SurfaceOperation } | null {
  const at = surfaceOperationOf(row.method, row.pathTemplate, 'source')
  if (at === null) return null
  const { origin, wireObservedServedIdParams } = row
  return { op: { origin, route: at.key, wireObservedServedIdParams }, at }
}

/** The pairs `op` is the write or the read of. */
export function tracedSinksOn(
  op: FrontierOperation,
  tracedSinks: readonly TracedSink[],
): readonly TracedSink[] {
  const name = operationNameOf(op)
  return tracedSinks.filter(
    ({ write, sink }) => operationNameOf(write) === name || operationNameOf(sink) === name,
  )
}

/** Whether a marker crossed personas on the operation of `row`, as its write or its read. */
export function isTracedRow(row: OpenOperationRow, tracedSinks: readonly TracedSink[]): boolean {
  const named = openOperationOf(row)
  return named !== null && tracedSinksOn(named.op, tracedSinks).length > 0
}

/**
 * The get-only paths that are still work. An operation that source or a spec names, or whose answer shows a route, is on the
 * open list while it owes a verdict, so off that list its `GET` is settled: a path without an id then holds nothing more to
 * ask. An object path stays, for its object may take a write nobody sent.
 */
export function getOnlyWorkOf(
  rows: readonly GetOnlyPathRow[],
  open: readonly OpenOperationRow[],
  operations: readonly SurfaceOperationRecord[],
): readonly GetOnlyPathRow[] {
  const owed = new Set(
    open.flatMap(row => {
      const named = openOperationOf(row)
      return named?.at.method === 'GET' ? [placeOf(named.op)] : []
    }),
  )
  const settled = new Set(
    operations.flatMap(({ identity: { origin, operation }, sources, answers }) => {
      const place = `${origin} ${operation.template}`
      const isListable = sources.length > 0 || answers.some(showsRoute)
      return operation.method === 'GET' && isListable && !owed.has(place) ? [place] : []
    }),
  )
  return rows.filter(
    ({ origin, path }) => path.split('/').includes(':id') || !settled.has(`${origin} ${path}`),
  )
}

/**
 * The run's one work list over one read of the surface: the open operations, the ones an `Allow` header or a `<form>`
 * declared that nothing else named, the declared GraphQL root fields no path is known to serve, the paths only
 * `GET` was sent to while no other row names the path's `GET` or a write there, and the operations left that only an
 * unretired wire anomaly keeps open.
 */
export function frontierItemsOf(f: {
  readonly open: readonly OpenOperationRow[]
  /** `getOnlyWorkOf`. */
  readonly getOnlyPaths: readonly GetOnlyPathRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly unsentForms: readonly UnsentFormRow[]
  /** `RouteLedgerSettlement.openOn`. */
  readonly wireAnomalies: readonly OpenWireAnomaly[]
  /** `unplacedGraphqlRowsOf`, in its order. */
  readonly unplacedGraphql: readonly UnplacedGraphqlRow[]
  readonly sibling2xxOf: Sibling2xxReader
  /** The run's marker landings (`tracedSinksOf`). */
  readonly tracedSinks: readonly TracedSink[]
  /** What is declared on an operation nothing else named. */
  readonly paramsOf: (op: FrontierOperation) => ParamKnowledge
  /** Every persona id of the run. */
  readonly personas: readonly string[]
  /** A persona's host-declared rank; `null` (none declared) orders no pair. */
  readonly rankOf: (persona: string) => number | null
}): FrontierItem[] {
  const isOutranked = ({ prober, attestedOwner }: ProberOwnerPair): boolean => {
    const [low, high] = [f.rankOf(prober), f.rankOf(attestedOwner)]
    return low !== null && high !== null && low < high
  }
  const formOf = new Map(
    f.unsentForms.map(({ origin, op, exchangeId }) => [`${origin} ${op}`, exchangeId]),
  )
  const anomaliesAt = Map.groupBy(f.wireAnomalies, a => `${a.origin} ${a.route}`)
  const anomaliesOn = ({ origin, route }: FrontierOperation): readonly OpenWireAnomaly[] =>
    anomaliesAt.get(`${origin} ${route}`) ?? []
  const getOnlyPlaces = new Set(f.getOnlyPaths.map(({ origin, path }) => `${origin} ${path}`))
  const operations = f.open.flatMap((row): OperationItem[] => {
    const named = openOperationOf(row)
    if (named === null) return []
    const { op, at } = named
    const sibling2xxPersonas = f.sibling2xxOf({ origin: op.origin, operation: at })
    const answered = new Set(Object.keys(row.answeringPersonas).map(canonicalPersonaId))
    const untestedPersonas = f.personas.filter(p => !answered.has(canonicalPersonaId(p)))
    const isGetOnly = at.method === 'GET' && getOnlyPlaces.has(placeOf(op))
    const crossRankServed = row.servedOwners
      .flatMap(({ prober, owner }) =>
        owner.kind === 'attested' ? [{ prober, attestedOwner: owner.persona }] : [],
      )
      .filter(isOutranked)
    const tracedSinks = tracedSinksOn(op, f.tracedSinks)
    const facts = {
      ...{ sibling2xxPersonas, untestedPersonas, isGetOnly },
      ...{ crossRankServed, tracedSinks, wireAnomalies: anomaliesOn(op) },
      unsentFormExchangeId: formOf.get(`${op.origin} ${op.route}`) ?? null,
    }
    return [{ kind: 'operation', op, row, ...facts }]
  })
  // An `Allow` header declares a method on the bare path, which an open variant of that path already names.
  const listed = new Set(
    f.open.flatMap(({ origin, method, pathTemplate }) => {
      const route = parseCanonicalOperationKey(`${method} ${pathTemplate}`)
      return route === null ? [] : [operationNameOf(bareOperation(origin, route))]
    }),
  )
  /** The row of an operation no earlier row names (a header and a form may both declare one). */
  const siblingOf = (op: FrontierOperation, basis: SiblingBasis): SiblingItem[] => {
    const name = operationNameOf(op)
    if (listed.has(name)) return []
    listed.add(name)
    return [{ kind: 'unsent_sibling', op, basis, params: f.paramsOf(op) }]
  }
  const siblings = [
    ...f.unsentAllowed.flatMap(({ origin, path, methods, exchangeId }) =>
      methods.flatMap(method => {
        const route = parseCanonicalOperationKey(`${method} ${path}`)
        return route === null
          ? []
          : siblingOf(bareOperation(origin, route), { kind: 'allow_header', exchangeId })
      }),
    ),
    ...f.unsentForms.flatMap(({ origin, op, exchangeId }) =>
      siblingOf(bareOperation(origin, op), { kind: 'html_form_action', exchangeId }),
    ),
  ]
  // A write some row already names on the path stands for it: that row says more than the `GET` alone does.
  const writePlaces = new Set(
    [...operations, ...siblings].flatMap(({ op }) => (isWriteOn(op) ? [placeOf(op)] : [])),
  )
  const getOnly = f.getOnlyPaths.flatMap(({ origin, path, statuses }): FrontierItem[] => {
    const route = parseCanonicalOperationKey(`GET ${path}`)
    if (route === null) return []
    const op = bareOperation(origin, route)
    if (listed.has(operationNameOf(op)) || writePlaces.has(placeOf(op))) return []
    return [{ kind: 'get_only_path', op, statuses, wireAnomalies: anomaliesOn(op) }]
  })
  const shown = new Set(
    [...operations, ...getOnly].flatMap(i => ('op' in i ? [`${i.op.origin} ${i.op.route}`] : [])),
  )
  const anomalous = [...anomaliesAt].flatMap(([at, wireAnomalies]): FrontierItem[] => {
    const { origin, route } = wireAnomalies[0]!
    return shown.has(at)
      ? []
      : [{ kind: 'wire_anomaly', op: bareOperation(origin, route), wireAnomalies }]
  })
  return [
    ...operations,
    ...siblings,
    ...f.unplacedGraphql.map(row => ({ kind: 'unplaced_graphql', ...row }) as const),
    ...getOnly,
    ...anomalous,
  ]
}

/** The claim that takes a row. */
export function claimOf(item: FrontierItem): BoardClaimTarget {
  switch (item.kind) {
    case 'operation':
    case 'unsent_sibling':
    case 'get_only_path':
    case 'wire_anomaly':
      return { kind: 'operation', ...item.op }
    case 'unplaced_graphql': {
      const { kind, opType, field, declaringFile, line } = item
      return { kind, opType, field, declaringFile, line }
    }
    default:
      return assertNever(item, 'FrontierItem')
  }
}

/** An operation no request showed a served-id parameter on. */
const bareOperation = (
  origin: CanonicalOrigin,
  route: CanonicalOperationKey,
): FrontierOperation => ({ origin, route, wireObservedServedIdParams: [] })

const isWriteOn = ({ route }: Pick<FrontierOperation, 'route'>): boolean =>
  isStateChangingMethod(operationPartsOf(route).method)

/** The path an operation is on, its method and variant left out. */
const placeOf = ({ origin, route }: Pick<FrontierOperation, 'origin' | 'route'>): string =>
  `${origin} ${operationPartsOf(route).template}`

/** Whether `status` is a GraphQL `2xx` that served `persona` nothing. */
const isGraphqlRefusal = (row: OpenOperationRow, persona: string, status: number): boolean =>
  is2xx(status) && row.graphqlRefusedPersonas?.includes(persona) === true

/** `ada:200/403,bob:200(graphql_errors)`: the statuses each of `personas` drew. */
const answeredOf = (row: OpenOperationRow, personas: readonly string[]): string =>
  personas
    .map(persona => {
      const drawn = (row.answeringPersonas[persona] ?? []).map(
        status => `${status}${isGraphqlRefusal(row, persona, status) ? '(graphql_errors)' : ''}`,
      )
      return `${persona}:${drawn.join('/')}`
    })
    .join(',') || 'none'

/** Each persona that drew only `4xx` / `5xx` there, or GraphQL errors in a `2xx`. */
const refusedPersonasOf = (row: OpenOperationRow): string[] =>
  Object.entries(row.answeringPersonas).flatMap(([persona, statuses]) =>
    statuses.every(s => s >= 400 || isGraphqlRefusal(row, persona, s)) ? [persona] : [],
  )

const pairsOf = (pairs: OpenOperationRow['proberOwnerPairs']): string =>
  pairs.map(({ prober, attestedOwner }) => `(${prober},${attestedOwner})`).join(',')

/** `(bob,ada),(cy,?)`: `?` is an owner the host does not attest. */
const servedOwnersText = (served: OpenOperationRow['servedOwners']): string =>
  served
    .map(({ prober, owner }) => `(${prober},${owner.kind === 'attested' ? owner.persona : '?'})`)
    .join(',')

/** `PATCH /api/me(ada)->GET /team(bob)`; another origin than the row's own is spelled out. */
const tracedText = ({ op, tracedSinks }: OperationItem): string => {
  const shown = (o: SightedOperation): string =>
    `${o.origin === op.origin ? withServedIdParams(o.route, o.wireObservedServedIdParams) : operationNameOf(o)}(${o.persona})`
  return tracedSinks.map(({ write, sink }) => `${shown(write)}->${shown(sink)}`).join(',')
}

function declarerOf(basis: SiblingBasis): string {
  switch (basis.kind) {
    case 'allow_header':
      return `Allow:${basis.exchangeId}`
    case 'html_form_action':
      return `form:${basis.exchangeId}`
    default:
      return assertNever(basis, 'SiblingBasis')
  }
}

/** `wireAnomalies=foreign_canary(x1),principal_split(x1,x2)`: each kind and the exchanges that show it (none: no cell). */
const anomalyCells = (anomalies: readonly OpenWireAnomaly[]): string[] =>
  anomalies.length === 0
    ? []
    : [`wireAnomalies=${anomalies.map(a => `${a.kind}(${a.exchangeIds.join(',')})`).join(',')}`]

/** No state-changing method was sent to the row's path. */
const NO_WRITE_SENT = 'stateChangingSent=none'

/** `params=undeclared`, or a cell per list that names a declared parameter (none: every declared one was tested). */
function paramCells(params: ParamKnowledge): string[] {
  switch (params.kind) {
    case 'undeclared':
      return ['params=undeclared']
    case 'declared': {
      const { unsent, exploredOnly } = params
      const { names, unreadRequests } = unsent
      return [
        ...(names.length > 0 ? [`unsentParams=${groupUnsentParamNames(names).join(',')}`] : []),
        ...(names.length > 0 && unreadRequests > 0 ? [`unreadRequests=${unreadRequests}`] : []),
        // Served with, but no verdict tested what the operation does with them.
        ...(exploredOnly.length > 0
          ? [`explored_only=${groupUnsentParamNames(exploredOnly).join(',')}`]
          : []),
      ]
    }
    default:
      return assertNever(params, 'ParamKnowledge')
  }
}

/** One row as tab-separated cells: `OP` or `GQL`, the name `claim` takes, whose it is, then its raw facts. */
export function renderFrontierItem(item: FrontierItem, state: 'open' | 'held_by_you'): string {
  const name = claimNameOf(claimOf(item))
  switch (item.kind) {
    case 'operation': {
      const { answeringPersonas, personaCoverage, redirectLocations } = item.row
      const { proveAttempts, proberOwnerPairs, servedOwners, outstandingProofFamilies } = item.row
      const refused = refusedPersonasOf(item.row)
      const facts = [
        `answered=${answeredOf(item.row, Object.keys(answeringPersonas))}`,
        ...(item.unsentFormExchangeId === null
          ? []
          : [
              `declared_by=${declarerOf({ kind: 'html_form_action', exchangeId: item.unsentFormExchangeId })}`,
            ]),
        // Whom it refused, and who has not been tried: one persona's refusal is no answer for another.
        ...(refused.length > 0 ? [`refusedPersonas=${answeredOf(item.row, refused)}`] : []),
        ...(item.untestedPersonas.length > 0
          ? [`untestedPersonas=${item.untestedPersonas.join(',')}`]
          : []),
        `coverage=${personaCoverage}`,
        `proveAttempts=${proveAttempts}`,
        // Whose object the host recorded in each prober's rounds and answers; a round's does not say the probe reached it.
        ...(proberOwnerPairs.length > 0 ? [`proberOwnerPairs=${pairsOf(proberOwnerPairs)}`] : []),
        // Whose object each unjudged persona was served, once the host attests any owner there.
        ...(servedOwners.some(s => s.owner.kind === 'attested')
          ? [`servedOwners=${servedOwnersText(servedOwners)}`]
          : []),
        ...(item.crossRankServed.length > 0
          ? [`crossRankServed=${pairsOf(item.crossRankServed)}`]
          : []),
        // Whose stored marker whose later read showed: raw landings, whatever the page made of the bytes.
        ...(item.tracedSinks.length > 0 ? [`tracedSinks=${tracedText(item)}`] : []),
        ...anomalyCells(item.wireAnomalies),
        `outstanding=${outstandingProofFamilies.join(',')}`,
        ...(redirectLocations.length > 0 ? [`redirectsTo=${redirectLocations.join(',')}`] : []),
        // Who already got a `2xx` on this path: a persona to send this operation as.
        ...(item.sibling2xxPersonas.length > 0
          ? [`sibling2xxPersonas=${item.sibling2xxPersonas.join(',')}`]
          : []),
        ...(item.isGetOnly ? [NO_WRITE_SENT] : []),
        ...paramCells(item.row.params),
      ]
      return ['OP', name, state, ...facts].join('\t')
    }
    case 'unsent_sibling':
      return [
        ...['OP', name, state, 'answered=none', `declared_by=${declarerOf(item.basis)}`],
        ...paramCells(item.params),
      ].join('\t')
    case 'get_only_path':
      return [
        ...['OP', name, state, `getStatuses=${item.statuses.join('/')}`, NO_WRITE_SENT],
        ...anomalyCells(item.wireAnomalies),
      ].join('\t')
    case 'wire_anomaly':
      return ['OP', name, state, ...anomalyCells(item.wireAnomalies)].join('\t')
    case 'unplaced_graphql':
      return ['GQL', name, state, ...unplacedGraphqlCells(item)].join('\t')
    default:
      return assertNever(item, 'FrontierItem')
  }
}

type ClaimTarget =
  | { readonly kind: 'found'; readonly item: FrontierItem }
  | { readonly kind: 'refused'; readonly reason: string }

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

const ambiguous = (text: string, names: readonly string[]) =>
  refused(`${text} names several rows, name one: ${names.join('; ')}`)

/**
 * The row `text` names: `METHOD /path[?variant][ @origin]`, or a GraphQL root field (`mutation updateItem`, its file added
 * where several schemas declare it). A bare path also names its one open variant; a spelled variant (a declared branch, or a
 * served-id `?name=:id`) never names another one.
 */
export function frontierItemNamed(items: readonly FrontierItem[], text: string): ClaimTarget {
  // Read first: a GraphQL name has no leading `/`, so it spells no operation.
  const fields = unplacedGraphqlNamed(
    items.filter(item => item.kind === 'unplaced_graphql'),
    text,
  )
  const [field, ...otherFields] = fields
  if (otherFields.length > 0) return ambiguous(text, fields.map(unplacedGraphqlNameOf))
  if (field !== undefined) return { kind: 'found', item: field }
  const cut = text.lastIndexOf(' @')
  const [spelled, origin] =
    cut < 0 ? [text, null] : [text.slice(0, cut), text.slice(cut + 2).trim()]
  const { method, path } = splitLeadOperationKey(spelled)
  const at = surfaceOperationOf(method, path, 'source')
  if (at === null)
    return refused(
      `'${text}' is no row of kovo-board open: name one lead number, a 'METHOD /path', or an '<opType> <field>' of a ` +
        "GQL row (kovo-board open | rg '^GQL')",
    )
  const { key: route, dispatch } = at
  // `namesDispatch` alone reads a declarable query here: the rows are ledger rows, which leave undeclared pairs out.
  const onPath = parseCanonicalOperationKey(route) ?? route
  const params = spelledServedIdParamsOf(path)
  const operations = items.flatMap(item => {
    if (item.kind === 'unplaced_graphql') return []
    if (origin !== null && item.op.origin !== origin) return []
    const hasParams = isSameParams(params, item.op.wireObservedServedIdParams)
    return hasParams || params.length === 0 ? [{ item, op: item.op, hasParams }] : []
  })
  const onRoute = operations.filter(o => o.op.route === route)
  const exact = onRoute.filter(o => o.hasParams)
  const onMatchingRoute = operations.filter(
    ({ op }) =>
      namesDispatch(at, operationPartsOf(op.route).dispatch) &&
      operationMatchesLeadRoute({ origin, route: onPath }, { ...op, operationKey: op.route }),
  )
  // A page script's undeclared filters: the variant it holds the pairs of comes before the bare script.
  const onVariant =
    dispatch === ''
      ? []
      : onMatchingRoute.filter(({ op }) => operationPartsOf(op.route).dispatch !== '')
  const named = [exact, onRoute, onVariant, onMatchingRoute].find(rows => rows.length > 0) ?? []
  const [only, ...others] = named
  if (only === undefined)
    return refused(
      `${text} is no row of kovo-board open: every proof family of it is settled, or nothing has named it yet ` +
        '(register a route you read in source with kovo-board route)',
    )
  if (others.length > 0)
    return ambiguous(
      text,
      named.map(o => operationNameOf(o.op)),
    )
  return { kind: 'found', item: only.item }
}
