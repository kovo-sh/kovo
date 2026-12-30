/**
 * The run's open work as `kovo-board open` prints it and `kovo-board claim` takes it: one typed list of raw host facts
 * (Harness Law 3), the same rows `route-coverage.json` spells as `open_operations`, `unsent_allowed_methods`,
 * `source_dirs`, `unplaced_graphql_operations` and the object paths of `get_only_paths`, plus the unsent operations a
 * page's `<form>` declared, which only this list names.
 * The order reads only what the wire answered and what was sent ({@link frontierItemsOf}), never a route's
 * words. Nothing is clipped, assigned or gated, and a directory row carries counts only: no row and no agent ever says a
 * directory is done.
 *
 * Who holds a row lives in the board's one lease table (`BoardLeadLifecycle`), never here. An operation claim always
 * names its origin and its parsed route, so a claim on no operation cannot be built.
 */
import { namesDispatch } from '../../core/coverage/operation-identity.ts'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
  type PathReading,
  type SurfaceOperation,
} from '../../core/url/lead-operation-key.ts'
import { outcomeFromHttpStatus } from '../../protocol/wire-error.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import { groupUnsentParamNames, type UnsentParams } from './param-frontier.ts'
import { assertNever } from './seam-contracts.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  takeTurns,
  type GetOnlyPathRow,
  type Sibling2xxReader,
  type UnsentAllowedRow,
  type UnsentFormRow,
  type UnsentMutatingRow,
} from './method-sibling-frontier.ts'
import { isSameParams, spelledServedIdParamsOf, withServedIdParams } from './served-id-params.ts'
import { canonicalLeaseArea, operationMatchesLeadRoute, type LeadAnchor } from './swarm-board.ts'
import {
  unplacedGraphqlCells,
  unplacedGraphqlNamed,
  unplacedGraphqlNameOf,
  type UnplacedGraphqlRow,
} from './unplaced-graphql-frontier.ts'
import { is2xx, type OpenOperationRow, type ProberOwnerPair } from './unproved-operations.ts'

/** One exact operation on the origin that serves it. */
export interface FrontierOperation {
  readonly origin: CanonicalOrigin
  /** As the surface ledger keys it: a declared `?command=approve` or `?source_id` variant is its own operation. */
  readonly route: CanonicalOperationKey
  /** `OpenOperationRow.wireObservedServedIdParams`: each distinct set on one route is a row and a lease of its own. */
  readonly wireObservedServedIdParams: readonly string[]
}

/** One exchange as the ledger sighted it: the operation it reached and the persona that sent it. */
interface SightedOperation extends FrontierOperation {
  readonly persona: string
}

/** A marker one persona's accepted write stored and a later read of another persona showed (`tracedSinksOf`). */
export interface TracedSink {
  readonly write: SightedOperation
  readonly sink: SightedOperation
}

/** One indexed source directory: raw counts over the files directly inside it. */
export interface SourceDirRow {
  /** Repo-relative, spelled as `dirOf` spells it (`src/api/`; `./`: the repo root). */
  readonly dir: string
  /** Indexed files a successful shell command of some session named by path. */
  readonly readFiles: number
  readonly indexedFiles: number
  /** Indexed files a verified `file:line` anchor names. */
  readonly anchoredFiles: number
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
      /** The `GET` of an object path (a parameter in it) no state-changing method was sent to. */
      readonly isGetOnlyObject: boolean
      /** The served owners there whose declared rank is above the persona's that was served (`rankOf`). */
      readonly crossRankServed: readonly ProberOwnerPair[]
      /** The traced pairs this operation is the write or the read of. */
      readonly tracedSinks: readonly TracedSink[]
    }
  /** An operation the server's own answer declared, which nothing else named and no request used. */
  | {
      readonly kind: 'unsent_sibling'
      readonly op: FrontierOperation
      readonly basis: SiblingBasis
      /** What the page's form offers there. */
      readonly unsentParams: UnsentParams
    }
  /** An object path only `GET` was sent to, whose `GET` is no open operation (settled, or unnamed and `404` to every persona or failed). */
  | {
      readonly kind: 'get_only_path'
      readonly op: FrontierOperation
      /** Each distinct status `GET` drew there. */
      readonly statuses: readonly number[]
    }
  /** A root field the repo's GraphQL schema declares and no answered request has shown the path of. */
  | ({ readonly kind: 'unplaced_graphql' } & UnplacedGraphqlRow)
  | ({ readonly kind: 'source_dir' } & SourceDirRow)

/** What one lease of the frontier holds. */
export type FrontierClaim =
  | ({ readonly kind: 'operation' } & FrontierOperation)
  | ({ readonly kind: 'unplaced_graphql' } & Pick<
      DeclaredGraphqlRow,
      'opType' | 'field' | 'declaringFile' | 'line'
    >)
  | { readonly kind: 'source_dir'; readonly dir: string }

type OperationItem = Extract<FrontierItem, { readonly kind: 'operation' }>
type SiblingItem = Extract<FrontierItem, { readonly kind: 'unsent_sibling' }>

/**
 * Where an open operation that was served or is a read stands on the wire, in list order. `unsent_*`: nobody was served and
 * no telling redirect came back (`PersonaCoverage`), whether no request reached it or every answer was a refusal or a
 * signed-out bounce (one persona's refusal says nothing about the others).
 */
const SERVED_LANE_STATES = [
  /** A persona was served an object the host attests a higher-ranked one's, and no round as it settled that. */
  'cross_rank_owner_unproved',
  /** It stored or showed a marker that crossed from one persona to another, and its input is not settled. */
  'traced_sink_unproved',
  /** Several personas were served; `cross_universe_*`: no two in one state, so worth one replay and no evidence yet. */
  'cross_persona_write_unproved',
  'cross_universe_write_unproved',
  'cross_persona_read_unproved',
  'cross_universe_read_unproved',
  /** Sent, never served, and answered `400` / `422`: the target refused the request's input. */
  'refused_write_400_422',
  'single_persona_write_unproved',
  'redirected_write_unproved',
  'single_persona_read_unproved',
  'redirected_read_unproved',
  'unsent_read',
] as const

/** The lane of its own: writes that served nobody, those on a path another operation served first. */
const UNSENT_WRITE_LANE_STATES = ['unsent_write_beside_2xx', 'unsent_write'] as const

/** Read off the two lanes, so a state no lane lists cannot be named. */
type WireState = (typeof SERVED_LANE_STATES)[number] | (typeof UNSENT_WRITE_LANE_STATES)[number]

/** Distinct personas answered `2xx` there, whatever state drew each answer: it orders rows, never a proof. */
const servedPersonaCountOf = ({ answeringPersonas }: OpenOperationRow): number =>
  new Set(
    Object.entries(answeringPersonas)
      .filter(([, statuses]) => statuses.some(is2xx))
      .map(([persona]) => canonicalPersonaId(persona)),
  ).size

const hasInputRefusal = ({ answeringPersonas }: OpenOperationRow): boolean =>
  Object.values(answeringPersonas).some(drawn =>
    drawn.some(status => outcomeFromHttpStatus(status) === 'invalid'),
  )

/** Whether a traced marker's input is still owed there: an access verdict answers nothing about it. */
const isTracedOpen = ({ row, tracedSinks }: Pick<OperationItem, 'row' | 'tracedSinks'>): boolean =>
  tracedSinks.length > 0 && row.outstandingProofFamilies.includes('input_execution')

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
  const name = nameOf(op)
  return tracedSinks.filter(({ write, sink }) => nameOf(write) === name || nameOf(sink) === name)
}

export function wireStateOf({
  row,
  sibling2xxPersonas,
  crossRankServed,
  tracedSinks,
}: OperationItem): WireState {
  if (crossRankServed.length > 0) return 'cross_rank_owner_unproved'
  if (isTracedOpen({ row, tracedSinks })) return 'traced_sink_unproved'
  const isWrite = isStateChangingMethod(row.method)
  switch (row.personaCoverage) {
    case 'cross_persona_2xx':
      return isWrite ? 'cross_persona_write_unproved' : 'cross_persona_read_unproved'
    case 'single_persona_2xx':
      if (servedPersonaCountOf(row) > 1)
        return isWrite ? 'cross_universe_write_unproved' : 'cross_universe_read_unproved'
      return isWrite ? 'single_persona_write_unproved' : 'single_persona_read_unproved'
    case 'redirect_only':
      return isWrite ? 'redirected_write_unproved' : 'redirected_read_unproved'
    case 'unserved':
      if (!isWrite) return 'unsent_read'
      if (hasInputRefusal(row)) return 'refused_write_400_422'
      return sibling2xxPersonas.length > 0 ? 'unsent_write_beside_2xx' : 'unsent_write'
    default:
      return assertNever(row.personaCoverage, 'PersonaCoverage')
  }
}

/** Whether two or more personas were answered `2xx` there, in one state universe or across several. */
const isServedAcross = (item: OperationItem): boolean => servedPersonaCountOf(item.row) > 1

/**
 * The run's one work list over one read of the surface (`dirs` is `null` while the run has no ready code graph). Five
 * lanes take turns, so none waits behind the length of another: the operations that were served or are reads, the writes
 * that served nobody, the declared GraphQL root fields no path is known to serve (mutations first), the directories no
 * session read a file of, and the object paths only `GET` was sent to while no row names a write there. Directories some
 * file of which was read follow.
 *
 * The first lane goes by wire state: operations that served a persona a higher-ranked owner's object; the write and the read
 * of a marker that crossed personas; writes served `2xx` across personas, then such reads, those of one state universe first
 * in each; writes whose input was refused (`400` / `422`); writes served to a single
 * persona, then ones answered only by a redirect, then reads served to a single persona, then ones answered only by a
 * redirect; reads that served nobody. The write lane starts with the writes on a path another operation served, then the
 * other ones, and ends with those an `Allow` header or a `<form>` declared. No access refusal and no prove attempt that
 * left a family open moves a row down. Unsent writes keep the order of `unsentMutating`, the rest theirs.
 */
export function frontierItemsOf(f: {
  readonly open: readonly OpenOperationRow[]
  readonly unsentMutating: readonly UnsentMutatingRow[]
  readonly getOnlyPaths: readonly GetOnlyPathRow[]
  readonly unsentAllowed: readonly UnsentAllowedRow[]
  readonly unsentForms: readonly UnsentFormRow[]
  /** `unplacedGraphqlRowsOf`, in its order. */
  readonly unplacedGraphql: readonly UnplacedGraphqlRow[]
  readonly dirs: readonly SourceDirRow[] | null
  readonly sibling2xxOf: Sibling2xxReader
  /** The run's cross-actor marker landings (`tracedSinksOf`). */
  readonly tracedSinks: readonly TracedSink[]
  /** What a form declares on an operation nothing else named. */
  readonly unsentParamsOf: (op: FrontierOperation) => UnsentParams
  /** Every persona id of the run. */
  readonly personas: readonly string[]
  /** A persona's host-declared rank; `null` (none declared) orders no pair. */
  readonly rankOf: (persona: string) => number | null
}): FrontierItem[] {
  const isOutranked = ({ prober, attestedOwner }: ProberOwnerPair): boolean => {
    const [low, high] = [f.rankOf(prober), f.rankOf(attestedOwner)]
    return low !== null && high !== null && low < high
  }
  const unsentTurns = new Map(f.unsentMutating.map((w, turn) => [`${w.op} @${w.origin}`, turn]))
  const turnOf = ({ op }: OperationItem): number => unsentTurns.get(nameOf(op)) ?? 0
  const getOnlyObjects = f.getOnlyPaths.filter(({ path }) => path.split('/').includes(':id'))
  const getOnlyPlaces = new Set(getOnlyObjects.map(({ origin, path }) => `${origin} ${path}`))
  const operations = f.open.flatMap((row): OperationItem[] => {
    const named = openOperationOf(row)
    if (named === null) return []
    const { op, at } = named
    const sibling2xxPersonas = f.sibling2xxOf({ origin: op.origin, operation: at })
    const answered = new Set(Object.keys(row.answeringPersonas).map(canonicalPersonaId))
    const untestedPersonas = f.personas.filter(p => !answered.has(canonicalPersonaId(p)))
    const isGetOnlyObject = at.method === 'GET' && getOnlyPlaces.has(placeOf(op))
    const crossRankServed = row.servedOwners
      .flatMap(({ prober, owner }) =>
        owner.kind === 'attested' ? [{ prober, attestedOwner: owner.persona }] : [],
      )
      .filter(isOutranked)
    const tracedSinks = tracedSinksOn(op, f.tracedSinks)
    const facts = {
      ...{ sibling2xxPersonas, untestedPersonas, isGetOnlyObject },
      ...{ crossRankServed, tracedSinks },
    }
    return [{ kind: 'operation', op, row, ...facts }]
  })
  // An `Allow` header declares a method on the bare path, which an open variant of that path already names.
  const listed = new Set(
    f.open.flatMap(({ origin, method, pathTemplate }) => {
      const route = parseCanonicalOperationKey(`${method} ${pathTemplate}`)
      return route === null ? [] : [nameOf(bareOperation(origin, route))]
    }),
  )
  /** The row of an operation no earlier row names (a header and a form may both declare one). */
  const siblingOf = (op: FrontierOperation, basis: SiblingBasis): SiblingItem[] => {
    const name = nameOf(op)
    if (listed.has(name)) return []
    listed.add(name)
    return [{ kind: 'unsent_sibling', op, basis, unsentParams: f.unsentParamsOf(op) }]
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
  const isUnwritten = (item: OperationItem): boolean =>
    item.isGetOnlyObject &&
    !writePlaces.has(placeOf(item.op)) &&
    !isServedAcross(item) &&
    item.crossRankServed.length === 0 &&
    !isTracedOpen(item)
  const byState = Map.groupBy(
    operations.filter(o => !isUnwritten(o)),
    wireStateOf,
  )
  const operationsIn = (states: readonly WireState[]): OperationItem[] =>
    states.flatMap(state => (byState.get(state) ?? []).toSorted((a, b) => turnOf(a) - turnOf(b)))
  const servedLane: FrontierItem[] = [
    ...operationsIn(SERVED_LANE_STATES),
    ...siblings.filter(({ op }) => !isWriteOn(op)),
  ]
  const unsentWriteLane: FrontierItem[] = [
    ...operationsIn(UNSENT_WRITE_LANE_STATES),
    ...siblings.filter(({ op }) => isWriteOn(op)),
  ]
  const getOnlyLane: FrontierItem[] = [
    ...operations.filter(isUnwritten),
    ...getOnlyObjects.flatMap(({ origin, path, statuses }): FrontierItem[] => {
      const route = parseCanonicalOperationKey(`GET ${path}`)
      if (route === null) return []
      const op = bareOperation(origin, route)
      if (listed.has(nameOf(op)) || writePlaces.has(placeOf(op))) return []
      return [{ kind: 'get_only_path', op, statuses }]
    }),
  ]
  const graphqlLane = f.unplacedGraphql.map(row => ({ kind: 'unplaced_graphql', ...row }) as const)
  const dirs = (f.dirs ?? []).map(row => ({ kind: 'source_dir', ...row }) as const)
  const unreadDirs = dirs.filter(d => d.readFiles === 0)
  return [
    ...takeTurns<FrontierItem>([servedLane, unsentWriteLane, graphqlLane, unreadDirs, getOnlyLane]),
    ...dirs.filter(d => d.readFiles > 0),
  ]
}

/** The claim that takes a row. */
export function claimOf(item: FrontierItem): FrontierClaim {
  switch (item.kind) {
    case 'operation':
    case 'unsent_sibling':
    case 'get_only_path':
      return { kind: 'operation', ...item.op }
    case 'unplaced_graphql': {
      const { kind, opType, field, declaringFile, line } = item
      return { kind, opType, field, declaringFile, line }
    }
    case 'source_dir':
      return { kind: 'source_dir', dir: item.dir }
    default:
      return assertNever(item, 'FrontierItem')
  }
}

/** An operation no request showed a served-id parameter on. */
const bareOperation = (
  origin: CanonicalOrigin,
  route: CanonicalOperationKey,
): FrontierOperation => ({ origin, route, wireObservedServedIdParams: [] })

const nameOf = ({ origin, route, wireObservedServedIdParams }: FrontierOperation): string =>
  `${withServedIdParams(route, wireObservedServedIdParams)} @${origin}`

const isWriteOn = ({ route }: Pick<FrontierOperation, 'route'>): boolean =>
  isStateChangingMethod(operationPartsOf(route).method)

/** The path an operation is on, its method and variant left out. */
const placeOf = ({ origin, route }: Pick<FrontierOperation, 'origin' | 'route'>): string =>
  `${origin} ${operationPartsOf(route).template}`

/** A claim's name, as its row prints it and `kovo-board claim` takes it back; unique per row, so it keys the lease. */
export function claimNameOf(c: FrontierClaim): string {
  switch (c.kind) {
    case 'operation':
      return nameOf(c)
    case 'unplaced_graphql':
      return unplacedGraphqlNameOf(c)
    case 'source_dir':
      return c.dir
    default:
      return assertNever(c, 'FrontierClaim')
  }
}

/**
 * Whether a lead is on this very operation, keyed as its row is (never by wildcard: `/orders/:id` and `/orders/export` are
 * two operations). `routePath` is read first: `route` folds its ids. A posted path may be a route's words or a
 * request's values (`/orders/42`), so either reading may name the row. A bare path names each variant on it; a spelled
 * variant names only itself (`namesDispatch`).
 */
export function leadNamesOperation(
  lead: Pick<LeadAnchor, 'origin' | 'route'> & { readonly routePath: string | null },
  { origin, route }: Pick<FrontierOperation, 'origin' | 'route'>,
): boolean {
  if (lead.route === null || (lead.origin !== null && lead.origin !== origin)) return false
  const { method, path } = splitLeadOperationKey(lead.route)
  const row = operationPartsOf(route)
  const isNamedAs = (reading: PathReading): boolean => {
    const named = surfaceOperationOf(method, lead.routePath ?? path, reading)
    return (
      named !== null &&
      named.method === row.method &&
      named.template === row.template &&
      namesDispatch(named, row.dispatch) &&
      (named.opId === '' || named.opId === row.opId)
    )
  }
  return isNamedAs('source') || isNamedAs('concrete')
}

const answeredOf = (answers: OpenOperationRow['answeringPersonas']): string =>
  Object.entries(answers)
    .map(([persona, statuses]) => `${persona}:${statuses.join('/')}`)
    .join(',') || 'none'

/** The answers of each persona that drew only `4xx` / `5xx` there. */
const refusalsOf = (
  answers: OpenOperationRow['answeringPersonas'],
): OpenOperationRow['answeringPersonas'] =>
  Object.fromEntries(
    Object.entries(answers).filter(([, statuses]) => statuses.every(status => status >= 400)),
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
    `${o.origin === op.origin ? withServedIdParams(o.route, o.wireObservedServedIdParams) : nameOf(o)}(${o.persona})`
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

/** No state-changing method was sent to the row's path. */
const NO_WRITE_SENT = 'stateChangingSent=none'

/** Each cell only where it names one: a row whose declared parameters were all tested reads as if none were declared. */
const unsentParamCells = ({ names, unreadRequests }: UnsentParams): string[] =>
  names.length === 0
    ? []
    : [
        `unsentParams=${groupUnsentParamNames(names).join(',')}`,
        ...(unreadRequests > 0 ? [`unreadRequests=${unreadRequests}`] : []),
      ]

/** One row as tab-separated cells: `OP`, `GQL` or `DIR`, the name `claim` takes, whose it is, then its raw facts. */
export function renderFrontierItem(item: FrontierItem, state: 'open' | 'held_by_you'): string {
  const name = claimNameOf(claimOf(item))
  switch (item.kind) {
    case 'operation': {
      const { answeringPersonas, personaCoverage, redirectLocations } = item.row
      const { proveAttempts, proberOwnerPairs, servedOwners, outstandingProofFamilies } = item.row
      const { exploredOnlyParams } = item.row
      const refusals = refusalsOf(answeringPersonas)
      const facts = [
        `answered=${answeredOf(answeringPersonas)}`,
        // Whom it refused, and who has not been tried: one persona's refusal is no answer for another.
        ...(Object.keys(refusals).length > 0
          ? [
              `refusedPersonas=${answeredOf(refusals)}`,
              `untestedPersonas=${item.untestedPersonas.join(',') || 'none'}`,
            ]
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
        `outstanding=${outstandingProofFamilies.join(',')}`,
        ...(redirectLocations.length > 0 ? [`redirectsTo=${redirectLocations.join(',')}`] : []),
        // Who already got a `2xx` on this path: a persona to send this operation as.
        ...(item.sibling2xxPersonas.length > 0
          ? [`sibling2xxPersonas=${item.sibling2xxPersonas.join(',')}`]
          : []),
        ...(item.isGetOnlyObject ? [NO_WRITE_SENT] : []),
        ...unsentParamCells(item.row.unsentParams),
        // Served with, but no verdict tested what the operation does with them.
        ...(exploredOnlyParams.length > 0
          ? [`explored_only=${groupUnsentParamNames(exploredOnlyParams).join(',')}`]
          : []),
      ]
      return ['OP', name, state, ...facts].join('\t')
    }
    case 'unsent_sibling':
      return [
        ...['OP', name, state, 'answered=none', `declared_by=${declarerOf(item.basis)}`],
        ...unsentParamCells(item.unsentParams),
      ].join('\t')
    case 'get_only_path':
      return ['OP', name, state, `getStatuses=${item.statuses.join('/')}`, NO_WRITE_SENT].join('\t')
    case 'unplaced_graphql':
      return ['GQL', name, state, ...unplacedGraphqlCells(item)].join('\t')
    case 'source_dir': {
      const { readFiles, indexedFiles, anchoredFiles } = item
      const facts = [`readFiles=${readFiles}/${indexedFiles}`, `anchoredFiles=${anchoredFiles}`]
      return ['DIR', name, state, ...facts].join('\t')
    }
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
 * The row `text` names: `METHOD /path[?variant][ @origin]`, a GraphQL root field (`mutation updateItem`, its file added
 * where several schemas declare it), or a directory (`/repos/` allowed before it). A bare path also
 * names its one open variant; a spelled variant (a declared branch, or a served-id `?name=:id`) never names another one.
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
  if (at === null) return dirNamed(items, text)
  const { key: route, dispatch } = at
  // `namesDispatch` alone reads a declarable query here: the rows are ledger rows, which leave undeclared pairs out.
  const onPath = parseCanonicalOperationKey(route) ?? route
  const params = spelledServedIdParamsOf(path)
  const operations = items.flatMap(item => {
    if (item.kind === 'source_dir' || item.kind === 'unplaced_graphql') return []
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
      named.map(o => nameOf(o.op)),
    )
  return { kind: 'found', item: only.item }
}

function dirNamed(items: readonly FrontierItem[], text: string): ClaimTarget {
  const relative = text.startsWith('/repos/') ? text.slice('/repos/'.length) : text
  const area = canonicalLeaseArea(relative)
  const isRoot = relative === '' || relative === '.' || relative === './'
  const dir = isRoot ? './' : area === null ? null : `${area}/`
  const item = items.find(i => i.kind === 'source_dir' && i.dir === dir)
  return item === undefined
    ? refused(
        `'${text}' is no row of kovo-board open: name one lead number, a 'METHOD /path', an '<opType> <field>' of a ` +
          "GQL row, or a <dir>/ it lists (kovo-board open | rg '^(GQL|DIR)')",
      )
    : { kind: 'found', item }
}
