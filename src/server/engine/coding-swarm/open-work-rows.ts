/**
 * The one projection of an open operation that `kovo-board open` and the Root's `[host facts]` lines both print: the open
 * row, and what the run drew on the other operations of its path. Raw host facts (Harness Law 3): a pair says whose object
 * one answer showed its sender, never that a write there would reach it.
 */
import type {
  ObservedMountFact,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  surfaceOperationOf,
  type CanonicalOperationKey,
  type SurfaceOperation,
} from '../../core/url/lead-operation-key.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { PersonaGrade } from './access-settlement.ts'
import { is2xx } from './catch-all-projection.ts'
import type { FrontierOperation } from './board-claim-names.ts'
import { operationReachOf, pathSiblingsOf } from './method-sibling-frontier.ts'
import type { ParamFrontier } from './param-frontier.ts'
import {
  openActedOf,
  openOperationsOf,
  type OpenOperationRow,
  type ProberOwnerPair,
} from './unproved-operations.ts'

/** An open write on a row's path, and the distinct statuses each persona drew on it (`{}`: no request reached it). */
type SiblingWrite = Pick<
  OpenOperationRow,
  'method' | 'pathTemplate' | 'answeringPersonas' | 'graphqlRefusedPersonas'
>

/** An open operation beside the other operations on its origin and path template. */
export interface OpenWorkRow extends OpenOperationRow {
  /** Whom the app acted for on another operation there (`hasActed`), whether or not this one was sent. */
  readonly siblingActedPersonas: readonly string[]
  /** On a write: who a read there served whose object, by the owner's canary in the body (`[]`: none attested, or a read). */
  readonly siblingReadOwners: readonly ProberOwnerPair[]
  /** On a read: the open writes there (`[]`: none, or a write). */
  readonly siblingWrites: readonly SiblingWrite[]
  /** The run's personas no request of this one was answered as; the signed-out one until a bare request was. */
  readonly untestedPersonas: readonly string[]
}

/** The operation of an open row, and its spelling read back into parts (`null`: its path spells none). */
export function openOperationOf(
  row: OpenOperationRow,
): { readonly op: FrontierOperation; readonly at: SurfaceOperation } | null {
  const at = surfaceOperationOf(row.method, row.pathTemplate, 'source')
  if (at === null) return null
  const { origin, wireObservedServedIdParams } = row
  return { op: { origin, route: at.key, wireObservedServedIdParams }, at }
}

/** `openOperationsOf`, in its order, each row beside its siblings. */
export function openWorkRowsOf(
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
  params: ParamFrontier,
  roster: readonly string[],
  gradeOf: (persona: string) => PersonaGrade,
): readonly OpenWorkRow[] {
  const siblingsOn = pathSiblingsOf(operations, mounts)
  const named = openOperationsOf(operations, mounts, params, roster, gradeOf).map(row => {
    const at = openOperationOf(row)?.at ?? null
    return { row, at, place: at === null ? null : `${row.origin} ${at.template}` }
  })
  const writesAt = Map.groupBy(
    named.filter(({ row }) => isStateChangingMethod(row.method)),
    ({ place }) => place,
  )
  return named.map(({ row, at, place }): OpenWorkRow => {
    const untestedPersonas = untestedPersonasOf(row, roster)
    if (at === null)
      return {
        ...{ ...row, untestedPersonas },
        ...{ siblingActedPersonas: [], siblingReadOwners: [], siblingWrites: [] },
      }
    const { actedPersonas, readOwners } = siblingsOn({ origin: row.origin, operation: at })
    const isWrite = isStateChangingMethod(row.method)
    return {
      ...row,
      untestedPersonas,
      siblingActedPersonas: actedPersonas,
      siblingReadOwners: isWrite ? readOwners : [],
      siblingWrites: isWrite ? [] : (writesAt.get(place) ?? []).map(w => w.row),
    }
  })
}

/** Whether a signed-out request that presented nothing was answered there, whatever it drew. */
export const isAskedBare = ({
  anonymousCarriers,
}: Pick<OpenOperationRow, 'anonymousCarriers'>): boolean =>
  anonymousCarriers.some(f => f.kind === 'bare')

/** {@link OpenWorkRow.untestedPersonas}, roster order. */
function untestedPersonasOf(row: OpenOperationRow, roster: readonly string[]): string[] {
  const answered = new Set(Object.keys(row.answeringPersonas).map(canonicalPersonaId))
  // A key it presented may be what was answered: only a bare request shows what signed out means there.
  if (!isAskedBare(row)) answered.delete(ANONYMOUS_PERSONA)
  return roster.filter(p => !answered.has(canonicalPersonaId(p)))
}

/**
 * The open rows requests reached and the app acted on none of (`OperationReachState` `probed_unserved`). A verdict closes
 * one as it closes any open row; a refusal alone never does, whatever its status.
 */
export function probedUnservedRowsOf(
  open: readonly OpenWorkRow[],
  operations: readonly SurfaceOperationRecord[],
  mounts: readonly ObservedMountFact[],
): readonly OpenWorkRow[] {
  const reachOf = operationReachOf(mounts)
  // A proof round may witness an effect no answer shows.
  const actedKeys = new Set(
    operations.filter(o => reachOf(o) === 'acted').map(o => placeKeyOf(o.identity)),
  )
  const acted = new Set(openActedOf(open))
  return open.filter(row => {
    const isSent = Object.keys(row.answeringPersonas).length > 0 || row.proveAttempts > 0
    if (!isSent || acted.has(row)) return false
    const operation = openOperationOf(row)?.at
    return operation === undefined || !actedKeys.has(placeKeyOf({ origin: row.origin, operation }))
  })
}

const placeKeyOf = ({
  origin,
  operation,
}: {
  readonly origin: string
  readonly operation: Pick<SurfaceOperation, 'key'>
}): string => `${origin} ${operation.key}`

/** Whether `status` is a GraphQL `2xx` that served `persona` nothing. */
export const isGraphqlRefusal = (
  { graphqlRefusedPersonas }: Pick<OpenOperationRow, 'graphqlRefusedPersonas'>,
  persona: string,
  status: number,
): boolean => is2xx(status) && graphqlRefusedPersonas?.includes(persona) === true

/** `ada:200/403,bob:200(graphql_errors)`: the statuses each of `personas` drew. */
export const answeredOf = (row: SiblingWrite, personas: readonly string[]): string =>
  personas
    .map(persona => {
      const drawn = (row.answeringPersonas[persona] ?? []).map(
        status => `${status}${isGraphqlRefusal(row, persona, status) ? '(graphql_errors)' : ''}`,
      )
      return `${persona}:${drawn.join('/')}`
    })
    .join(',') || 'none'

/** `(bob,ada),(cy,abe)`: each prober and the persona whose object it was. */
export const pairsOf = (pairs: readonly ProberOwnerPair[]): string =>
  pairs.map(({ prober, attestedOwner }) => `(${prober},${attestedOwner})`).join(',')

/** `siblingReadOwners=(bob,ada)`, the one spelling of a path's read-attested pairs (`[]`: none). */
export const siblingReadOwnerCells = (pairs: readonly ProberOwnerPair[]): string[] =>
  pairs.length === 0 ? [] : [`siblingReadOwners=${pairsOf(pairs)}`]

/** `handler_file_acted=POST /items,GET /tags`: `handlerFileSiblingsActed` as both lists print it (`[]`: none). */
export const handlerFileActedCells = (acted: readonly CanonicalOperationKey[]): string[] =>
  acted.length === 0 ? [] : [`handler_file_acted=${acted.join(',')}`]

/** `accessOpen=admin:unjudged,anonymous:anonymous_untested`, as both lists print `accessOpen` (`[]`: left out). */
export const accessOpenCells = ({
  accessOpen = [],
}: Pick<OpenOperationRow, 'accessOpen'>): string[] =>
  accessOpen.length === 0
    ? []
    : [`accessOpen=${accessOpen.map(({ persona, reason }) => `${persona}:${reason}`).join(',')}`]

/** The cells that say whose objects were served on the row's path, as both lists print them (`[]`: the host attests none). */
export function ownerCellsOf(row: OpenWorkRow): string[] {
  const { servedOwners, siblingReadOwners, siblingWrites } = row
  const isAttested = servedOwners.some(s => s.owner.kind === 'attested')
  // `(bob,ada),(cy,?)`: `?` is an owner the host does not attest.
  const served = servedOwners.map(
    ({ prober, owner }) => `(${prober},${owner.kind === 'attested' ? owner.persona : '?'})`,
  )
  const writes = siblingWrites.map(
    w => `${w.method} ${w.pathTemplate}[${answeredOf(w, Object.keys(w.answeringPersonas))}]`,
  )
  return [
    ...(isAttested ? [`servedOwners=${served.join(',')}`] : []),
    ...(isAttested && writes.length > 0 ? [`siblingWrites=${writes.join(',')}`] : []),
    ...siblingReadOwnerCells(siblingReadOwners),
  ]
}
