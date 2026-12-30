/**
 * The request parameters the app declares on an operation and no request has sent there yet: a spec's `paramSlots`, a
 * GraphQL schema's arguments and the fields of an answered page's forms, less every name the run sent. One raw
 * subtraction: nothing here ranks, counts or gates work (Harness Law 3). The run's surface ledger holds both sides, so
 * this keeps no copy of either.
 *
 * Only declared names ever leave this module. A sent name may be data (a JSON map keyed by e-mail), so it is only ever
 * taken away. Query, body and GraphQL names stay apart: sending a body `sortBy` says nothing of `?sortBy=`.
 */
import {
  sourceIdentityOf,
  type ScopedOperationKey,
} from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  DeclaredParamSlot,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { paramNamesOf, type ParamName, type ParamPlane } from '../../protocol/param-name.ts'
import type { SentParams } from '../../protocol/sent-params.ts'
import { spelledOperation } from './surface-spelling.ts'

/** What one operation declares and no request sent it. */
export interface UnsentParams {
  /** Declared order, one per place a value goes; a board row prints them grouped ({@link groupUnsentParamNames}). */
  readonly names: readonly ParamName[]
  /** Requests there whose names the host could not all read: any of `names` may have been in one of them. */
  readonly unreadRequests: number
}

const NOTHING_UNSENT: UnsentParams = Object.freeze({ names: [], unreadRequests: 0 })

/** The plane a spec's location is sent on; `null` for a path, header or cookie, which no sent name is read from. */
function planeOfLocation(location: string): ParamPlane | null {
  switch (location) {
    case 'query':
      return 'query'
    case 'body':
    case 'form':
    case 'xml':
      return 'body'
    default:
      return null
  }
}

/** One key per place a value goes, however the wire spells its steps: `user[role]` and `user.role` are one. */
const pathKeyOf = ({ plane, name }: ParamName): string =>
  `${plane}:${name.replaceAll(']', '').replaceAll('[', '.')}`

/** Every object `key` sits in, innermost first. */
function* parentsOf(key: string): Generator<string> {
  for (let dot = key.lastIndexOf('.'); dot > 0; dot = key.lastIndexOf('.', dot - 1))
    yield key.slice(0, dot)
}

/** `names` with those sharing a parent object written once (`body:meta.{source,locale}`); expanding the braces gives them back. */
export function groupUnsentParamNames(names: readonly ParamName[]): readonly string[] {
  const groups = new Map<string, string[]>()
  for (const { plane, name } of names) {
    const text = `${plane}:${name}`
    const cut = name.includes('[') ? 0 : text.lastIndexOf('.') + 1
    const [parent, leaf] = cut === 0 ? [text, ''] : [text.slice(0, cut), text.slice(cut)]
    groups.set(parent, [...(groups.get(parent) ?? []), leaf])
  }
  return [...groups].map(([parent, leaves]) =>
    leaves.length === 1 ? `${parent}${leaves[0]}` : `${parent}{${leaves.join(',')}}`,
  )
}

/** Run-scoped: a reading of the run's one surface ledger. */
export class ParamFrontier {
  private readonly ledger: RunSurfaceLedger
  /** Schema name per declared slot already read: the lists are read again after every round. */
  private readonly slotNames = new Map<string, readonly ParamName[]>()

  constructor(ledger: RunSurfaceLedger) {
    this.ledger = ledger
  }

  /** Names a GraphQL schema or a page's form declares on an operation (a spec's slots are read off its record). */
  declare(key: ScopedOperationKey, names: readonly ParamName[]): void {
    this.ledger.recordDeclaredParams(key, names)
  }

  /** What one request sent an operation. */
  observe(key: ScopedOperationKey, sent: SentParams): void {
    this.ledger.recordSentParams(key, sent)
  }

  /**
   * What `declaredBy` (each record that spells the operation) or a form on `sentAt` declares, less what was sent there. An
   * object is named by its fields alone. A name is sent once a request sent it or anything inside it.
   */
  unsentOf(
    declaredBy: readonly SurfaceOperationRecord[],
    sentAt: ScopedOperationKey,
  ): UnsentParams {
    const at = this.ledger.paramsAt(sentAt)
    const declared = new Map<string, ParamName>()
    for (const param of [
      ...declaredBy.flatMap(o => [
        ...o.paramSlots.flatMap(slot => this.namesOfSlot(slot)),
        ...o.declaredParams,
      ]),
      ...at.declaredParams,
    ]) {
      const key = pathKeyOf(param)
      if (!declared.has(key)) declared.set(key, param)
    }
    if (declared.size === 0) return NOTHING_UNSENT
    const objects = new Set([...declared.keys()].flatMap(key => [...parentsOf(key)]))
    const sent = at.sentParams.map(pathKeyOf)
    const isSent = (key: string): boolean => sent.some(s => s === key || s.startsWith(`${key}.`))
    const unsent = [...declared].flatMap(([key, param]) =>
      objects.has(key) || isSent(key) ? [] : [param],
    )
    return unsent.length === 0
      ? NOTHING_UNSENT
      : { names: unsent, unreadRequests: at.unreadRequests }
  }

  /** {@link unsentOf} for an operation spelled on its origin, whether or not the ledger holds a record of it. */
  unsentOn(
    declaredBy: readonly SurfaceOperationRecord[],
    origin: CanonicalOrigin,
    route: CanonicalOperationKey,
  ): UnsentParams {
    const named = sourceIdentityOf({ origin, ...spelledOperation(route) })
    return named.kind === 'rejected'
      ? NOTHING_UNSENT
      : this.unsentOf(declaredBy, named.identity.key)
  }

  private namesOfSlot(slot: DeclaredParamSlot): readonly ParamName[] {
    const key = `${slot.location}:${slot.name}`
    const known = this.slotNames.get(key)
    if (known !== undefined) return known
    const names = slotNamesOf(slot)
    this.slotNames.set(key, names)
    return names
  }
}

/**
 * How many distinct inputs `records` (every spelling of one operation) declare or were sent, an object named by its fields
 * alone, less the names in `elsewhere`; `null` once a request's names could not all be read. For telling one input from
 * several, never shown or ranked. A checkpoint keeps no undeclared sent name, so a resumed run counts those it sends itself.
 */
export function inputCountOf(
  records: readonly SurfaceOperationRecord[],
  elsewhere: readonly string[],
): number | null {
  if (records.some(o => o.unreadRequests > 0)) return null
  const keys = new Set(
    records
      .flatMap(o => [...o.paramSlots.flatMap(slotNamesOf), ...o.declaredParams, ...o.sentParams])
      .filter(({ name }) => !elsewhere.includes(name))
      .map(pathKeyOf),
  )
  const objects = new Set([...keys].flatMap(key => [...parentsOf(key)]))
  return [...keys].filter(key => !objects.has(key)).length
}

const slotNamesOf = ({ name, location }: DeclaredParamSlot): readonly ParamName[] => {
  const plane = planeOfLocation(location)
  return plane === null ? [] : paramNamesOf(plane, [name])
}

/**
 * Reads the part of an operation's sent names a checkpoint may hold: each name some operation of the surface declares
 * that was sent there, spelled as declared. A name nothing declares may be data, so it is left out.
 */
export function sentDeclaredParamsReader(
  operations: readonly SurfaceOperationRecord[],
): (o: SurfaceOperationRecord) => ParamName[] {
  const declared = new Map(
    operations
      .flatMap(o => [...o.paramSlots.flatMap(slotNamesOf), ...o.declaredParams])
      .map(param => [pathKeyOf(param), param]),
  )
  return ({ sentParams }) => {
    const keys = sentParams.map(pathKeyOf).flatMap(key => [key, ...parentsOf(key)])
    return [...new Set(keys)].flatMap(key => declared.get(key) ?? [])
  }
}
