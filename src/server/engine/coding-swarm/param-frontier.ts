/**
 * How far the run got on each request parameter the app declares on an operation ({@link ParamCoverageState}): a spec's
 * `paramSlots`, a GraphQL schema's arguments, the fields of an answered page's forms and the inputs a worker read in source, against the names the run sent and
 * the ones its settling verdicts tested. Raw facts: nothing here ranks or gates work (Harness Law 3). The run's surface
 * ledger holds every side, so this keeps no copy of any. {@link inputsLeftOf} counts the inputs still owed a verdict: the
 * declared ones, the undeclared ones sent, and the undeclared ones an earlier session sent, of which only a count is kept.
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
  SentParam,
  SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import {
  type DeclaredParam,
  type ParamDeclarationSource,
  type ParamName,
  type ParamPlane,
  paramNamesOf,
} from '../../protocol/param-name.ts'
import { isParamHeader, type SentParams } from '../../protocol/sent-params.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { assertNever } from './seam-contracts.ts'
import { spelledOperation } from './surface-spelling.ts'

/** What one operation declares and nothing explored there or tested. */
export interface UnsentParams {
  /** Declared order, one per place a value goes; a board row prints them grouped ({@link groupUnsentParamNames}). */
  readonly names: readonly DeclaredParam[]
  /** Requests there whose names the host could not all read: any of `names` may have been in one of them. */
  readonly unreadRequests: number
}

/**
 * How far this run got on one declared parameter. `unsent`: no request that sent it was served, whatever refused it
 * (`400`, `401`, `403`, `422`). `explored_only`: a request outside a prove round sent it and was answered `2xx` / `3xx`.
 * `proved`: a settling verdict tested it, for each family that verdict answers.
 */
export type ParamCoverageState =
  | { readonly kind: 'unsent' }
  | { readonly kind: 'explored_only' }
  | { readonly kind: 'proved'; readonly families: readonly ProofFamily[] }

/** One parameter a settling verdict tested, for one family it answers. */
export interface ProvedParam {
  readonly param: ParamName
  readonly family: ProofFamily
}

/**
 * What the run knows of one row's parameters. `undeclared`: no spec, schema or form the host could read names one or says
 * there is none, so the handler may read any. `declared`: how far the run got on the ones declared; both lists empty means
 * each was tested, or a spec or schema declares none beside path ids and credentials. Where only a form or a worker's
 * reading of the source declares them, the
 * handler may still read others ({@link ParamContract}).
 */
export type ParamKnowledge =
  | { readonly kind: 'undeclared' }
  | {
      readonly kind: 'declared'
      readonly unsent: UnsentParams
      /** Explored, or proved for other families alone: none has an `input_execution` verdict of its own. */
      readonly exploredOnly: readonly DeclaredParam[]
    }

/**
 * What the declarations on one operation say of the inputs its handler takes:
 * - `authoritative_schema`: a spec or typed schema lists them (or says there are none). `partly_unread`: a spec may declare
 *   one the host could not read, or a schema answer one its query did not ask for, so the list is no bound.
 * - `ui_affordance`: only a page's form, or a worker that read the handler, names some. Neither lists all it reads.
 * - `undeclared`: nothing declares any.
 */
export type ParamContract =
  | { readonly kind: 'authoritative_schema'; readonly read: 'whole' | 'partly_unread' }
  | { readonly kind: 'ui_affordance' }
  | { readonly kind: 'undeclared' }

/** How far a declaration of this source lists an operation's inputs (`none`: it is no schema). */
function schemaReadOf(source: ParamDeclarationSource): 'whole' | 'partly_unread' | 'none' {
  switch (source) {
    case 'openapi':
    case 'graphql':
    // The `file:line` of a typed schema's own declaration.
    case 'source_anchored':
      return 'whole'
    case 'graphql_partial':
      return 'partly_unread'
    case 'html_form':
    // One input a worker read in the handler, never the list of them.
    case 'source_read_input':
      return 'none'
    default:
      return assertNever(source, 'ParamDeclarationSource')
  }
}

const NOTHING_UNSENT: UnsentParams = Object.freeze({ names: [], unreadRequests: 0 })

/** The plane a spec's location is sent on; `null` for a path, which is the operation's own template. */
function planeOfLocation(location: string): ParamPlane | null {
  switch (location) {
    case 'query':
      return 'query'
    case 'body':
    case 'form':
    case 'xml':
      return 'body'
    case 'header':
      return 'header'
    case 'cookie':
      return 'cookie'
    default:
      return null
  }
}

/** One key per place a value goes, however the wire spells its steps: `user[role]` and `user.role` are one. */
const pathKeyOf = ({ plane, name }: ParamName): string =>
  `${plane}:${name.replaceAll(']', '').replaceAll('[', '.')}`

/** Every object `key` sits in, innermost first. */
export function* parentsOf(key: string): Generator<string> {
  for (let dot = key.lastIndexOf('.'); dot > 0; dot = key.lastIndexOf('.', dot - 1))
    yield key.slice(0, dot)
}

/** Whether `held` is the place `key` names, or one inside it. */
const isWithin = (held: string, key: string): boolean => held === key || held.startsWith(`${key}.`)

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
  private readonly slotNames = new Map<string, readonly DeclaredParam[]>()

  constructor(ledger: RunSurfaceLedger) {
    this.ledger = ledger
  }

  /** Names a GraphQL schema, a page's form or a worker's source reading declares on an operation (a spec's slots are read off its record). */
  declare(
    key: ScopedOperationKey,
    names: readonly ParamName[],
    sources: readonly ParamDeclarationSource[],
  ): void {
    this.ledger.recordDeclaredParams(key, names, sources)
  }

  /** The {@link ParamContract} `records` (every spelling of one operation) attest; a schema outranks any other naming beside it. */
  contractOf(records: readonly SurfaceOperationRecord[]): ParamContract {
    const reads = new Set(
      records.flatMap(o => o.declaredParams.flatMap(p => p.sources.map(schemaReadOf))),
    )
    // One schema answer read whole lists what another left out.
    const isListed =
      reads.has('whole') ||
      records.some(o => o.paramSlots.length > 0 || this.ledger.declaresNoInput(o.identity.key))
    if (isListed || reads.has('partly_unread')) {
      const isPartial = !isListed || records.some(o => this.ledger.hasUnreadParams(o.identity.key))
      return { kind: 'authoritative_schema', read: isPartial ? 'partly_unread' : 'whole' }
    }
    const isNamed = records.some(o => o.declaredParams.length > 0)
    return { kind: isNamed ? 'ui_affordance' : 'undeclared' }
  }

  /** What one request sent an operation (`explored`: `SentParam.explored`). */
  observe(
    key: ScopedOperationKey,
    sent: Pick<SentParams, 'names' | 'unread'>,
    explored: boolean,
  ): void {
    this.ledger.recordSentParams(key, sent, explored)
  }

  /**
   * How far the run got on what `declaredBy` (each record that spells the operation) or a form on it declares, for an
   * operation spelled on its origin, whether or not the ledger holds a record of it. An object is named by its fields
   * alone. A name is reached once a request or a verdict (`proved`) reached it or anything inside it.
   */
  coverageOn(
    declaredBy: readonly SurfaceOperationRecord[],
    origin: CanonicalOrigin,
    route: CanonicalOperationKey,
    proved: readonly ProvedParam[],
  ): ParamKnowledge {
    const named = sourceIdentityOf({ origin, ...spelledOperation(route) })
    if (named.kind === 'rejected') return { kind: 'undeclared' }
    const at = this.ledger.paramsAt(named.identity.key)
    const declared = new Map<string, DeclaredParam>()
    for (const param of [
      ...declaredBy.flatMap(o => [
        ...o.paramSlots.flatMap(slot => this.namesOfSlot(slot)),
        ...o.declaredParams,
      ]),
      ...at.declaredParams,
    ]) {
      const key = pathKeyOf(param)
      const { plane, name, sources } = declared.get(key) ?? param
      declared.set(key, { plane, name, sources: [...new Set([...sources, ...param.sources])] })
    }
    // A spec that lists only path ids or a credential declares no parameter to send, and still says so.
    if (declared.size === 0) {
      const contract = this.contractOf(declaredBy)
      const isNoneDeclared = contract.kind === 'authoritative_schema' && contract.read === 'whole'
      if (!isNoneDeclared) return { kind: 'undeclared' }
    }
    const objects = new Set([...declared.keys()].flatMap(key => [...parentsOf(key)]))
    const stateOf = coverageStateReader(at.sentParams, proved)
    const unsent: DeclaredParam[] = []
    const exploredOnly: DeclaredParam[] = []
    for (const [key, param] of declared) {
      if (objects.has(key)) continue
      const state = stateOf(key)
      switch (state.kind) {
        case 'unsent':
          unsent.push(param)
          break
        case 'explored_only':
          exploredOnly.push(param)
          break
        case 'proved':
          if (!state.families.includes('input_execution')) exploredOnly.push(param)
          break
        default:
          assertNever(state, 'ParamCoverageState')
      }
    }
    const { unreadRequests } = at
    return {
      kind: 'declared',
      unsent: unsent.length === 0 ? NOTHING_UNSENT : { names: unsent, unreadRequests },
      exploredOnly,
    }
  }

  private namesOfSlot(slot: DeclaredParamSlot): readonly DeclaredParam[] {
    const key = `${slot.location}:${slot.name}`
    const known = this.slotNames.get(key)
    if (known !== undefined) return known
    const names = slotNamesOf(slot)
    this.slotNames.set(key, names)
    return names
  }
}

/** Reads the state of one declared place (`pathKeyOf`), strongest first. */
function coverageStateReader(
  sentParams: readonly SentParam[],
  proved: readonly ProvedParam[],
): (key: string) => ParamCoverageState {
  const explored = sentParams.filter(p => p.explored).map(pathKeyOf)
  const tested = proved.map(({ param, family }) => ({ at: pathKeyOf(param), family }))
  return key => {
    const families = new Set(tested.filter(t => isWithin(t.at, key)).map(t => t.family))
    if (families.size > 0) return { kind: 'proved', families: [...families] }
    return explored.some(at => isWithin(at, key)) ? { kind: 'explored_only' } : { kind: 'unsent' }
  }
}

/** The inputs of one operation no verdict has tested; `unread`: a request there held names the host could not all read. */
export type InputsLeft =
  | { readonly kind: 'unread' }
  | {
      readonly kind: 'read'
      /** Those the app declares, or that sit inside an object it declares. */
      readonly declared: number
      readonly observed: number
    }

/**
 * Counts the distinct inputs `records` (every spelling of one operation) declare or were sent, an object named by its
 * fields alone, less the names in `elsewhere` and the ones `tested` names. A header or cookie counts only once declared: any
 * request may carry one no app reads. Never shown or ranked. A checkpoint keeps no undeclared sent name, only how many it
 * dropped untested (`undeclaredSentCount`): a resumed run counts those as observed, beside the ones it sends itself.
 */
export function inputsLeftOf(
  records: readonly SurfaceOperationRecord[],
  elsewhere: readonly string[],
  tested: readonly ParamName[],
): InputsLeft {
  if (records.some(o => o.unreadRequests > 0)) return { kind: 'unread' }
  const { left, declared } = untestedPlacesOf(records, elsewhere, tested)
  const isDeclared = (key: string): boolean =>
    declared.has(key) || [...parentsOf(key)].some(parent => declared.has(parent))
  const declaredLeft = left.filter(isDeclared).length
  const dropped = records.reduce((sum, o) => sum + o.undeclaredSentCount, 0)
  return { kind: 'read', declared: declaredLeft, observed: left.length - declaredLeft + dropped }
}

/** The `undeclaredSentCount` to save for `o`, whose checkpoint names only `saved` of what was sent there. */
export function undeclaredSentCountOf(
  o: SurfaceOperationRecord,
  saved: readonly ParamName[],
  tested: readonly ParamName[],
): number {
  const { left, declared } = untestedPlacesOf([o], [], tested)
  const named = new Set(saved.map(pathKeyOf))
  return o.undeclaredSentCount + left.filter(key => !declared.has(key) && !named.has(key)).length
}

/** The places {@link inputsLeftOf} counts (`pathKeyOf`), and every place `records` declare. */
function untestedPlacesOf(
  records: readonly SurfaceOperationRecord[],
  elsewhere: readonly string[],
  tested: readonly ParamName[],
): { readonly left: readonly string[]; readonly declared: ReadonlySet<string> } {
  const keysOf = (params: readonly ParamName[]): Set<string> =>
    new Set(params.filter(({ name }) => !elsewhere.includes(name)).map(pathKeyOf))
  const declared = keysOf(records.flatMap(declaredParamsOf))
  const sent = records.flatMap(o => o.sentParams)
  const named = keysOf(sent.filter(({ plane }) => plane !== 'header' && plane !== 'cookie'))
  const keys = new Set([...declared, ...named])
  const objects = new Set([...keys].flatMap(key => [...parentsOf(key)]))
  const done = tested.map(pathKeyOf)
  const left = [...keys].filter(key => !objects.has(key) && !done.some(at => isWithin(at, key)))
  return { left, declared }
}

/** A header that carries a credential or only shapes the request is no parameter, whatever a spec declares. */
const slotNamesOf = ({ name, location }: DeclaredParamSlot): readonly DeclaredParam[] => {
  const plane = planeOfLocation(location)
  const spelled = plane === 'header' ? name.toLowerCase() : name
  if (plane === null || (plane === 'header' && !isParamHeader(spelled))) return []
  return paramNamesOf(plane, [spelled]).map(param => ({ ...param, sources: ['openapi'] }))
}

/** What one record declares: its spec slots, then what a schema or form names. */
const declaredParamsOf = (o: SurfaceOperationRecord): readonly DeclaredParam[] => [
  ...o.paramSlots.flatMap(slotNamesOf),
  ...o.declaredParams,
]

/**
 * Reads the part of an operation's sent and tested names a checkpoint or a worker may see: each name some operation of the
 * surface declares, spelled as declared. A name nothing declares may be data, so it is left out.
 */
export function declaredNamesReader(
  operations: readonly SurfaceOperationRecord[],
): (o: SurfaceOperationRecord) => Pick<SurfaceOperationRecord, 'sentParams' | 'proofs'> {
  const declared = new Map(
    operations
      .flatMap(declaredParamsOf)
      .map(({ plane, name }) => [pathKeyOf({ plane, name }), { plane, name }] as const),
  )
  /** Each declared place `params` reach. */
  const reachedBy = (params: readonly ParamName[]): Set<string> => {
    const keys = params.map(pathKeyOf).flatMap(key => [key, ...parentsOf(key)])
    return new Set(keys.filter(key => declared.has(key)))
  }
  const declaredIn = (params: readonly ParamName[]): ParamName[] =>
    [...reachedBy(params)].flatMap(key => declared.get(key) ?? [])
  return ({ sentParams, proofs }) => {
    const explored = reachedBy(sentParams.filter(p => p.explored))
    return {
      sentParams: declaredIn(sentParams).map(param => ({
        ...param,
        explored: explored.has(pathKeyOf(param)),
      })),
      proofs: proofs.map(proof =>
        proof.probedInput?.kind === 'params'
          ? {
              ...proof,
              probedInput: { kind: 'params', params: declaredIn(proof.probedInput.params) },
            }
          : proof,
      ),
    }
  }
}
