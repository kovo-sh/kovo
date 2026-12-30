/**
 * The identity of one operation on one origin. The origin is the shared `CanonicalOrigin` brand and the operation the
 * shared `CanonicalOperationKey` brand; only their join, {@link ScopedOperationKey}, is minted here.
 */
import { toCanonicalOrigin, type CanonicalOrigin } from '../ports/floor-and-load.ts'
import {
  spelledParamNamesOf,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
  type OperationParts,
  type SurfaceOperation,
} from '../url/lead-operation-key.ts'
import { isStateChangingMethod } from '../http/method-semantics.ts'
import { dispatchQueryOf, isScriptEntry } from '../http/request-dispatch-identity.ts'
import { isMountRedirect } from '../url/mount-prefix.ts'
import { resolveUniqueRouteTemplate } from '../url/route-shape.ts'

declare const scopedOperationKeyBrand: unique symbol

/** `<origin> METHOD /template[?dispatch][#protocol-op]`; minted only by the two identity functions below. */
export type ScopedOperationKey = string & { readonly [scopedOperationKeyBrand]: true }

export interface OperationIdentity {
  readonly key: ScopedOperationKey
  readonly origin: CanonicalOrigin
  readonly operation: SurfaceOperation
}

/** One operation as a producer spells it: any URL on the origin, and a template or concrete path with its `#<opId>`. */
export interface OperationSpelling {
  readonly origin: string
  readonly method: string
  readonly path: string
}

export type OperationIdentityResult =
  | { readonly kind: 'identified'; readonly identity: OperationIdentity }
  | { readonly kind: 'rejected'; readonly reason: 'invalid_origin' | 'invalid_operation' }

/**
 * Whether the operation is told apart by a query that names one only where declared: literal pairs (`declarableQueryOf`), or
 * the bare parameter its source branches on (`declaredBranchNamesOf`).
 */
export const isQueryVariant = ({ method, dispatch, template }: OperationParts): boolean =>
  dispatch !== '' && dispatchQueryOf(method, new URL(`http://host${template}?${dispatch}`)) === ''

/**
 * Whether the undeclared pairs of a spelled query are filters of the page (`GET /items?sort=name`). A write to a REST path
 * may act on one nobody declared (`POST /orders/7?command=approve`), so its pairs are kept until declared.
 */
export const mayHoldFilters = ({ method, template }: OperationParts): boolean =>
  isScriptEntry(template) || !isStateChangingMethod(method)

/** Whether every pair of the dispatch query `part` is one of `whole`'s (`''` holds none). */
const isWithin = (part: string, whole: string): boolean => {
  const sent = new Set(whole.split('&'))
  return part === '' || part.split('&').every(pair => sent.has(pair))
}

/**
 * Whether a spelled operation's query names a row's (`rowDispatch`): the bare path names every variant on it, a spelled
 * variant only itself. A read's or a page script's query may hold filters nobody declared (`mayHoldFilters`), so it also
 * names any row it holds the pairs of, the bare path included. A front controller's may hold them beside a declared action
 * (`?type=save&p=x`), so it names that action's row, never the bare script.
 */
export const namesDispatch = (named: SurfaceOperation, rowDispatch: string): boolean =>
  named.dispatch === '' ||
  named.dispatch === rowDispatch ||
  (isWithin(rowDispatch, named.dispatch) &&
    (isQueryVariant(named) ? mayHoldFilters(named) : rowDispatch !== ''))

/**
 * Whether a request that sent the dispatch query `sentDispatch` is on the operation `named`: the bare path takes every
 * request, a variant each one that sent all its pairs (whatever filters beside them), any other dispatch only itself.
 */
export const takesSentDispatch = (named: OperationParts, sentDispatch: string): boolean =>
  named.dispatch === '' ||
  named.dispatch === sentDispatch ||
  (isQueryVariant(named) && isWithin(named.dispatch, sentDispatch))

/** Whether `sent` gives a parameter `declared` names another value: the two name different actions. */
const contradicts = (sent: string, declared: string): boolean => {
  const nameOf = (pair: string) => pair.slice(0, pair.indexOf('='))
  const named = new Set(declared.split('&').map(nameOf))
  return sent.split('&').some(pair => named.has(nameOf(pair)) && !isWithin(pair, declared))
}

/** The action query a REST write sent that the operation it was read as leaves out (`null`: none). */
export function undeclaredActionOf(
  { method, path }: OperationSpelling,
  readAs: SurfaceOperation,
): string | null {
  const sent = surfaceOperationOf(method, path, 'concrete')
  if (sent === null || !isQueryVariant(sent) || mayHoldFilters(sent)) return null
  return sent.dispatch === readAs.dispatch ? null : sent.dispatch
}

/**
 * The named templates holding a literal segment that reads as an id on the wire (`/rpc/getUserByIdV2`), by the key such a
 * request folds to. A request spelling one of them out names that template; any other keeps its folded `:id` key.
 * It also holds the declared query variants: the literal pairs a request sends (`declarableQueryOf`), or a parameter name,
 * name an operation of its own only when source (or, for pairs, a spec) declared them on the path (or the path below a
 * mount). A pair the query leaves out may come from the request's body. Undeclared pairs beside them are left out, a front
 * controller's too. Any other query, and one naming several declared variants none of which holds the others, is a request to
 * the bare path; a front controller's keeps the key its own query spells.
 */
export class OperationTemplateIndex {
  private readonly byFold = new Map<CanonicalOperationKey, Map<string, SurfaceOperation>>()
  /** Method -> dispatch query -> the templates declared with it. */
  private readonly variants = new Map<string, Map<string, Set<string>>>()

  /**
   * Source or a spec declared `operation`. A front controller's query is a key of its own undeclared, so only this says a
   * form body may name it too.
   */
  declare({ method, dispatch, template }: SurfaceOperation): void {
    if (dispatch === '') return
    const ofMethod = this.variants.get(method) ?? new Map<string, Set<string>>()
    this.variants.set(method, ofMethod)
    ofMethod.set(dispatch, (ofMethod.get(dispatch) ?? new Set<string>()).add(template))
  }

  add(operation: SurfaceOperation): void {
    if (isQueryVariant(operation)) this.declare(operation)
    const { method, path } = splitLeadOperationKey(operation.key)
    const folded = surfaceOperationOf(method, path, 'concrete')
    // Without the branch parameter no concrete path spells: a request names that only once `resolve` reads its query.
    const spelled = surfaceOperationOf(method, path, 'template')
    if (folded === null || spelled === null || folded.key === spelled.key) return
    const named = this.byFold.get(folded.key) ?? new Map<string, SurfaceOperation>()
    this.byFold.set(folded.key, named.set(spelled.template, spelled))
  }

  /**
   * The operation of one concrete request; two equally literal templates name neither, so it stays folded. `formPairs`: what
   * its form or JSON body sent (`declarableFormPairsOf`).
   */
  resolve(
    method: string,
    path: string,
    formPairs: readonly string[] = [],
  ): SurfaceOperation | null {
    const operation = this.resolveSpelled(method, path)
    if (operation === null) return null
    const isVariant = isQueryVariant(operation)
    const pathname = path.split('?', 1)[0]!
    const declared =
      this.declaredByForm(operation, pathname, formPairs) ??
      (operation.opId === '' ? this.declaredWithin(operation, pathname) : null)
    if (declared !== null) return declared
    const bare = isVariant ? this.resolveSpelled(method, pathname) : operation
    return bare === null ? null : this.branchOf(bare, spelledParamNamesOf(path, 'request'))
  }

  /** Every pair of the query `path` spells that some declared variant of its script holds. */
  declaredPairsOf(method: string, path: string): string[] {
    const operation = this.resolveSpelled(method, path)
    if (operation === null || !isQueryVariant(operation)) return []
    const variants = this.variantsWithin(operation, path.split('?', 1)[0]!)
    return variants.flatMap(v => v.dispatch.split('&'))
  }

  /** The declared variants whose pairs `sent` holds. */
  private variantsWithin(sent: SurfaceOperation, pathname: string): SurfaceOperation[] {
    return [...(this.variants.get(sent.method)?.keys() ?? [])].flatMap(dispatch => {
      if (!isWithin(dispatch, sent.dispatch)) return []
      const variant = this.resolveSpelled(sent.method, `${pathname}?${dispatch}`)
      return variant !== null && this.declaresVariant(variant) ? [variant] : []
    })
  }

  /** The declared variant whose pairs `sent` holds: the one holding every other such variant's, else `null`. */
  private declaredWithin(sent: SurfaceOperation, pathname: string): SurfaceOperation | null {
    const held = this.variantsWithin(sent, pathname)
    return held.find(v => held.every(other => isWithin(other.dispatch, v.dispatch))) ?? null
  }

  /**
   * The declared variant a request names with its query and body together; `null`: none, several, or one that contradicts the
   * action a front controller's query spells. A query pair nobody declared (`?p=x`) contradicts nothing.
   */
  private declaredByForm(
    sent: SurfaceOperation,
    pathname: string,
    formPairs: readonly string[],
  ): SurfaceOperation | null {
    if (formPairs.length === 0 || sent.opId !== '') return null
    const dispatch = [sent.dispatch, ...formPairs].filter(Boolean).join('&')
    const declared = this.declaredWithin({ ...sent, dispatch }, pathname)
    const isKept =
      declared !== null &&
      (isQueryVariant(sent) || !contradicts(sent.dispatch, declared.dispatch))
    return isKept ? declared : null
  }

  /** The one declared branch of `bare` a request sending `names` took; `bare` when it names none, or several. */
  private branchOf(bare: SurfaceOperation, names: readonly string[]): SurfaceOperation {
    const [only, ...others] = names.flatMap(name => {
      const branch = surfaceOperationOf(bare.method, `${bare.template}?${name}`, 'source')
      return branch !== null && this.declaresVariant(branch) ? [branch] : []
    })
    return only === undefined || others.length > 0 ? bare : only
  }

  private declaresVariant({ method, dispatch, template }: SurfaceOperation): boolean {
    const declared = this.variants.get(method)?.get(dispatch) ?? new Set<string>()
    return [...declared].some(t => t === template || isMountRedirect(t, template))
  }

  private resolveSpelled(method: string, path: string): SurfaceOperation | null {
    const folded = surfaceOperationOf(method, path, 'concrete')
    const named = folded === null ? undefined : this.byFold.get(folded.key)
    const spelled = named === undefined ? null : surfaceOperationOf(method, path, 'template')
    if (named === undefined || spelled === null) return folded
    const hit = resolveUniqueRouteTemplate(named.keys(), spelled.template)
    return hit.kind === 'unique' ? (named.get(hit.template) ?? folded) : folded
  }
}

function identify(
  rawOrigin: string,
  operationOn: (origin: CanonicalOrigin) => SurfaceOperation | null,
): OperationIdentityResult {
  const origin = toCanonicalOrigin(rawOrigin)
  if (origin === null) return { kind: 'rejected', reason: 'invalid_origin' }
  const operation = operationOn(origin)
  if (operation === null) return { kind: 'rejected', reason: 'invalid_operation' }
  const key = `${origin} ${operation.key}` as ScopedOperationKey
  return { kind: 'identified', identity: { key, origin, operation } }
}

/** The operation a spec names: its literal segments are never folded. */
export const templateIdentityOf = ({
  origin,
  method,
  path,
}: OperationSpelling): OperationIdentityResult =>
  identify(origin, () => surfaceOperationOf(method, path, 'template'))

/** The operation a source reading or a stored key names: a spec's reading, plus the branch parameter it declares. */
export const sourceIdentityOf = ({
  origin,
  method,
  path,
}: OperationSpelling): OperationIdentityResult =>
  identify(origin, () => surfaceOperationOf(method, path, 'source'))

/**
 * The operation a request reached: the template of `templates` it spells out, else its path with ids folded. `formPairs`: the
 * declarable pairs of its form body.
 */
export const concreteIdentityOf = (
  { origin, method, path }: OperationSpelling,
  templates: ReadonlyMap<CanonicalOrigin, OperationTemplateIndex>,
  formPairs: readonly string[] = [],
): OperationIdentityResult =>
  identify(origin, at =>
    (templates.get(at) ?? new OperationTemplateIndex()).resolve(method, path, formPairs),
  )
