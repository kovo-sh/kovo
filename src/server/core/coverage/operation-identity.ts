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
  type SurfaceOperation,
} from '../url/lead-operation-key.ts'
import { isScriptEntry } from '../http/request-dispatch-identity.ts'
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
 * Whether the operation is told apart by the query of a REST path: a literal `?command=` / `?action=`
 * (`restActionQueryOf`), or the bare parameter its source branches on (`declaredBranchNamesOf`).
 */
export const isQueryVariant = ({ dispatch, template }: SurfaceOperation): boolean =>
  dispatch !== '' && !isScriptEntry(template)

/**
 * The named templates holding a literal segment that reads as an id on the wire (`/rpc/getUserByIdV2`), by the key such a
 * request folds to. A request spelling one of them out names that template; any other keeps its folded `:id` key.
 * It also holds the declared query variants: a request's `?command=` / `?action=`, or a parameter it sends, names an
 * operation of its own only when source (or, for an action, a spec) declared it on the path (or the path below a mount).
 * Any other query, and one sending several declared branch parameters at once, is a request to the bare path.
 */
export class OperationTemplateIndex {
  private readonly byFold = new Map<CanonicalOperationKey, Map<string, SurfaceOperation>>()
  /** `METHOD ?variant` -> the templates declared with it. */
  private readonly variants = new Map<string, Set<string>>()

  add(operation: SurfaceOperation): void {
    if (isQueryVariant(operation)) {
      const variant = `${operation.method} ?${operation.dispatch}`
      const declared = this.variants.get(variant) ?? new Set<string>()
      this.variants.set(variant, declared.add(operation.template))
    }
    const { method, path } = splitLeadOperationKey(operation.key)
    const folded = surfaceOperationOf(method, path, 'concrete')
    // Without the branch parameter no concrete path spells: a request names that only once `resolve` reads its query.
    const spelled = surfaceOperationOf(method, path, 'template')
    if (folded === null || spelled === null || folded.key === spelled.key) return
    const named = this.byFold.get(folded.key) ?? new Map<string, SurfaceOperation>()
    this.byFold.set(folded.key, named.set(spelled.template, spelled))
  }

  /** The operation of one concrete request; two equally literal templates name neither, so it stays folded. */
  resolve(method: string, path: string): SurfaceOperation | null {
    const operation = this.resolveSpelled(method, path)
    if (operation === null) return null
    const isAction = isQueryVariant(operation)
    if (isAction && this.declaresVariant(operation)) return operation
    const bare = isAction ? this.resolveSpelled(method, path.split('?', 1)[0]!) : operation
    return bare === null ? null : this.branchOf(bare, spelledParamNamesOf(path, 'request'))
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
    const declared = this.variants.get(`${method} ?${dispatch}`) ?? new Set<string>()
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

/** The operation a request reached: the template of `templates` it spells out, else its path with ids folded. */
export const concreteIdentityOf = (
  { origin, method, path }: OperationSpelling,
  templates: ReadonlyMap<CanonicalOrigin, OperationTemplateIndex>,
): OperationIdentityResult =>
  identify(origin, at => (templates.get(at) ?? new OperationTemplateIndex()).resolve(method, path))
