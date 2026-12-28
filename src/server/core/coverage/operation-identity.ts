/**
 * The identity of one operation on one origin. The origin is the shared `CanonicalOrigin` brand and the operation the
 * shared `CanonicalOperationKey` brand; only their join, {@link ScopedOperationKey}, is minted here.
 */
import { toCanonicalOrigin, type CanonicalOrigin } from '../ports/floor-and-load.ts'
import {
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

/** Whether the operation is told apart by the literal `?command=` / `?action=` of a REST path (`restActionQueryOf`). */
export const isRestAction = ({ dispatch, template }: SurfaceOperation): boolean =>
  dispatch !== '' && !isScriptEntry(template)

/**
 * The named templates holding a literal segment that reads as an id on the wire (`/rpc/getUserByIdV2`), by the key such a
 * request folds to. A request spelling one of them out names that template; any other keeps its folded `:id` key.
 * It also holds the declared REST actions: a request's `?command=` / `?action=` names an operation of its own only when
 * source or a spec declared that literal on the path (or the path below a mount); any other is a request to the bare path.
 */
export class OperationTemplateIndex {
  private readonly byFold = new Map<CanonicalOperationKey, Map<string, SurfaceOperation>>()
  /** `METHOD ?action` -> the templates declared with it. */
  private readonly actions = new Map<string, Set<string>>()

  add(operation: SurfaceOperation): void {
    if (isRestAction(operation)) {
      const action = `${operation.method} ?${operation.dispatch}`
      const declared = this.actions.get(action) ?? new Set<string>()
      this.actions.set(action, declared.add(operation.template))
    }
    const { method, path } = splitLeadOperationKey(operation.key)
    const folded = surfaceOperationOf(method, path, 'concrete')
    if (folded === null || folded.key === operation.key) return
    const named = this.byFold.get(folded.key) ?? new Map<string, SurfaceOperation>()
    this.byFold.set(folded.key, named.set(operation.template, operation))
  }

  /** The operation of one concrete request; two equally literal templates name neither, so it stays folded. */
  resolve(method: string, path: string): SurfaceOperation | null {
    const operation = this.resolveSpelled(method, path)
    if (operation === null || !isRestAction(operation) || this.declaresAction(operation))
      return operation
    return this.resolveSpelled(method, path.split('?', 1)[0]!)
  }

  private declaresAction({ method, dispatch, template }: SurfaceOperation): boolean {
    const declared = this.actions.get(`${method} ?${dispatch}`) ?? new Set<string>()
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

/** The operation a spec, a source reading or a stored key names: its literal segments are never folded. */
export const templateIdentityOf = ({
  origin,
  method,
  path,
}: OperationSpelling): OperationIdentityResult =>
  identify(origin, () => surfaceOperationOf(method, path, 'template'))

/** The operation a request reached: the template of `templates` it spells out, else its path with ids folded. */
export const concreteIdentityOf = (
  { origin, method, path }: OperationSpelling,
  templates: ReadonlyMap<CanonicalOrigin, OperationTemplateIndex>,
): OperationIdentityResult =>
  identify(origin, at =>
    (templates.get(at) ?? new OperationTemplateIndex()).resolve(method, path),
  )
