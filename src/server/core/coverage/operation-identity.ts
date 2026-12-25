/**
 * The identity of one operation on one origin. The origin is the shared `CanonicalOrigin` brand and the operation the
 * shared `CanonicalOperationKey` brand; only their join, {@link ScopedOperationKey}, is minted here.
 */
import { toCanonicalOrigin, type CanonicalOrigin } from '../ports/floor-and-load.ts'
import { surfaceOperationOf, type SurfaceOperation } from '../url/lead-operation-key.ts'

declare const scopedOperationKeyBrand: unique symbol

/** `<origin> METHOD /template[?dispatch][#protocol-op]`; minted only by {@link operationIdentityOf}. */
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

export function operationIdentityOf(spelling: OperationSpelling): OperationIdentityResult {
  const origin = toCanonicalOrigin(spelling.origin)
  if (origin === null) return { kind: 'rejected', reason: 'invalid_origin' }
  const operation = surfaceOperationOf(spelling.method, spelling.path)
  if (operation === null) return { kind: 'rejected', reason: 'invalid_operation' }
  const key = `${origin} ${operation.key}` as ScopedOperationKey
  return { kind: 'identified', identity: { key, origin, operation } }
}
