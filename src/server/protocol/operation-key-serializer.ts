// C31-K1: the ONE operation-key serializer behind `formatOperationKey` and `mintOperationKey`. Pure, zero imports.
declare const BRAND: unique symbol
/** Branded canonical operation identity; minted only by {@link serializeOperationKey}. */
export type CanonicalOperationKey = string & { readonly [BRAND]: true }

export const OVERSIZED_OP_ID = 'oversized_body'

/** `[socketio:]METHOD path[#opId]`. */
export function serializeOperationKey(
  method: string,
  path: string,
  opId: string,
  socketIo: boolean,
): CanonicalOperationKey {
  return `${socketIo ? 'socketio:' : ''}${method} ${path}${opId ? `#${opId}` : ''}` as CanonicalOperationKey
}

const OVERSIZED_CARRIED_PREFIX = `${OVERSIZED_OP_ID}:`

/**
 * c60-2046d38526: the key segment of an upload past the parse bound, by the `digest` of the operation its fields carry. The
 * request stays REST with an unread body: the key tells two uploads of one endpoint apart and never names what they ran.
 */
export const oversizedCarriedOpId = (digest: string): string =>
  `${OVERSIZED_CARRIED_PREFIX}${digest}`

/** `''` for REST / path-encoded tRPC, except an `oversized_body` operation, bare or with the digest of what it carries. */
export function operationKeySuffixOf(transport: string, opId: string): string {
  return opId === OVERSIZED_OP_ID ||
    opId.startsWith(OVERSIZED_CARRIED_PREFIX) ||
    (transport !== 'rest' && transport !== 'trpc')
    ? opId
    : ''
}
