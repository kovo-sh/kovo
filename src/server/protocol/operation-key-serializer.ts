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
 * c60-2046d38526: the key segment of an upload past the parse bound whose fields name `opId`. The request stays REST with
 * an unread body; only its key tells it from another operation of the same endpoint.
 */
export const oversizedCarriedOpId = (opId: string): string => `${OVERSIZED_CARRIED_PREFIX}${opId}`

/** `''` for REST / path-encoded tRPC, except an `oversized_body` operation, bare or naming what it carries. */
export function operationKeySuffixOf(transport: string, opId: string): string {
  return opId === OVERSIZED_OP_ID ||
    opId.startsWith(OVERSIZED_CARRIED_PREFIX) ||
    (transport !== 'rest' && transport !== 'trpc')
    ? opId
    : ''
}
