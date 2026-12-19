/**
 * Discriminated & branded boundary types for surface templates and personas (`layer: core/ports`).
 *
 * Raw strings drift in format across producers (`METHOD /path#opId` keys, route families, persona ids); these
 * nominal types make each boundary explicit at compile time. Brands are erased at runtime, so every brand is minted
 * only through its fail-closed constructor — a raw `string` never satisfies a branded slot without passing the guard.
 */

/** Transport protocol of one operation; every non-`rest` value is a multiplexed RPC sharing its URL with others. */
export type OperationProtocol = 'rest' | 'next-action' | 'graphql' | 'trpc' | 'jsonrpc'

type Brand<T extends string> = string & { readonly __brand: T }

/** Wire-template identity `METHOD path[#<protocol opId>]` (minted only by `core/coverage` `wireTemplateIdentity`). */
export type OperationKey = Brand<'OperationKey'>
/** Resource-family identity of a route (minted only by `core/coverage` `extractRouteFamily`). */
export type RouteFamilyKey = Brand<'RouteFamilyKey'>
/**
 * A persona id that is not the unauthenticated persona (owner / cross-tenant probe slots). Minted only by
 * `toAuthenticatedPersona` (`verify/coding-prove/persona-aliases.ts`), which reuses the broker's alias table.
 */
export type AuthenticatedPersona = Brand<'AuthenticatedPersona'>
