/**
 * Discriminated & branded boundary types for surface templates and personas (`layer: core/ports`).
 *
 * Raw strings drift in format across producers (`METHOD /path#opId` keys, route families, persona ids); these
 * nominal types make each boundary explicit at compile time. Brands are erased at runtime, so every brand is minted
 * only through its constructor below — a raw `string` never satisfies a branded slot without passing the guard.
 */

/** Transport protocol of one operation; every non-`rest` value is a multiplexed RPC sharing its URL with others. */
export type OperationProtocol = 'rest' | 'next-action' | 'graphql' | 'trpc' | 'jsonrpc'

type Brand<T extends string> = string & { readonly __brand: T }

/** Wire-template identity `METHOD path[#<protocol opId>]` (minted by `wireTemplateIdentity`). */
export type OperationKey = Brand<'OperationKey'>
/** Resource-family identity of a route (minted by `extractRouteFamily`). */
export type RouteFamilyKey = Brand<'RouteFamilyKey'>
/** A persona id that is not an unauthenticated alias (owner / cross-tenant probe slots). */
export type AuthenticatedPersona = Brand<'AuthenticatedPersona'>

/** Non-blank `METHOD` token, one space, then the (possibly `#<opId>`-suffixed) path on a single line. */
const OPERATION_KEY_RE = /^\S+ [^\r\n]*$/

export function isOperationKey(v: unknown): v is OperationKey {
  return typeof v === 'string' && OPERATION_KEY_RE.test(v)
}

/** Fail-closed: throws on a malformed key instead of branding it. */
export function toOperationKey(raw: string): OperationKey {
  if (!isOperationKey(raw)) throw new TypeError('malformed operation key')
  return raw
}

/** Fail-closed: a route family is always an absolute path (optionally `#<protocol>`-marked). */
export function toRouteFamilyKey(raw: string): RouteFamilyKey {
  if (!raw.startsWith('/')) throw new TypeError('malformed route family key')
  return raw as RouteFamilyKey
}

/** Protocol-level unauthenticated persona aliases (persona-id sentinels, not target-app role names). */
const UNAUTHENTICATED_PERSONA_IDS: ReadonlySet<string> = new Set([
  'anonymous',
  'anon',
  'public',
  'unauthenticated',
  'guest',
])

/** True for an empty / whitespace-only / missing persona id or an unauthenticated alias (case-insensitive). */
export function isAnonymousPersona(name: string | undefined | null): boolean {
  const id = typeof name === 'string' ? name.trim().toLowerCase() : ''
  return id === '' || UNAUTHENTICATED_PERSONA_IDS.has(id)
}

/** Fail-closed: `null` for any anonymous persona id, else the id branded as authenticated. */
export function toAuthenticatedPersona(
  name: string | undefined | null,
): AuthenticatedPersona | null {
  return isAnonymousPersona(name) ? null : (name as AuthenticatedPersona)
}
