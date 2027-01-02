/**
 * The kernel's one reading of the idempotency keys a request carries. A server answers a used key from its store and
 * runs nothing, so a refusal or an acceptance is a request's own only when no earlier request carried one of its keys.
 * An API may take the key as a header, a query parameter or a body member, so every plane is read, and an unread plane is
 * never "no key".
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { queryValues } from './resource-identity.ts'

type HeaderPlane = Readonly<Record<string, string>> | null | undefined
/** The recorded planes of one request; `body.value` is the decoded body (`undefined`: none was sent). */
export interface RequestKeyPlanes {
  readonly headers: HeaderPlane
  readonly target: string
  readonly body: { readonly kind: 'read'; readonly value: unknown } | { readonly kind: 'unread' }
}

/** A header, parameter or member whose name speaks of idempotency (`Idempotency-Key`, `idempotency_key`), name folded. */
export const namesIdempotency = (name: string): boolean => name.toLowerCase().includes('idempoten')
/** The headers of one plane that speak of idempotency (`Idempotency-Key`, `Idempotent-Replayed`). */
export const idempotencyHeaders = (plane: HeaderPlane): string[] =>
  Object.entries(plane ?? {}).flatMap(([name, value]) => (namesIdempotency(name) ? [value] : []))
/** The key(s) one value carries, by a loose reading: list members, bare or quoted, letter case apart. */
export const keysIn = (value: string): string[] =>
  value.split(',').map(k => k.replaceAll('"', '').trim().toLowerCase())

/**
 * Every scalar a decoded body holds at or below a member that speaks of idempotency, at any depth (`idempotency_key: k`,
 * `idempotency: { key: k }`). `null`: the walk was cut, so an unseen member may hold one.
 */
export function idempotencyScalars(body: unknown): string[] | null {
  const found: string[] = []
  let whole = true
  const collect = leafVisitor(value => void found.push(String(value)))
  const members = leafVisitor(() => undefined, {
    onEntry: (name, value) => {
      if (!namesIdempotency(name)) return 'descend'
      if (walkJsonBounded(value, collect).kind !== 'complete') whole = false
      return 'skip'
    },
  })
  return walkJsonBounded(body, members).kind === 'complete' && whole ? found : null
}

/**
 * Every idempotency key a request carries, in any plane. `null`: an unrecorded header plane, a header value that is no
 * text, or a query or body with no single whole reading may hide one.
 */
export function requestIdempotencyKeys(r: RequestKeyPlanes): ReadonlySet<string> | null {
  const query = queryValues(r.target)
  if (!r.headers || r.body.kind === 'unread' || query === null) return null
  const sent = idempotencyScalars(r.body.value),
    held: readonly unknown[] = idempotencyHeaders(r.headers)
  const texts = held.filter(v => typeof v === 'string')
  if (sent === null || texts.length !== held.length) return null
  const asked = [...query].flatMap(([name, values]) => (namesIdempotency(name) ? values : []))
  return new Set([...texts, ...asked, ...sent].flatMap(keysIn))
}
