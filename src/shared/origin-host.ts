/**
 * Isomorphic URL → hostname helper shared by UI components.
 *
 * Inputs are server-normalized seeds/origins, so a non-absolute URL is not
 * repaired by a hand-rolled fallback parser: it yields '' and callers render
 * their own placeholder (e.g. `safeHostname(origin) || origin`).
 */
export function safeHostname(raw: string | undefined): string {
  return raw && URL.canParse(raw) ? new URL(raw).hostname : ''
}
