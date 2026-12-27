/**
 * The raw path-segment, persona + tenant and bound-operation helpers the tenancy oracles share.
 */

/** Non-empty path segments of a request target (query / fragment dropped). */
export const pathSegments = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
