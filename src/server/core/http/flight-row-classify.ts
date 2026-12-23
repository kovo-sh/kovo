/**
 * Structural Flight row shapes (pure, zero I/O). A bare navigation-directive row is an object whose ONLY substantive
 * member is a string that is strictly an absolute `http(s)://` URL or a root-relative `/...` path: its member name is
 * never read (no redirect-key vocabulary), and a bare word (`{"name":"alice"}`) is never resolved as a relative
 * reference, so ordinary data rows keep their data semantics. A mixed row is never a directive, but its navigation
 * members ({@link navigationMembers}) still bound it: an auth-sink member beside other payload is never served data.
 */

/** Absent / empty members carry no payload beside the directive (`null`, `''`, `[]`, `{}`). */
function isEmptyMember(value: unknown): boolean {
  if (value === null || value === undefined) return true
  if (typeof value === 'string') return value.trim().length === 0
  if (Array.isArray(value)) return value.length === 0
  return typeof value === 'object' && Object.keys(value).length === 0
}

const hasPrefixCI = (s: string, prefix: string): boolean =>
  s.slice(0, prefix.length).toLowerCase() === prefix

/** Strictly an absolute `http(s)://` URL or a root-relative path (never a network-path `//` / `/\` reference). */
function isNavigationReference(s: string): boolean {
  if (s.startsWith('/')) return s[1] !== '/' && s[1] !== '\\'
  if (!hasPrefixCI(s, 'http://') && !hasPrefixCI(s, 'https://')) return false
  return URL.canParse(s)
}

/** The navigation target of a bare directive row (`{"to":"/login"}`), else `null` (data rows, mixed rows, non-URLs). */
export function bareNavigationDirective(row: Readonly<Record<string, unknown>>): string | null {
  let target: string | null = null
  for (const value of Object.values(row)) {
    if (isEmptyMember(value)) continue
    if (target !== null || typeof value !== 'string') return null
    target = value.trim()
  }
  return target !== null && isNavigationReference(target) ? target : null
}

/** Every top-level string member that is strictly a navigation reference (member names are never read). */
export function navigationMembers(row: Readonly<Record<string, unknown>>): string[] {
  const targets: string[] = []
  for (const value of Object.values(row)) {
    if (typeof value !== 'string') continue
    const target = value.trim()
    if (isNavigationReference(target)) targets.push(target)
  }
  return targets
}
