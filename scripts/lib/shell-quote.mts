/** POSIX single-quoting of one shell word (`'` → `'\''`). Dependency-free: the one implementation every caller shares. */
export function shellQuote(value: unknown): string {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}
