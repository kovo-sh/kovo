/** Strict field parsers shared by the sign-off ledger's record kinds (pending-signoffs.mts, audit-deliveries.mts). */

/** Validation / state-transition failure: the CLI reports it as a usage error (exit 2) and writes nothing. */
export class SignoffLedgerError extends Error {}

export const fail = (msg: string): never => {
  throw new SignoffLedgerError(msg)
}

/** A non-empty, non-whitespace string (trimmed); `what` names the field in the error. */
export function signoffSlug(v: unknown, what: string): string {
  return typeof v === 'string' && v.trim() ? v.trim() : fail(`${what} must be a non-empty string`)
}
export const iso = (v: unknown, what: string): string =>
  typeof v === 'string' && Number.isFinite(Date.parse(v)) ? v : fail(`${what} must be an ISO time`)
export const nullable = <T,>(v: unknown, parse: (x: unknown) => T): T | null =>
  v === null ? null : parse(v)

export function rejectUnknownKeys(raw: Record<string, unknown>, keys: readonly string[]): void {
  const unknown = Object.keys(raw).filter(k => !keys.includes(k))
  if (unknown.length) fail(`unknown key(s) ${unknown.join(', ')}`)
}
