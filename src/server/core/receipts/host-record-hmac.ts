/**
 * The HMAC-SHA256 signature over one host-recorded transcript record: canonical JSON of every field except the signature.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

// @syntactic-regex: lexer FIPS 180-4 SHA-256 hex digest
export const SHA256_RE = /^[0-9a-f]{64}$/

// --- Host-record HMAC integrity (CO-S2: only the root `hostSignature` is unsigned; nested ones are MAC-bound) ---

/** One host record (an exchange entry, or an OOB / browser / poll record) and the slot its own signature leaves out. */
type HostSignedFields = ({ readonly exchangeId: string } | { readonly id: string }) & {
  readonly hostSignature?: string
}

export const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')
function canonicalStringify(value: unknown, isRecordRoot = false): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(v => canonicalStringify(v)).join(',')}]`
  return `{${Object.entries(value as Record<string, unknown>)
    .filter(([k, v]) => !(isRecordRoot && k === 'hostSignature') && v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
    .join(',')}}`
}
export const signHostRecord = <R extends HostSignedFields>(record: R, signingKey: string): string =>
  createHmac('sha256', signingKey).update(canonicalStringify(record, true), 'utf8').digest('hex')
/** Constant-time HMAC verification of a host-signed transcript record (fails closed on absent/malformed signatures). */
export function verifyHostRecordSignature<R extends HostSignedFields>(
  record: R,
  signingKey: string,
): boolean {
  // @syntactic-regex: lexer FIPS 180-4 SHA-256 hex digest
  if (!record.hostSignature || !SHA256_RE.test(record.hostSignature.toLowerCase())) return false
  const expected = Buffer.from(signHostRecord(record, signingKey), 'hex'),
    actual = Buffer.from(record.hostSignature.toLowerCase(), 'hex')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}
