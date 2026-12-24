/**
 * Arm-identity W1 R3 (systemic-7f3a7c1298 / c60-cd586bcd7f): the `HostFactLog` sealing rules for a recorded request
 * header plane and a recorded broker arm identity, kept beside the log so the log never reads an absent plane as an
 * observed empty one and never admits a rebuilt identity it could not verify.
 *
 * - Request header plane: `null` = unrecorded (an omitted plane, or a value that was not one string). Only a recorded
 *   map is an observed plane (`{}` = observed empty); a list or non-string value never silently drops one line.
 * - Rebuilt arm identity: admitted only from a transcript entry whose host signature VERIFIES under the rebuild's own
 *   key. A keyless rebuild never admits one (any recorded identity replays `unattested` / `fact_log_unbound`), whatever
 *   `hostSignature` string the entry carries.
 */
import { freezeHostArmIdentity, type HostArmIdentity } from './core/ports/arm-identity-port.ts'
import { RESERVED_PROTO_KEYS } from './core/js/proto-keys.ts'
import { verifyHostRecordSignature } from './kernel/invariants/crypto-forgery.ts'

type RequestHeaderPlane = Readonly<Record<string, string>>

/** A fact (or fact view) whose request header plane was recorded. */
export type WithRecordedRequestPlane<T extends { readonly requestHeaders: RequestHeaderPlane | null }> =
  T & { readonly requestHeaders: RequestHeaderPlane }

/** Whether `f`'s request header plane was recorded: an unrecorded one is `null`, never read as an empty `{}`. */
export const hasRecordedRequestPlane = <
  T extends { readonly requestHeaders: RequestHeaderPlane | null },
>(
  f: T,
): f is WithRecordedRequestPlane<T> => f.requestHeaders !== null

/**
 * A recorded request header plane, frozen, or `null` when it is unrecorded: an omitted (`null` / `undefined`) or
 * non-map plane, or any entry whose value is not one string (a list, a number), leaves the WHOLE plane unrecorded.
 */
export function freezeRequestHeaderPlane(headers: unknown): RequestHeaderPlane | null {
  if (headers === null || headers === undefined || typeof headers !== 'object') return null
  if (Array.isArray(headers)) return null
  const entries: [string, string][] = []
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== 'string') return null
    if (!RESERVED_PROTO_KEYS.has(k)) entries.push([k, v])
  }
  return Object.freeze(Object.fromEntries(entries))
}

/**
 * The response header plane keeps its observed-empty seal for an omitted plane (systemic-26b15aeae5 scoped the
 * unrecorded seal to the request plane: body framing and credit of json-only rebuilt fixtures are unchanged).
 */
export function freezeResponseHeaderPlane(
  headers: Readonly<Record<string, string>> | null | undefined,
): RequestHeaderPlane {
  const entries: [string, string][] = []
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v === 'string' && !RESERVED_PROTO_KEYS.has(k)) entries.push([k, v])
    }
  }
  return Object.freeze(Object.fromEntries(entries))
}

/**
 * COUNCIL-ARM-IDENTITY W1 (systemic-800c810898): a recorded arm identity re-decoded by the port's fail-closed codec into
 * a fresh deep-frozen copy (the fact never aliases the caller's object; a malformed record seals `unattested`).
 */
export const sealArmIdentity = (
  identity: Readonly<HostArmIdentity> | undefined,
): Readonly<HostArmIdentity> | undefined =>
  identity === undefined ? undefined : freezeHostArmIdentity(identity)

/** Whether two sealed identities are the same record (both absent, or the same codec-canonical value). */
export const sameSealedArmIdentity = (
  a: Readonly<HostArmIdentity> | undefined,
  b: Readonly<HostArmIdentity> | undefined,
): boolean => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)

/**
 * A rebuilt transcript entry's arm identity: admitted only when the rebuild HOLDS a signing key and the entry's host
 * signature verifies under it (`verifyHostRecordSignature`), then re-decoded by the port codec. A keyless rebuild, an
 * unsigned entry, or a signature that does not verify replays a recorded identity `unattested` (`fact_log_unbound`),
 * never as an attestation; an absent one stays absent (the fact log's unprojected reading).
 */
export function rebuiltArmIdentity(
  entry: Parameters<typeof verifyHostRecordSignature>[0],
  signingKey: string | undefined,
): Readonly<HostArmIdentity> | undefined {
  const raw: unknown = (entry as { readonly armIdentity?: unknown }).armIdentity
  if (raw === undefined) return undefined
  const verified =
    signingKey !== undefined && signingKey !== '' && verifyHostRecordSignature(entry, signingKey)
  return freezeHostArmIdentity(verified ? raw : { kind: 'unattested', reason: 'fact_log_unbound' })
}
