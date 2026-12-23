/**
 * Pure confirmation-kernel leaf: the host-verified exchange witness brand and HTTP origin normalization.
 * Shared by the SCA oracle and by kernel modules inside the EvidenceView seal's import closure (`seal.ts`,
 * `wire-leaves.ts`, `support/observed-operation.ts`), so none of them imports `oracles/sca-corroborated-cve.ts`
 * and the oracle may import the seal without a runtime import cycle. Zero I/O, no kernel imports.
 */

/** Compile-time brand only: runtime custody is the `#sealed` private field (spread / descriptor clones never copy it). */
declare const HOST_VERIFIED_WITNESS_BRAND: unique symbol
const VALID_WITNESS_SOURCES: ReadonlySet<string> = new Set(['broker_transcript', 'proof_receipt'])
export const CONTROL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
const HEX_DIGEST_RE = /^[0-9a-f]{32,128}$/i

export interface HostVerifiedExchangeWitness {
  readonly [HOST_VERIFIED_WITNESS_BRAND]: true
  readonly signedExchangeId: string
  readonly verifiedBy: 'broker_transcript' | 'proof_receipt'
  readonly contentDigest?: string
}

export const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

/** Base whose constructor returns its argument, so a subclass's private field lands on that (plain) object. */
class StampTarget {
  constructor(target: object) {
    return target
  }
}

/**
 * Audit 16 C1: the witness brand is a private `#sealed` slot stamped onto the plain witness record (it stays a plain
 * `Object.prototype` record, as the seal's `frozenData` requires). `{ ...genuine, signedExchangeId: 'forged' }` and
 * descriptor clones never copy a private slot, so they fail the brand check; no module-level registry is mutated.
 */
class HostExchangeWitnessStamp extends StampTarget {
  readonly #sealed = true
  static stamp<T extends object>(record: T): T {
    new HostExchangeWitnessStamp(record)
    return record
  }
  static holds(value: object): boolean {
    return #sealed in value
  }
}

export function createHostVerifiedExchangeWitness(
  signedExchangeId: string,
  verifiedBy: 'broker_transcript' | 'proof_receipt' = 'broker_transcript',
  contentDigest?: string,
): HostVerifiedExchangeWitness {
  const id = cleanStr(signedExchangeId)
  if (!id || CONTROL_OR_SPACE_RE.test(id)) throw new TypeError('Invalid signedExchangeId.')
  if (!VALID_WITNESS_SOURCES.has(verifiedBy)) throw new TypeError('Invalid verifiedBy source.')
  const digest = contentDigest === undefined ? undefined : cleanStr(contentDigest).toLowerCase()
  if (digest !== undefined && !HEX_DIGEST_RE.test(digest))
    throw new TypeError('Invalid hex contentDigest.')
  const record = {
    signedExchangeId: id,
    verifiedBy,
    ...(digest !== undefined ? { contentDigest: digest } : {}),
  }
  return Object.freeze(HostExchangeWitnessStamp.stamp(record)) as HostVerifiedExchangeWitness
}

/** A genuine host-minted witness (its `#sealed` slot) whose fields are unchanged since minting (frozen). */
export function isHostVerifiedExchangeWitness(
  value: unknown,
): value is HostVerifiedExchangeWitness {
  if (value === null || typeof value !== 'object' || !HostExchangeWitnessStamp.holds(value))
    return false
  const r = value as Record<PropertyKey, unknown>
  if (
    r.contentDigest !== undefined &&
    (typeof r.contentDigest !== 'string' || !HEX_DIGEST_RE.test(r.contentDigest))
  )
    return false
  return (
    typeof r.signedExchangeId === 'string' &&
    r.signedExchangeId.trim().length > 0 &&
    !CONTROL_OR_SPACE_RE.test(r.signedExchangeId) &&
    typeof r.verifiedBy === 'string' &&
    VALID_WITNESS_SOURCES.has(r.verifiedBy)
  )
}

export function normalizeHttpOrigin(raw: unknown): string | null {
  const trimmed = cleanStr(raw)
  if (!trimmed || CONTROL_OR_SPACE_RE.test(trimmed)) return null
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return null
  }
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    !parsed.hostname ||
    parsed.username ||
    parsed.password
  )
    return null
  if ((parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) return null
  return parsed.origin.toLowerCase()
}
