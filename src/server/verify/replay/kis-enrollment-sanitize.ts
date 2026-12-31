/**
 * KIS sanitization digest alignment for `cross_account_enrollment` scenario capsules (`layer: verify`).
 *
 * `sanitizeExchangePlanes` seals wire credential values in headers and bodies to equality-preserving fingerprints.
 * When the live round's `custody.tokenDigestSha256` or `mechanism.brokerDerivedDecoyDigest` matched the live wire
 * token before sanitization, re-hash the corresponding sanitized wire token so offline replay stays verdict-identical;
 * a live mismatch stays untouched (fail closed).
 */
import { createHash } from 'node:crypto'
import { parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import type { CrossAccountEnrollmentInput } from '../../kernel/index.ts'

const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')

function headerTokenOf(
  input: CrossAccountEnrollmentInput,
  exchangeId: string,
  headerName: string,
): string | null {
  const arm = input.transcript.find(x => x.exchangeId === exchangeId)
  if (!arm?.requestHeaders) return null
  const lower = headerName.toLowerCase()
  const entry = Object.entries(arm.requestHeaders).find(([k]) => k.toLowerCase() === lower)
  const raw = typeof entry?.[1] === 'string' ? entry[1] : null
  if (raw === null) return null
  if (lower !== 'authorization' && lower !== 'proxy-authorization') return raw
  const parsed = parseAuthCredentials(raw)
  return parsed !== null && 'token68' in parsed ? parsed.token68 : raw
}

/** Re-align digest commitments on a sanitized `cross_account_enrollment` input (fail closed on live mismatch). */
export function sanitizeEnrollmentScenario(
  raw: CrossAccountEnrollmentInput,
  sanitized: CrossAccountEnrollmentInput,
): CrossAccountEnrollmentInput {
  let custody = sanitized.custody
  if (raw.custody.kind === 'header_token' && custody.kind === 'header_token') {
    const liveToken = headerTokenOf(raw, raw.enrolled.me.exchangeId, raw.custody.headerName)
    const sanToken = headerTokenOf(sanitized, sanitized.enrolled.me.exchangeId, custody.headerName)
    if (
      liveToken !== null &&
      sanToken !== null &&
      sha256Hex(liveToken) === raw.custody.tokenDigestSha256
    )
      custody = { ...custody, tokenDigestSha256: sha256Hex(sanToken) }
  }
  let mechanism = sanitized.mechanism
  if (
    (mechanism.kind === 'direct_presented' || mechanism.kind === 'holder_presented') &&
    raw.mechanism.kind === mechanism.kind
  ) {
    const decoyId =
      mechanism.kind === 'holder_presented'
        ? mechanism.postEnrollmentDecoy.privateRead.exchangeId
        : sanitized.factor.kind === 'issuer_served'
          ? sanitized.factor.postEnrollmentDecoy.privateRead.exchangeId
          : null
    if (decoyId !== null) {
      const liveDecoy = headerTokenOf(raw, decoyId, raw.mechanism.headerName)
      const sanDecoy = headerTokenOf(sanitized, decoyId, mechanism.headerName)
      if (
        liveDecoy !== null &&
        sanDecoy !== null &&
        sha256Hex(liveDecoy) === raw.mechanism.brokerDerivedDecoyDigest
      )
        mechanism = { ...mechanism, brokerDerivedDecoyDigest: sha256Hex(sanDecoy) }
    }
  }
  return custody === sanitized.custody && mechanism === sanitized.mechanism
    ? sanitized
    : { ...sanitized, custody, mechanism }
}
