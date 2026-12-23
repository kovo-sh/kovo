/**
 * Host-side CSRF / form-nonce token attestation through the broker secret registry.
 *
 * The broker registers every anti-forgery token it observes on the wire as a run secret BEFORE any recorded body is
 * redacted, so stored transcripts show the token as its registry placeholder, never the plaintext. The placeholder label
 * carries a SHA-256 digest of the observed value (`[redacted:csrf:<session>:<name>#sha256-<hex>]`): a verifier can attest
 * that the target issued a token a request later presents (digest equality) without any transcript storing the secret.
 */
import { createHash } from 'node:crypto'

/** Digest of a broker-observed anti-forgery token value: the full SHA-256 hex (never the value itself). */
export function csrfTokenDigest(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

/** Broker secret-registry label for an anti-forgery token: its redaction placeholder attests the value's digest. */
export function brokerCsrfSecretLabel(session: string, name: string, value: string): string {
  // `#sha256-` (no `:` / `=` separator): the heuristic key-value scrubber never re-redacts the digest inside markup.
  return `csrf:${session}:${name}#sha256-${csrfTokenDigest(value)}`
}

// @syntactic-regex: redaction `[redacted:csrf:<name>#sha256-<hex>]` — broker CSRF placeholder
const ATTESTED_CSRF_PLACEHOLDER_RE = /^\[redacted:csrf:[^\]]*#sha256-([0-9a-f]{64})\]$/

/** The attested digest when `text` is exactly a broker CSRF-token redaction placeholder, else `null`. */
export function attestedCsrfDigestOf(text: string): string | null {
  return ATTESTED_CSRF_PLACEHOLDER_RE.exec(text)?.[1] ?? null
}

/** One anti-forgery token value the shared H1/H2 carrier binder presents on a hop, under the carrier name it rides. */
export interface CsrfCarrierPresentation {
  readonly name: string
  readonly value: string
}

/**
 * Secret-registry entries for every token one hop presents (header, urlencoded / multipart form field, JSON key): one
 * entry per distinct value, labelled under the PRINCIPAL's jar session by the first carrier name that presents it, so
 * a multi-token form's field token and its header token are attested alike on every transport, and one principal's
 * token is never attested under another principal's session.
 */
export function csrfCarrierSecretEntries(
  session: string,
  presented: readonly CsrfCarrierPresentation[],
): Array<{ readonly label: string; readonly value: string }> {
  const entries = new Map<string, string>()
  for (const { name, value } of presented)
    if (!entries.has(value)) entries.set(value, brokerCsrfSecretLabel(session, name, value))
  return [...entries].map(([value, label]) => ({ label, value }))
}
