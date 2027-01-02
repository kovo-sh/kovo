/**
 * The digest a recorded snapshot keeps in place of a vault-attested custom auth header value (`layer: core`): the engine
 * writes it, and a host replay of the recorded request must never put it on the wire.
 */

/** Prefix of the digest a recorded snapshot keeps in place of a vault-attested custom auth header value. */
export const ATTESTED_AUTH_DIGEST_PREFIX = 'attested-sha256:'
