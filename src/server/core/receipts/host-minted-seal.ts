/**
 * The checked constructor of a host-minted, HMAC-sealed stamp and its brand.
 */

declare const HOST_MINTED_BRAND: unique symbol

/** Cryptographically bound nonce, challenge, or secret material minted by the host. */
export type HostMinted<T> = Readonly<T> & { readonly [HOST_MINTED_BRAND]: 'host_minted' }

// @syntactic-regex: lexer FIPS 198-1 HMAC-SHA-256 hex tag
const HOST_MAC_HEX_RE = /^[0-9a-f]{64}$/i

/**
 * Checked kernel constructor for a host-minted, HMAC-SHA256-sealed stamp (`nonce-ledger.ts`). Rejects any value
 * without a 64-hex `mac` (fail-closed) and freezes it, so a host-minted stamp is never an unchecked cast.
 */
export function sealHostMintedMacStamp<T extends { readonly mac: string }>(
  stamp: T,
): HostMinted<T> {
  if (
    stamp === null ||
    typeof stamp !== 'object' ||
    typeof stamp.mac !== 'string' ||
    // @syntactic-regex: lexer FIPS 198-1 HMAC-SHA-256 hex tag
    !HOST_MAC_HEX_RE.test(stamp.mac)
  ) {
    throw new TypeError(
      'sealHostMintedMacStamp: host-minted stamp requires a 64-hex HMAC seal (fail-closed).',
    )
  }
  return (Object.isFrozen(stamp) ? stamp : Object.freeze({ ...stamp })) as HostMinted<T>
}
