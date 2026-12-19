/**
 * Sibling-mint escrow of a single-session persona: an isolated sibling login evicts the shared session, so the shared
 * persona adopts the sibling's freshly minted credential instead of re-logging in (which would evict the sibling
 * again). Carrier-generic: a cookie session, a bearer `Authorization` token or a custom auth header all escrow the same
 * way — the minted value of the shared carrier's own header, unwrapped to the carrier's stored form.
 */
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type { AdoptablePersonaCarrier } from './persona-credential-carrier.ts'

/**
 * The credential the sibling login minted on the shared persona's carrier header (case-insensitive), in the carrier's
 * stored form (a bearer carrier stores the bare token); `null` when the mint carries no such credential or a bearer
 * carrier's minted value is not a bearer token.
 */
export function siblingMintedCredential(
  carrier: AdoptablePersonaCarrier,
  mintedHeaders: NonNullable<HeaderBag>,
): string | null {
  const raw = headerCI(mintedHeaders, carrier.header)
  if (!raw) return null
  if (!carrier.bearer) return raw
  return bearerToken68(raw)
}
