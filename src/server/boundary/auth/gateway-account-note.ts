/**
 * What the check of an account says when the lab's gateway takes the tokens of one user alone (`custody/lab-gateway.ts`) and this
 * account has none that may go there: a scan then never asks that address as this account, and nobody would notice.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { buildPersonaHeader } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'

/** One sentence, or null when the account asks there as itself, or has no such address. Names nobody and holds no token. */
export function notAtGateway(persona: ResolvedPersona): string | null {
  const { labGateway: gateway, originAllowlist, session, authKind } = persona
  if (gateway?.tokens.kind !== 'audience' || !originAllowlist.includes(gateway.origin)) return null
  if (buildPersonaHeader(persona, requireCanonicalOrigin(gateway.origin)) !== null) return null
  const { issuer, audience } = gateway.tokens
  const why =
    authKind === 'login' && session?.signedInAs === undefined
      ? `its sign-in named no single user of ${issuer}, so Kovo cannot tell whose token it would send`
      : `it has no token that ${issuer} gave this user for ${audience}`
  return `No request of a scan goes to ${gateway.origin} as this account, because ${why}.`
}
