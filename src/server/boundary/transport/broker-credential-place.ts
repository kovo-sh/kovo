/**
 * Where a brokered request learns which of its persona's credentials it carries (`../auth/credential-place.ts`): the one
 * choice every HTTP hop and WebSocket upgrade makes, whether a sign-in check or a scan sends it.
 */
import { createHash } from 'node:crypto'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type { CredentialPlaces, KnownPlace } from '../auth/credential-place.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { vaultCookiesAt, type VaultCookieCredential } from './broker-hop-cookie-merge.ts'

/** The persona's own shared session, as {@link hopPlace} reads its cookies. */
export const SHARED_LOGIN: VaultCookieCredential['login'] = {
  isolatedKey: null,
  isolatedCookieScopes: [],
  isolatedMintedAt: 0,
}

/** An account's page, and the run whose answers about it count: a sign-in check outside any scan names that key itself. */
export interface RunPage {
  readonly runKey: string
  readonly persona: ResolvedPersona
  readonly url: URL
}

/** The place of a `method` request to `url` with `headers`; null when only one of the two reaches it: there is no choice. */
export function hopPlace(
  places: CredentialPlaces,
  at: {
    readonly runKey: string
    readonly persona: ResolvedPersona | undefined
    readonly method: string
    readonly url: URL
  },
  headers: HeaderBag,
  login: VaultCookieCredential['login'],
): KnownPlace | null {
  const { runKey, persona, method, url } = at
  if (persona === undefined || headerCI(headers, 'authorization') === '') return null
  const credential = { personaCookieRaw: headerCI(headers, 'cookie') || undefined, persona, login }
  if (vaultCookiesAt(credential, url.pathname).cookies.size === 0) return null
  return places.at(runKey, persona, method, url)
}

/** One set of credential headers, so the app is asked again only when they changed. */
export const credentialDigest = (headers: HeaderBag): string =>
  createHash('sha256')
    .update(JSON.stringify(Object.entries(headers ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))))
    .digest('hex')
