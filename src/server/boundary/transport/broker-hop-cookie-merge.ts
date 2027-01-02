/**
 * The ONE jar + vault cookie merge of a brokered hop (pure), shared by the HTTP hop (`bindHopCookies`) and the WebSocket
 * upgrade (`bindWsUpgradeCredentials`), so both transports of one persona present the same session.
 */
import type { ResolvedBrokerPersonaHeaders } from '../../broker-session-isolation.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import {
  type CookieSlotScope,
  mergeJarAndVaultCookieMaps,
  moreSpecificCookiePath,
  selectEligibleJarCookies,
  selectVaultHopCookies,
  type VaultCookieScope,
  type VaultHopCookies,
  vaultCookieScopeOf,
} from './broker-hop-cookies.ts'
import { jarCookieSupersedesVault, personaVaultUpdatedAtMs } from './broker-jar-cookies.ts'
import type { JarCookieEntry } from './broker-jar-types.ts'

/** Jar + vault cookie merge result for one hop. */
export interface HopCookieBinding {
  mergedCookies: Map<string, string>
  jarCookieNames: string[]
  vaultCookieNames: string[]
}

/** The vault cookies one exchange may present, and the custody scopes that say where each rides. */
export interface VaultCookieCredential {
  /** The persona credential's own `Cookie` header (`undefined`: none). */
  readonly personaCookieRaw: string | undefined
  readonly persona: ResolvedPersona | undefined
  /** The login the hop rides: the shared persona session or an isolated one. */
  readonly login: Pick<
    ResolvedBrokerPersonaHeaders,
    'isolatedKey' | 'isolatedCookieScopes' | 'isolatedMintedAt'
  >
}

export interface HopCookieMergeInput extends VaultCookieCredential {
  readonly jarCookies: readonly JarCookieEntry[]
  /** When a re-auth last replaced the credential the jar pairs with (`0`: never). */
  readonly jarVaultRefreshedAtMs: number
  readonly url: URL
  readonly isCrossSiteHop: boolean
  readonly activeMethod: string
}

/** Every cookie the vault holds of `login`, in the scope it was issued with. */
export const loginCookieScopes = (
  persona: ResolvedPersona | undefined,
  login: VaultCookieCredential['login'],
): readonly VaultCookieScope[] =>
  login.isolatedKey === null
    ? (persona?.session?.bundle?.cookies ?? []).map(vaultCookieScopeOf)
    : login.isolatedCookieScopes

/** The vault cookies a request to `pathname` presents (`selectVaultHopCookies` over the login's own scopes). */
export function vaultCookiesAt(
  { personaCookieRaw, persona, login }: VaultCookieCredential,
  pathname: string,
): VaultHopCookies {
  return selectVaultHopCookies(personaCookieRaw, loginCookieScopes(persona, login), { pathname })
}

/**
 * The vault credential wins over a colliding jar cookie unless the server rotated that very vault value since
 * (`jarCookieSupersedesVault`). Both planes send only cookies whose path reaches `url`, and a vault cookie at a longer
 * path is never superseded by a shorter-path jar entry (RFC 6265 §5.4).
 */
export function mergeHopCookies(input: HopCookieMergeInput): {
  readonly binding: HopCookieBinding
  readonly vaultCookies: Map<string, string>
  readonly vaultCookieScopes: ReadonlyMap<string, CookieSlotScope>
  readonly personaUpdatedAtMs: number
} {
  const { jarCookies, persona, login, url, isCrossSiteHop, activeMethod } = input
  const vault = vaultCookiesAt(input, url.pathname)
  const personaUpdatedAtMs = Math.max(personaVaultUpdatedAtMs(persona), login.isolatedMintedAt)
  const binding = mergeJarAndVaultCookieMaps({
    jarCookieByName: selectEligibleJarCookies({
      ...{ cookies: jarCookies, url, isCrossSiteHop, activeMethod },
    }),
    vaultCookies: vault.cookies,
    supersedes: (entry, vaultVal) =>
      !moreSpecificCookiePath(
        vault.scopeByName.get(entry.cookie.name)?.path ?? '/',
        entry.cookie.path,
      ) &&
      jarCookieSupersedesVault(entry, vaultVal, personaUpdatedAtMs, input.jarVaultRefreshedAtMs),
  })
  return {
    ...{ binding, personaUpdatedAtMs },
    ...{ vaultCookies: vault.cookies, vaultCookieScopes: vault.scopeByName },
  }
}
