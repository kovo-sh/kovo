/**
 * What a `Set-Cookie` did to the persona's vault cookie of its name. Two readers need two different facts, so the jar
 * entry states both (`JarVaultWrite`): the cookie merge asks which vault value the browser no longer holds, and the arm
 * identity asks whether the cookie that took its place is known to be the persona's.
 */
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { vaultCookiesAt } from './broker-hop-cookie-merge.ts'
import type { JarCookieEntry, JarVaultWrite } from './broker-jar-types.ts'
import { tokenAloneHeaders } from './broker-token-alone.ts'

/**
 * Whether the hop sent a jar cookie that took a vault cookie's place on an answer to a request that did not present the
 * login. The app may have opened a visitor's session there, so the hop may be signed out whatever else it carries.
 */
export function sendsUnprovenCookie(lineage: ExchangeHopState['hopCookieLineage']): boolean {
  if (lineage === null) return false
  const { binding, eligibleJarEntries } = lineage
  return binding.jarCookieNames.some(name =>
    (eligibleJarEntries.get(name) ?? []).some(
      ({ cookie, vaultWrite }) =>
        vaultWrite.kind === 'unproven' && cookie.value === binding.mergedCookies.get(name),
    ),
  )
}

/** The `JarVaultWrite` of each cookie the hop's answer sets, by its name and path. */
export function vaultWritesOf(
  s: Pick<
    ExchangeHopState,
    | 'replaceableLogin'
    | 'loginRide'
    | 'vaultCookies'
    | 'hopCookieLineage'
    | 'personaHeaders'
    | 'wireCredentialProvenance'
  >,
): (cookie: Pick<JarCookieEntry['cookie'], 'name' | 'path'>) => JarVaultWrite {
  const { replaceableLogin: login, vaultCookies } = s
  const unproven = sendsUnprovenCookie(s.hopCookieLineage)
  const rode = new Set(s.wireCredentialProvenance.vaultHeaderNames)
  const sent = Object.entries(s.personaHeaders ?? {}).filter(([name]) =>
    rode.has(name.toLowerCase()),
  )
  // A routing header of the persona rides too, and signs nobody in.
  const tokenRode = tokenAloneHeaders(Object.fromEntries(sent), login?.persona) !== undefined
  const presentsLogin = s.loginRide === 'whole' && (vaultCookies.size > 0 || tokenRode)
  return ({ name, path }) => {
    // The vault value a write replaces is the one riding its own `Path`: a `Path=/api` rotation answered by
    // `/auth/refresh` supersedes the `/api` vault cookie that request never carried.
    const atPath = login === null ? undefined : vaultCookiesAt(login, path).cookies.get(name)
    const vaultValue = atPath ?? vaultCookies.get(name)
    if (vaultValue === undefined) return { kind: 'none' }
    const isPersonas = presentsLogin || vaultCookies.get(name) === vaultValue
    return { kind: isPersonas && !unproven ? 'renewed' : 'unproven', vaultValue }
  }
}
