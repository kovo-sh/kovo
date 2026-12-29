/**
 * An account nobody has, in the form of a real one: the headers a real account's credential rides in, with made-up values
 * (`made-up-credential.ts`). The broker sends it like any account, to the real one's own origins only, under a handle of its
 * own: a cookie the app sets or clears in its answer never reaches the real session.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { NamedSecret } from '../../redact.ts'
import { buildPersonaHeader, buildPersonaSecretNeedles } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import { custodyHeaderMap } from '../custody/vault-bundle.ts'
import type { CredentialPlace } from '../custody/vault-types.ts'
import { ridesAt } from './credential-place.ts'
import { hasDigit, madeUpHeaderLike, madeUpAccountValue } from './made-up-credential.ts'
import { bearerCredentialShape } from './persona-token-discovery.ts'

export interface MadeUpAccount {
  readonly persona: ResolvedPersona
  /** Its values under the real account's placeholder: an app that repeats either one back answers both alike. */
  readonly secrets: readonly NamedSecret[]
}

/** A cookie value that is a word (`de`, `dark`): beside a cookie that may be a session it is a preference. */
const isWord = (value: string): boolean => value.length < 16 && !hasDigit(value)

/** The same cookies with made-up values; a word stays when another cookie can be the session. */
function madeUpCookies(header: string): string {
  const cookies = header.split(';').map(cookie => {
    const at = cookie.indexOf('=') + 1
    return { name: cookie.slice(0, at), value: cookie.slice(at).trim() }
  })
  const onlyWords = cookies.every(({ value }) => isWord(value))
  return cookies
    .map(({ name, value }) =>
      value === '' || (isWord(value) && !onlyWords)
        ? name + value
        : name + madeUpAccountValue(value),
    )
    .join(';')
}

/**
 * The made-up twin of `persona` on `origin`, with the credentials the real one sends to the same page (`place`) and no other;
 * null when no credential of it is sent there. A header beside the credential
 * (a tenant, a version) is made up only when it looks like one itself: a changed tenant may be refused for being unknown,
 * which would say nothing about the token.
 */
export function madeUpAccountOf(
  persona: ResolvedPersona,
  origin: CanonicalOrigin,
  place: CredentialPlace,
): MadeUpAccount | null {
  const sent = Object.entries(buildPersonaHeader(persona, origin) ?? {}).filter(([name]) =>
    ridesAt(place, name),
  )
  const routing = new Set(Object.keys(persona.routingHeaders ?? {}).map(n => n.toLowerCase()))
  const own = [persona.headerName, persona.session?.headerName].map(n => n?.toLowerCase())
  const candidates = sent.filter(([name]) => !routing.has(name.toLowerCase()))
  const credentials = candidates.filter(([name, value]) => {
    const lower = name.toLowerCase()
    const isCredential = lower === 'cookie' || lower === 'authorization' || own.includes(lower)
    return isCredential || bearerCredentialShape(value) !== null
  })
  // When no header looks like the credential, any of them may be it.
  const replaced = credentials.length > 0 ? credentials : candidates
  const made = replaced.map(([name, value]): [string, string] => [
    name,
    name.toLowerCase() === 'cookie' ? madeUpCookies(value) : madeUpHeaderLike(value),
  ])
  const [first, ...rest] = made
  if (first === undefined) return null
  const twin: ResolvedPersona = {
    ...{ id: persona.id, handle: `${persona.handle}:made-up`, roleLabel: '', canaryMarkers: [] },
    ...{ originAllowlist: persona.originAllowlist, authKind: 'header' },
    ...{ headerName: first[0], secret: first[1] },
    extraHeaders: custodyHeaderMap(Object.fromEntries(rest)),
    routingHeaders: custodyHeaderMap(
      Object.fromEntries(sent.filter(header => !replaced.includes(header))),
    ),
  }
  const placeholderFor = () => `[persona:${persona.handle}:secret]`
  const secrets = buildPersonaSecretNeedles(new Map([[twin.handle, twin]]), { placeholderFor })
  return { persona: twin, secrets }
}
