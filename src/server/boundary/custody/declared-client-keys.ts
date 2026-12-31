/**
 * Which vault needles are operator-declared public client keys (`loginConfig.apiKey`, `loginConfig.headers`). The vault
 * redacts them like a password, under the persona's own marker, but an application serves them to anyone: holding one
 * proves nobody's credential leaked. Labeled by value over the whole run, so a persona that merely holds another's
 * declared key (its browser stored it) is labeled too. A value that is also some persona's own secret stays a credential.
 */
import type { NamedSecret } from '../../redact.ts'
import type { ResolvedPersona } from './vault-types.ts'
import { createSecretNeedleBuilder, looksLikeCookieHeaderString } from './vault-secret-needles.ts'

interface PublicClientKeyNeedle extends NamedSecret {
  readonly disclosure: 'public_client_key'
}

export function isPublicClientKey(secret: NamedSecret): secret is PublicClientKeyNeedle {
  return 'disclosure' in secret && secret.disclosure === 'public_client_key'
}

/** `needles` of `personas`, each declared public client key labeled as one. */
export function withPublicClientKeysLabeled(
  needles: readonly NamedSecret[],
  personas: Iterable<ResolvedPersona>,
): NamedSecret[] {
  // The builder that made the needles splits these values too, so both sides hold the same forms.
  const declared = createSecretNeedleBuilder()
  const own = createSecretNeedleBuilder()
  for (const { secret, session, loginConfig } of personas) {
    for (const key of [loginConfig?.apiKey, loginConfig?.apikey])
      declared.addRaw('', key, 'primary_credential')
    for (const [name, value] of Object.entries(loginConfig?.headers ?? {}))
      declared.addHeader('', name, value, 'primary_credential')
    for (const value of [secret, session?.value]) {
      own.addRaw('', value, 'primary_credential')
      if (value && looksLikeCookieHeaderString(value))
        own.addCookieHeader('', value, 'primary_credential')
    }
  }
  const open = new Set(declared.values())
  for (const value of own.values()) open.delete(value)
  return needles.map(needle => {
    if (!open.has(needle.value)) return needle
    const labeled: PublicClientKeyNeedle = { ...needle, disclosure: 'public_client_key' }
    return labeled
  })
}
