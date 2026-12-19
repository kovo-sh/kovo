/**
 * `user.secret(slot)` placeholder custody (`layer: verify`): the ONE resolver of registered vault placeholders in a
 * script-built text carrier, shared by `user.loginAs` external-flow sends (`prove-auth-handshake.ts`) and
 * `user.newPage()` fills (`prove-playwright-page-io.ts`). A placeholder resolves only at a wire origin the persona's
 * vault login is registered on (`personaLoginOrigins`) and only while the vault holds the slot; anything else refuses
 * the whole carrier (fail closed: no partial substitution). Every resolved value returns as a `NamedSecret` carrying
 * its stable `[redacted:kovo.secret:<persona>:<slot>]` label, which the caller masks on every egress.
 */
import type { NamedSecret } from '../../redact.ts'

/** The round's placeholder registry and the vault port it resolves through (an `AuthHandshakeSession` is one). */
export interface SecretPlaceholderCustody {
  readonly placeholders: ReadonlyMap<string, { readonly persona: string; readonly slot: string }>
  readonly port: {
    /** Origins a persona's vault login is registered on (the only origins its placeholders resolve at). */
    readonly personaLoginOrigins: (persona: string) => ReadonlySet<string>
    /** Raw vault secret of a persona slot, `null` when the vault holds none. */
    readonly vaultSecret: (persona: string, slot: string) => string | null
  }
}

export type SecretResolution =
  | { readonly kind: 'resolved'; readonly text: string; readonly used: readonly NamedSecret[] }
  | { readonly kind: 'refused'; readonly reason: 'secret_foreign_origin' }

const secretLabel = (persona: string, slot: string): string =>
  `[redacted:kovo.secret:${persona}:${slot}]`

/** Whether `text` carries any registered placeholder (a carrier that may never hold one fails closed on it). */
export function holdsSecretPlaceholder(custody: SecretPlaceholderCustody, text: string): boolean {
  for (const placeholder of custody.placeholders.keys()) if (text.includes(placeholder)) return true
  return false
}

/** `text` with every registered placeholder replaced by its stable label (a transcript / log form; never a value). */
export function labelSecretPlaceholders(custody: SecretPlaceholderCustody, text: string): string {
  let out = text
  for (const [placeholder, { persona, slot }] of custody.placeholders)
    if (out.includes(placeholder)) out = out.split(placeholder).join(secretLabel(persona, slot))
  return out
}

/** Resolve every registered placeholder `text` carries for a send to `origin` (module doc). */
export function resolveSecretPlaceholders(
  custody: SecretPlaceholderCustody,
  text: string,
  origin: string,
): SecretResolution {
  let out = text
  const used: NamedSecret[] = []
  for (const [placeholder, { persona, slot }] of custody.placeholders) {
    if (!text.includes(placeholder)) continue
    if (!custody.port.personaLoginOrigins(persona).has(origin))
      return { kind: 'refused', reason: 'secret_foreign_origin' }
    const value = custody.port.vaultSecret(persona, slot)
    if (value === null) return { kind: 'refused', reason: 'secret_foreign_origin' }
    used.push({ placeholder: secretLabel(persona, slot), value })
    out = out.split(placeholder).join(value)
  }
  return { kind: 'resolved', text: out, used }
}
