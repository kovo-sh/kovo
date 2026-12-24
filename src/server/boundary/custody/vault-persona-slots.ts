/**
 * Host-custodied credential slots of one run-approved vault persona (C92 `user.secret` / `persona_login`). A slot names a
 * FIELD of the persona's stored credential record (the 0600 credential file + its login config), never a guess over
 * header names or values:
 *  - `password` / `email`: the credential-login file (`authKind: 'login'`, not a captured browser session);
 *  - `secret`: a static persona's stored credential (`cookie` / `bearer` / `header`);
 *  - `apiKey`: the login config's operator-declared public client key.
 * A slot the record does not hold is `null` (the caller fails closed); the value never leaves host custody except as a
 * wire substitution on the persona's own origins (`personaVaultOrigins`).
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isBrowserSessionConfig } from './vault-types.ts'
import type { ResolvedPersona } from './vault-types.ts'

export type PersonaVaultSlot = 'password' | 'email' | 'secret' | 'apiKey'

const PERSONA_VAULT_SLOTS: readonly PersonaVaultSlot[] = ['password', 'email', 'secret', 'apiKey']

function parseVaultSlot(raw: string): PersonaVaultSlot | null {
  return PERSONA_VAULT_SLOTS.find(slot => slot === raw) ?? null
}

const nonEmpty = (value: string | undefined | null): string | null =>
  typeof value === 'string' && value.length > 0 ? value : null

/** The raw value of `slot` in `persona`'s vault record, `null` when the record holds none (fail closed). */
export function personaVaultSlotValue(persona: ResolvedPersona, rawSlot: string): string | null {
  const slot = parseVaultSlot(rawSlot)
  if (slot === null) return null
  const credentialLogin =
    persona.authKind === 'login' && !isBrowserSessionConfig(persona.loginConfig)
  switch (slot) {
    case 'password':
      return credentialLogin ? nonEmpty(persona.secret) : null
    case 'email':
      return credentialLogin ? nonEmpty(persona.loginConfig?.email) : null
    case 'secret':
      return persona.authKind === 'login' ? null : nonEmpty(persona.secret)
    case 'apiKey':
      return nonEmpty(persona.loginConfig?.apiKey ?? persona.loginConfig?.apikey)
    default:
      return assertNever(slot)
  }
}

/**
 * The persona's enrolled TOTP seed, `null` when its record holds none. Deliberately no `PersonaVaultSlot`: a script may
 * send a step-up code (`factor-custody.ts`), never the seed itself.
 */
export function personaTotpSeed(persona: ResolvedPersona): string | null {
  return nonEmpty(persona.loginConfig?.totpSeed)
}

const originOf = (raw: string): string | null =>
  URL.canParse(raw) ? new URL(raw).origin.toLowerCase() : null

/**
 * Origins a persona's vault values may be substituted onto: its operator origin allowlist plus its login URL's origin,
 * intersected with the run's approved origins (an empty intersection refuses every substitution).
 */
export function personaVaultOrigins(
  persona: ResolvedPersona,
  runOrigins: readonly string[],
): ReadonlySet<string> {
  const declared = [...persona.originAllowlist, persona.loginConfig?.loginUrl ?? '']
    .map(originOf)
    .filter((o): o is string => o !== null)
  const approved = new Set(runOrigins.map(originOf).filter((o): o is string => o !== null))
  return new Set(declared.filter(o => approved.has(o)))
}
