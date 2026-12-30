/**
 * The `KovoPersonaId` declaration of `kovo.d.ts` (`layer: verify`), kept apart from the static SDK text because it is the
 * ONE declaration a run binds:
 *   - `run`: the run's roster ids as a closed literal union (plus the anonymous aliases and the ids a round's own
 *     sign-ins register), so `kovo.user('allice')` and `kovo.users.allice` are type errors before any request. Rendered only into the run-shared
 *     plane's `kovo-sdk/kovo.d.ts` and the preflight program, never into a prompt (the KV-cached head stays per-run free);
 *   - `unbound`: no run to read (generated docs, evals): any string.
 */
import { ANONYMOUS_PERSONA, AUTH_HANDSHAKE_PERSONA_PREFIX } from './persona-aliases.ts'
import { bindsAsUsersKey } from './prove-users-slot-guard.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { unionOf } from './sdk-surface-types.ts'

/** Whose personas `KovoPersonaId` names. */
export type KovoPersonaBinding =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'run'; readonly ids: readonly string[] }

export const UNBOUND_PERSONAS: KovoPersonaBinding = Object.freeze({ kind: 'unbound' })

/** The spellings `canonicalPersonaId` resolves to the unauthenticated persona. */
const ANONYMOUS_IDS = ['anonymous', 'anon', 'unauthenticated'] as const

/** The `KovoPersonaId` declaration lines of `binding` (deterministic: roster order never matters). */
export function personaIdDeclaration(binding: KovoPersonaBinding): string {
  switch (binding.kind) {
    case 'unbound':
      return [
        "/** A persona id (`kovo.personas[i].id`) or `'anonymous'`; it is ALWAYS the 1st argument, before the url. */",
        'type KovoPersonaId = string',
      ].join('\n')
    case 'run':
      return [
        "/** This run's persona ids (`kovo.personas[i].id`; the same list is `/kovo-shared/personas.json`). */",
        `type KovoRosterPersonaId = ${unionOf([...binding.ids].sort())}`,
        '/** A persona id, ALWAYS the 1st argument, before the url; a `loginAs` result registers its own id. */',
        `type KovoPersonaId = KovoRosterPersonaId | ${unionOf(ANONYMOUS_IDS)}`,
        `  | \`\${KovoRosterPersonaId}#g\${number}\` | \`${AUTH_HANDSHAKE_PERSONA_PREFIX}\${string}\``,
        "/** `kovo.users.<id>`: this run's personas by id, where no `kovo.users` member or built-in name takes the id. */",
        'interface KovoUsers {',
        ...[...new Set([...binding.ids, ANONYMOUS_PERSONA])]
          .filter(bindsAsUsersKey)
          .sort()
          .map(id => `  readonly ${JSON.stringify(id)}: KovoUser`),
        '}',
      ].join('\n')
    default:
      return assertNever(binding)
  }
}
