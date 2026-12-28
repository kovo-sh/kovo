/**
 * A page that refuses a persona's role is no broken account. A `403` alone cannot say which it is: some apps answer it to a
 * dead session too. The page of the persona's last good check can, asked again with the same session.
 */
import type { RequestBroker } from '../transport/broker.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import { lastGoodRequestOf, type PersonaCheckRequest } from '../custody/persona-sign-in-check.ts'
import { personaSecrets } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import type { PersonaAuthTestOutcome } from '../../../domain.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { redact } from '../../redact.ts'

interface RefusedCheck {
  readonly storage: Store
  readonly broker: RequestBroker
  readonly project: ReturnType<Store['project']>
  readonly resolved: Map<string, ResolvedPersona>
  readonly persona: ResolvedPersona
  readonly request: PersonaCheckRequest
  /** Whether the project may be sent a `POST` check. */
  readonly allowsPost: boolean
}

/**
 * After a named page answered `403`: the path of the persona's last good check when the app still answers it for the same
 * session, by the whole signed-out comparison (`ask`), so only the role was refused. Null when there was no good check, or
 * when that page does not prove the session alive.
 */
export async function stillGoodAt<Refused extends RefusedCheck>(
  refused: Refused,
  ask: (again: Refused) => Promise<{ outcome: PersonaAuthTestOutcome; path: string }>,
): Promise<string | null> {
  const { storage, broker, project, resolved, persona, allowsPost } = refused
  const request = lastGoodRequestOf(storage, project.id, persona.id)
  if (request === null || (request.method === 'POST' && !allowsPost)) return null
  try {
    const { outcome, path } = await ask({ ...refused, request })
    return outcome === 'ok' && path === request.path ? path : null
  } catch (err) {
    broker.getKillSwitch().assertAllowed(project.tenantId ?? null)
    if (err instanceof KillSwitchTrippedError) throw err
    const reason = err instanceof Error ? err.message : String(err)
    console.info(
      JSON.stringify({
        type: 'auth.last_good_check.unreadable',
        persona: persona.handle,
        reason: redact(reason, personaSecrets(resolved)),
      }),
    )
    return null
  }
}
