/**
 * A page that refuses a persona's role is no broken account. A `403` alone cannot say which it is: some apps answer it to a
 * dead session too. The page of the persona's last good check can, asked again with the same session.
 */
import type { RequestBroker } from '../transport/broker.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import {
  lastGoodCheckOf,
  placeOf,
  type PersonaCheckRequest,
} from '../custody/persona-sign-in-check.ts'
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
  readonly origin: CanonicalOrigin
  readonly request: PersonaCheckRequest
  /** Whether the project may be sent a `POST` check. */
  readonly allowsPost: boolean
}

/**
 * After a named page answered `403`: the page of the persona's last good check when the app still answers it for the same
 * session, by the whole signed-out comparison (`ask`), so only the role was refused. Null when there was no good check, or
 * when that page does not prove the session alive.
 */
export async function stillGoodAt<Refused extends RefusedCheck>(
  refused: Refused,
  ask: (again: Refused) => Promise<{ outcome: PersonaAuthTestOutcome; path: string }>,
): Promise<string | null> {
  const { storage, broker, project, resolved, persona, allowsPost } = refused
  const good = lastGoodCheckOf(storage, project.id, persona.id, refused.origin)
  if (good === null || (good.request.method === 'POST' && !allowsPost)) return null
  try {
    const { outcome, path } = await ask({ ...refused, ...good })
    return outcome === 'ok' && path === good.request.path ? placeOf(good, refused.origin) : null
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
