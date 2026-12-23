/**
 * The recorded outcome of a persona's last sign-in check (`PersonaSignInCheck`): account coverage counts only accounts
 * whose last check was `ok`, whichever client (CLI or dashboard) ran it.
 */
import type { PersonaSignInCheck } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/** The path a persona is checked on when the caller names none: its stored verify path (`undefined`: the app root). */
export function storedVerifyPathOf(
  storage: Store,
  projectId: string,
  personaId: string,
): string | undefined {
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  return row?.loginConfig?.verifyPath || row?.verifyPath || undefined
}

/** Record (replace) the persona's last sign-in check. */
export function recordPersonaSignInCheck(
  storage: Store,
  projectId: string,
  personaId: string,
  check: PersonaSignInCheck,
): void {
  storage.boundaryRows.updateProjectPersona(projectId, personaId, { signInCheck: check })
}
