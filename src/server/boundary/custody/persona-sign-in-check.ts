/**
 * The recorded outcome of a persona's last sign-in check (`PersonaSignInCheck`): account coverage counts only accounts
 * whose last check was `ok`, whichever client (CLI or dashboard) ran it.
 */
import type { PersonaSignInCheck } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/**
 * The path a persona is checked on at `origin` when the caller names none: its saved verify path
 * (`kovo persona add --verify-path`), unless it was saved for another origin (`verifyOrigin`). `undefined`: the app root.
 */
export function storedVerifyPathOf(
  storage: Store,
  projectId: string,
  personaId: string,
  origin: string,
): string | undefined {
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  const savedFor = row?.loginConfig?.verifyOrigin
  if (savedFor !== undefined && savedFor !== origin) return undefined
  return row?.loginConfig?.verifyPath || row?.verifyPath || undefined
}

/**
 * Keep a verify path a check at `origin` just passed on, so the next check without one opens it again. Only for the origin
 * the saved path applies to ({@link storedVerifyPathOf}): a path of another origin would not fit a plain check.
 */
export function saveVerifyPath(
  storage: Store,
  projectId: string,
  personaId: string,
  origin: string,
  path: string,
): void {
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  if (!row || (row.loginConfig?.verifyOrigin ?? row.originAllowlist[0]) !== origin) return
  const patch =
    row.authKind === 'login' && row.loginConfig
      ? { loginConfig: { ...row.loginConfig, verifyPath: path } }
      : { verifyPath: path }
  storage.boundaryRows.updateProjectPersona(projectId, personaId, patch)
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
