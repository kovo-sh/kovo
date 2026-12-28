/**
 * The recorded outcome of a persona's last sign-in check (`PersonaSignInCheck`): account coverage counts only accounts
 * whose last check was `ok`, whichever client (CLI or dashboard) ran it.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  isPrintablePath,
  loginTargetsOf,
  type PersonaSignInCheck,
  type PersonaVerifyRequest,
} from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

/** What a sign-in check asks the app: a page opened with `GET`, or the read-only `POST` a coding agent named. */
export type PersonaCheckRequest =
  | { readonly method: 'GET'; readonly path: string }
  | PersonaVerifyRequest

/**
 * What a persona is checked with at `origin` when the caller names nothing: the `POST` saved with it, else its saved verify
 * path (`kovo persona add --verify-path`), unless it was saved for another origin (`verifyOrigin`). `undefined`: the app
 * root.
 */
export function storedCheckRequestOf(
  storage: Store,
  projectId: string,
  personaId: string,
  origin: CanonicalOrigin,
): PersonaCheckRequest | undefined {
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  const savedFor = row?.loginConfig?.verifyOrigin
  if (savedFor !== undefined && savedFor !== origin) return undefined
  if (row?.verifyRequest) return row.verifyRequest
  const path = row?.loginConfig?.verifyPath || row?.verifyPath
  return path ? { method: 'GET', path } : undefined
}

/**
 * The sign-in page this persona's dead session redirects to: its own recorded `loginUrl`, else the one login URL the
 * project's personas record on `origin` (a cookie, token or JSON-login persona records no page of its own). Several distinct
 * recorded URLs on that origin leave it unknown (never a guess).
 */
export function recordedLoginUrl(
  storage: Store,
  projectId: string,
  own: string | undefined,
  origin: CanonicalOrigin,
): string | undefined {
  if (own) return own
  const recorded = new Set<string>()
  for (const sibling of storage.session.listProjectPersonas(projectId)) {
    const url = loginTargetsOf(sibling.loginConfig).loginUrl
    if (url && URL.canParse(url) && new URL(url).origin === origin) recorded.add(url)
  }
  return recorded.size === 1 ? [...recorded][0] : undefined
}

/**
 * Keep the request a check at `origin` just passed on, so the next check that names none sends it again. Only for the
 * origin the saved one applies to ({@link storedCheckRequestOf}): one of another origin would not fit a plain check. A
 * `POST` is kept apart from the verify path, which other readers open with `GET`. The signed-in page may have chosen the path
 * and the CLI prints it, so one with a control character is not kept.
 */
export function saveCheckRequest(
  storage: Store,
  projectId: string,
  personaId: string,
  origin: CanonicalOrigin,
  request: PersonaCheckRequest,
): void {
  if (!isPrintablePath(request.path)) return
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  if (!row || (row.loginConfig?.verifyOrigin ?? row.originAllowlist[0]) !== origin) return
  const patch =
    request.method === 'POST'
      ? { verifyRequest: request }
      : row.authKind === 'login' && row.loginConfig
        ? { verifyRequest: null, loginConfig: { ...row.loginConfig, verifyPath: request.path } }
        : { verifyRequest: null, verifyPath: request.path }
  storage.boundaryRows.updateProjectPersona(projectId, personaId, patch)
}

/**
 * What makes two checks of a persona the same (`PersonaSignInCheck.undecided`): the app, the request, and whether anyone
 * chose it (an unnamed check also tries the signed-in page's own requests).
 */
export const undecidedCheckKey = (
  app: URL,
  chosenBy: 'named' | 'default',
  request: PersonaCheckRequest,
): string =>
  JSON.stringify([
    ...[app.origin, chosenBy, request.method, request.path],
    ...(request.method === 'POST' ? [request.body] : []),
  ])

/** A new lab boot may answer differently: the next check of each of the project's personas may sign in again. */
export function forgetUndecidedChecks(storage: Store, projectId: string): void {
  for (const { id, signInCheck } of storage.boundaryRows.listProjectPersonaRows(projectId)) {
    if (signInCheck?.undecided === undefined) continue
    const { undecided: _settled, ...check } = signInCheck
    recordPersonaSignInCheck(storage, projectId, id, check)
  }
}

/** What the persona's last check asked, when that check was `ok`; null for a failed one, or none since it was edited. */
export function lastGoodRequestOf(
  storage: Store,
  projectId: string,
  personaId: string,
): PersonaCheckRequest | null {
  const last = storage.boundaryRows.findProjectPersona(projectId, personaId)?.signInCheck
  if (last?.outcome !== 'ok') return null
  return last.request ?? { method: 'GET', path: last.path }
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
