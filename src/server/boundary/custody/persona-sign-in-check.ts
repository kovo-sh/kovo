/**
 * The recorded outcome of a persona's last sign-in check (`PersonaSignInCheck`): account coverage counts only accounts
 * whose last check was `ok`, whichever client (CLI or dashboard) ran it.
 */
import { isLabProject } from '../../../domain/project-inputs.ts'
import { join } from 'node:path'
import { kovoCredentialsDir } from '../../core/config/kovo-paths.ts'
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  isPrintablePath,
  loginTargetsOf,
  type PersonaCheckRequest,
  type PersonaSignInCheck,
} from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import type { PersonaRow } from '../../core/ports/storage-boundary-ports.ts'
import { dropMintedSession, sessionPathOf } from './session-snapshot-store.ts'
import { sessionFileStamp } from './vault-credential-files.ts'
import { collectProjectScopeAnchorOrigins } from './vault-scope-anchors.ts'

export type { PersonaCheckRequest } from '../../../domain.ts'

/** A request of a check, and the address of the app it is asked at. */
export interface AddressedRequest {
  readonly origin: CanonicalOrigin
  readonly request: PersonaCheckRequest
}

/**
 * Which addresses a check of a persona may use: its first one, each other one of its own that the project still lists, and
 * the one somebody asked the check at (`asked`; null for what Kovo asks by itself) when it is the persona's own.
 */
export function checkOriginsOf(
  storage: Store,
  projectId: string,
  originAllowlist: readonly string[],
  asked: CanonicalOrigin | null,
): CanonicalOrigin[] {
  const listed = collectProjectScopeAnchorOrigins(storage, projectId)
  return originAllowlist
    .filter((origin, at) => at === 0 || origin === asked || listed.has(origin))
    .map(origin => requireCanonicalOrigin(origin))
}

type SavedCheckRow = Pick<
  PersonaRow,
  'loginConfig' | 'originAllowlist' | 'verifyPath' | 'verifyRequest'
>

/** The address of a saved request that names none: the persona's `verifyOrigin`, else its first one. */
const homeOf = ({ loginConfig, originAllowlist }: SavedCheckRow): string | undefined =>
  loginConfig?.verifyOrigin ?? originAllowlist[0]

/** The one request saved with a persona (`kovo persona add --verify-path`, or a check that passed), and its address. */
function savedCheckOf(row: SavedCheckRow): AddressedRequest | null {
  const home = homeOf(row)
  if (home === undefined) return null
  if (row.verifyRequest) {
    const { origin = home, ...request } = row.verifyRequest
    return { origin: requireCanonicalOrigin(origin), request }
  }
  const path = row.loginConfig?.verifyPath || row.verifyPath
  return path ? { origin: requireCanonicalOrigin(home), request: { method: 'GET', path } } : null
}

/**
 * What a check asks, and where. With an address of the persona (`asked`) it stays there, and a named request without one goes
 * to the first address. When the caller names neither, the saved request is asked at its own address; one whose address the
 * project lost counts for nothing. `request` undefined: nobody chose one, so the check begins at the app root. Null: the
 * persona has no address.
 */
export function checkTargetOf(
  storage: Store,
  projectId: string,
  personaId: string,
  asked: string | undefined,
  named: PersonaCheckRequest | undefined,
): { origin: CanonicalOrigin; request: PersonaCheckRequest | undefined } | null {
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  const first = row?.originAllowlist[0]
  if (row === undefined || first === undefined) return null
  const saved = savedCheckOf(row)
  if (asked !== undefined && row.originAllowlist.includes(asked)) {
    const request = named ?? (saved?.origin === asked ? saved.request : undefined)
    return { origin: requireCanonicalOrigin(asked), request }
  }
  const usable =
    saved !== null &&
    checkOriginsOf(storage, projectId, row.originAllowlist, null).includes(saved.origin)
  if (named === undefined && usable) return saved
  return { origin: requireCanonicalOrigin(first), request: named }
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
 * Keep the request a check just passed on with its address, so the next check that names none sends it again there. Not at
 * an address the project does not list ({@link checkOriginsOf}): the next check would not ask it. A `POST`, and a page at
 * another address, are kept apart from the verify path, which other readers open with `GET` at the app's own address. The
 * signed-in page may have chosen the path and the CLI prints it, so one with a control character is not kept.
 */
export function saveCheckRequest(
  storage: Store,
  projectId: string,
  personaId: string,
  { origin, request }: AddressedRequest,
): void {
  if (!isPrintablePath(request.path)) return
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  if (!row) return
  const elsewhere = homeOf(row) !== origin
  if (elsewhere && !checkOriginsOf(storage, projectId, row.originAllowlist, null).includes(origin))
    return
  const patch = elsewhere
    ? { verifyRequest: { ...request, origin } }
    : request.method === 'POST'
      ? { verifyRequest: request }
      : row.authKind === 'login' && row.loginConfig
        ? { verifyRequest: null, loginConfig: { ...row.loginConfig, verifyPath: request.path } }
        : { verifyRequest: null, verifyPath: request.path }
  storage.boundaryRows.updateProjectPersona(projectId, personaId, patch)
}

/**
 * What makes two checks of a persona the same (`PersonaSignInCheck.undecided`): the app, the request, and whether anyone
 * chose it (an unnamed check also tries the signed-in page's own requests, at each of `origins`).
 */
export const undecidedCheckKey = (
  app: URL,
  chosenBy: 'named' | 'default',
  request: PersonaCheckRequest,
  origins: readonly CanonicalOrigin[],
): string =>
  JSON.stringify([
    ...[app.origin, chosenBy, request.method, request.path],
    ...(request.method === 'POST' ? [request.body] : []),
    ...(chosenBy === 'default' ? origins : []),
  ])

/** A new lab boot may answer differently: the next check of each of the project's personas may sign in again. */
export function forgetUndecidedChecks(storage: Store, projectId: string): void {
  for (const { id, signInCheck } of storage.boundaryRows.listProjectPersonaRows(projectId)) {
    if (signInCheck?.undecided === undefined) continue
    const { undecided: _settled, ...check } = signInCheck
    recordPersonaSignInCheck(storage, projectId, id, check)
  }
}

/**
 * `kovo lab down` deleted the lab's data, and with it every session at the app: forget those Kovo holds for the project's
 * accounts, and what their last sign-in checks said. A token can still pass, since the lab keeps its signing key, but its
 * renewal would fail in the middle of a scan. The accounts, their passwords and the request a check sends stay.
 */
export function forgetLabSignIns(
  storage: Store,
  input: { readonly requestId: string; readonly projectId: string },
): { id: string; sessions: number } {
  return storage.operate(input, () => {
    const project = storage.project(input.projectId)
    if (!isLabProject(project))
      throw new Error('Only the sessions of a local-lab project go with the data of its lab.')
    let sessions = 0
    for (const { id, credentialId } of storage.boundaryRows.listProjectPersonaRows(project.id)) {
      const credentialPath = join(kovoCredentialsDir(storage.directory), credentialId)
      if (sessionFileStamp(sessionPathOf(credentialPath)) !== null) sessions += 1
      dropMintedSession(credentialPath)
      storage.boundaryRows.updateProjectPersona(project.id, id, { signInCheck: null })
    }
    storage.event(null, 'project.lab_sessions_forgotten', "Sessions went with the lab's data.", {
      projectId: project.id,
      sessions,
    })
    return { id: project.id, sessions }
  })
}

/**
 * What the persona's last check asked, when that check was `ok`; null for a failed one, or none since it was edited, and
 * for one at an address that Kovo would no longer ask by itself and that is not the one a check asks now (`asking`).
 */
export function lastGoodCheckOf(
  storage: Store,
  projectId: string,
  personaId: string,
  asking: CanonicalOrigin,
): AddressedRequest | null {
  const row = storage.boundaryRows.findProjectPersona(projectId, personaId)
  const last = row?.signInCheck
  const at = last?.origin ?? row?.originAllowlist[0]
  if (row === undefined || last?.outcome !== 'ok' || at === undefined) return null
  const origin = requireCanonicalOrigin(at)
  if (!checkOriginsOf(storage, projectId, row.originAllowlist, asking).includes(origin)) return null
  return { origin, request: last.request ?? { method: 'GET', path: last.path } }
}

/** A good check's page as an answer names it: its path, with the address when that is not the one just asked. */
export const placeOf = ({ origin, request }: AddressedRequest, asked: CanonicalOrigin): string =>
  origin === asked ? request.path : `${origin}${request.path}`

/** An undecided check after a good one: the good one stays, and only the key of the undecided one is remembered beside it. */
export function rememberUndecided(
  storage: Store,
  projectId: string,
  personaId: string,
  undecided: string | null,
): void {
  const last = storage.boundaryRows.findProjectPersona(projectId, personaId)?.signInCheck
  if (!last || undecided === null) return
  recordPersonaSignInCheck(storage, projectId, personaId, { ...last, undecided })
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
