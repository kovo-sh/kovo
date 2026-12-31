/**
 * Who may do what in a team workspace (Kovo Pro).
 *
 * The HTTP boundary (`scripts/serve.ts`) classifies every request with `requestOperation` and checks it with
 * `accessDenial` before any handler runs. Anything not listed below falls back to the safe side: a read needs a signed-in
 * member, a mutation needs an admin. A new server function therefore needs no entry here unless members may call it.
 */
import { createHash } from 'node:crypto'
import type { RunCommand } from '../../domain.ts'
import { assertNever } from '../../shared/run-status.ts'
import type { TeamMember } from '../storage/repos/team-auth.ts'

export type RequestActor =
  /** Open-source mode: the holder of the local session owns the workspace. */
  | { readonly kind: 'local_owner' }
  /** A team license is active but nobody has signed in yet, so there is no admin. */
  | { readonly kind: 'unclaimed' }
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'member'; readonly member: TeamMember }

/**
 * - `read`: any member.
 * - `sign_in`: the GitHub device flow. It signs a visitor in; for an admin it connects the workspace to GitHub.
 * - `sign_out`: any member.
 * - `operate`: run scans, triage, Verify Fix (member and admin).
 * - `own`: license and audit log (admin, or the local owner until the first sign-in).
 * - `administer`: everything else that changes the workspace (admin).
 */
export type Permission = 'read' | 'sign_in' | 'sign_out' | 'operate' | 'own' | 'administer'

export interface Operation {
  readonly name: string
  readonly permission: Permission
  /** `handler`: the handler writes a more specific audit entry itself. */
  readonly audit: 'boundary' | 'handler' | 'none'
}

type ModuleOperations = Partial<Record<Permission, readonly string[]>>

/** Server functions by module. `administer` is the default; those are listed so the audit log can name them. */
export const SERVER_FUNCTION_PERMISSIONS: Readonly<Record<string, ModuleOperations>> = {
  'src/actions.ts': {
    sign_in: [
      'startGithubDeviceFlowAction',
      'pollGithubDeviceFlowAction',
      'cancelGithubDeviceFlowAction',
    ],
    // `readLabMail` is a read, but the mail holds live sign-in codes of the lab's test accounts.
    operate: [
      'createRun',
      'commandRun',
      'generatePatchAction',
      'startRunLabAction',
      'stopRunLabAction',
      'readLabMail',
    ],
    administer: [
      'testModel',
      'checkScanWorker',
      'saveModel',
      'saveProvider',
      'rotateProviderKey',
      'removeProvider',
      'toggleModelProfile',
      'removeModelProfile',
      'setModelProfilePriorities',
      'updateWorkspaceAction',
      'createProject',
      'updateProjectAction',
      'removeProject',
      'addProjectAsset',
      'updateProjectAssetAction',
      'clearProjectAssetAccessPolicyAction',
      'removeProjectAsset',
      'updateProjectAssetScope',
      'bulkUpdateProjectAssetScopeAction',
      'bulkRemoveProjectAssetsAction',
      'importProjectDns',
      'importSpec',
      'removeProjectSpec',
      'saveGithubToken',
      'clearGithubToken',
      'syncGithubRepositories',
      'registerPersona',
      'updatePersona',
      'removePersona',
      'registerLabSignInProvider',
      'registerLabVendorRoutes',
      'registerLabGateway',
      'forgetLabSessions',
      'recordPersonaEntitlement',
      'payPersonaCheckout',
      'testPersonaAuthAction',
      'removeRun',
      'updateProjectLabConfigAction',
      'updateProjectSandboxAllowlistAction',
    ],
  },
  'src/actions-triage.ts': {
    operate: [
      'triageFindingAction',
      'reviewPatchProposalAction',
      'dismissLeadAction',
      'dismissSourceEvidencedFindingAction',
      'reverifyLeadAction',
    ],
  },
  'src/actions-auth-capture.ts': {
    administer: ['registerBrowserSessionPersona', 'updateBrowserSessionPersonaAction'],
  },
  'src/actions-sources.ts': {
    administer: ['unlinkProjectRepoAction', 'resyncProjectRepoAction', 'updateProjectSpecAction'],
  },
  'src/actions-telemetry.ts': {
    administer: ['setTelemetryConsentAction', 'resetTelemetryIdAction'],
  },
  'src/actions-schedules.ts': {
    administer: ['saveProjectScheduleAction', 'runScheduleNowAction', 'sendTestAlertAction'],
  },
  'src/actions-pro.ts': {
    sign_out: ['signOutAction'],
    own: ['activateLicenseAction', 'readAuditLogAction'],
    administer: [
      'inviteMemberAction',
      'revokeInviteAction',
      'changeMemberRoleAction',
      'removeMemberAction',
    ],
  },
}

function auditMode(module: string, name: string, permission: Permission): Operation['audit'] {
  if (module === 'src/actions-pro.ts' || name === 'commandRun') return 'handler'
  return permission === 'operate' || permission === 'administer' ? 'boundary' : 'none'
}

/** The id TanStack Start gives a server function in a production build (its last path segment under `/_serverFn/`). */
export function serverFunctionId(module: string, name: string): string {
  return createHash('sha256').update(`${module}--${name}_createServerFn_handler`).digest('hex')
}

const OPERATIONS_BY_ID: ReadonlyMap<string, Operation> = new Map(
  Object.entries(SERVER_FUNCTION_PERMISSIONS).flatMap(([module, permissions]) =>
    (Object.entries(permissions) as [Permission, readonly string[]][]).flatMap(
      ([permission, names]) =>
        names.map(
          name =>
            [
              serverFunctionId(module, name),
              { name, permission, audit: auditMode(module, name, permission) },
            ] as const,
        ),
    ),
  ),
)

const SERVER_FN_PREFIX = '/_serverFn/'
const AUTH_CAPTURE_PREFIX = '/_kovo/auth-capture'

export function requestOperation(method: string, pathname: string): Operation {
  if (pathname.startsWith(SERVER_FN_PREFIX)) {
    const known = OPERATIONS_BY_ID.get(pathname.slice(SERVER_FN_PREFIX.length).split('/')[0] ?? '')
    if (known) return known
  }
  // The capture stream shows a live signed-in browser, so even reading it is persona management.
  if (pathname.startsWith(AUTH_CAPTURE_PREFIX)) {
    return {
      name: 'persona_sign_in_capture',
      permission: 'administer',
      audit: method === 'GET' ? 'none' : 'boundary',
    }
  }
  if (method === 'GET' || method === 'HEAD')
    return { name: 'read', permission: 'read', audit: 'none' }
  const name = pathname.startsWith(SERVER_FN_PREFIX) ? 'unlisted_server_function' : pathname
  return { name, permission: 'administer', audit: 'boundary' }
}

const ALLOWED: Readonly<Record<TeamMember['role'], readonly Permission[]>> = {
  viewer: ['read', 'sign_out'],
  member: ['read', 'sign_out', 'operate'],
  admin: ['read', 'sign_out', 'operate', 'own', 'administer', 'sign_in'],
}

/** Null when `actor` may use `permission`, else the sentence to show them. */
export function accessDenial(actor: RequestActor, permission: Permission): string | null {
  switch (actor.kind) {
    case 'local_owner':
      return null
    case 'unclaimed':
      return permission === 'read' || permission === 'sign_in' || permission === 'own'
        ? null
        : 'Sign in with GitHub in Settings → Team first. The first person to sign in becomes the admin.'
    case 'anonymous':
      return permission === 'sign_in' ? null : 'Sign in with GitHub to use this workspace.'
    case 'member':
      if (ALLOWED[actor.member.role].includes(permission)) return null
      return actor.member.role === 'viewer'
        ? 'Your role is Viewer, which is read-only. Ask an admin to change your role.'
        : 'Only an admin can do this. Ask an admin of this workspace.'
    default:
      return assertNever(actor, 'Unexpected request actor')
  }
}

export interface RunScopeFacts {
  /** Origins the project already covers: its seeds, its saved scope, and what this run approved before. */
  readonly projectOrigins: ReadonlySet<string>
  readonly originOf: (assetId: string) => string | undefined
}

/**
 * `commandRun` carries every run command under one server function. Members may drive a run, but only an admin may take it
 * outside the project's hosts or change the project's saved scope.
 */
export function runCommandDenial(
  actor: RequestActor,
  command: RunCommand,
  scope: () => RunScopeFacts,
): string | null {
  if (accessDenial(actor, 'administer') === null) return null
  if (command.action === 'candidate') return 'Only an admin can add a host to the scope.'
  if (command.action !== 'scope') return null
  if (command.saveProject)
    return 'Only an admin can save this scope to the project. Clear that option and try again.'
  const { projectOrigins, originOf } = scope()
  const outside = command.assetIds
    .map(originOf)
    .find(origin => origin !== undefined && !projectOrigins.has(origin))
  return outside ? `Only an admin can approve ${outside}: it is not in the project’s scope.` : null
}
