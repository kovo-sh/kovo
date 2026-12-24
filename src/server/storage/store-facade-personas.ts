/**
 * Storage-owned public persona projection backing `DbSession.listProjectPersonas` (wired by the
 * `store.ts` facade). Strips the credential reference and workspace id so callers only ever see
 * `PublicPersona` rows; `boundary/custody/vault.ts` `listProjectPersonas` delegates here through
 * `store.session`, so storage never imports the custody layer.
 */
import { and, eq } from 'drizzle-orm'
import type { PublicPersona } from '../../domain.ts'
import { personas } from './schema.ts'
import type { StoreDb } from './store-session-types.ts'

/** The `Store` members the projection reads (structural, so this leaf never imports `store.ts`). */
export interface PersonaProjectionSource {
  project(projectId: string): unknown
  readonly db: StoreDb
  readonly workspace: { readonly id: string }
}

export function listStoredProjectPersonas(
  storage: PersonaProjectionSource,
  projectId: string,
): PublicPersona[] {
  storage.project(projectId)
  return storage.db
    .select()
    .from(personas)
    .where(and(eq(personas.projectId, projectId), eq(personas.workspaceId, storage.workspace.id)))
    .all()
    .map(
      ({
        credentialId: _omit,
        workspaceId: _ws,
        loginConfig,
        tenantRef,
        parentTenantRef,
        privilege,
        entitlement,
        verifyPath,
        verifyRequest,
        signInCheck,
        ...pub
      }) => ({
        ...pub,
        tenantRef: tenantRef ?? null,
        parentTenantRef: parentTenantRef ?? null,
        privilege: privilege ?? null,
        entitlement: entitlement ?? null,
        verifyPath: verifyPath ?? null,
        verifyRequest: verifyRequest ?? null,
        signInCheck: signInCheck ?? null,
        loginConfig: loginConfig ?? null,
      }),
    )
}
