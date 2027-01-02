/**
 * Server actions for universal IdP-agnostic Browser Session personas (`adapter: 'browser_session'`).
 * Kept in its own module so `src/actions.ts` and `src/domain.ts` stay untouched while supporting
 * single-use server-side escrowed `captureToken` redemption and explicit Playwright `storageState`
 * JSON imports (up to 2 MiB).
 */
import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import {
  httpHeaderNameSchema,
  id,
  isPrintablePath,
  personaCanaryMarkers,
  personaHandle,
  personaLoginUrl,
  personaPrivilegeSchema,
  personaRoleLabelSchema,
  personaPlatformScopeSchema,
  personaTenantRefSchema,
  scopedAssetOrigin,
} from './domain.ts'

const MAX_STORAGE_STATE_JSON_CHARS = 2 * 1024 * 1024

const optionalVerifyPath = z.string().trim().max(512).transform((raw, ctx) => {
  if (!raw) return undefined
  if (!raw.startsWith('/') || raw.startsWith('//')) {
    ctx.addIssue({ code: 'custom', message: 'Verify path must start with "/" (e.g. /dashboard or /api/me).' })
    return z.NEVER
  }
  if (!isPrintablePath(raw)) {
    ctx.addIssue({ code: 'custom', message: 'Verify path must not hold a line break or another control character.' })
    return z.NEVER
  }
  return raw
}).optional()

const optionalTenantRef = personaTenantRefSchema.unwrap().exactOptional()

const captureTokenSchema = z.string().trim().regex(
  /^cap_tok_[a-f0-9]{64}$/,
  'Invalid captured session token format.',
)

const storageStatePayloadSchema = z.union([
  z.string().trim().min(2).max(MAX_STORAGE_STATE_JSON_CHARS),
  z.record(z.string(), z.unknown()).refine(
    value => {
      try {
        return JSON.stringify(value).length <= MAX_STORAGE_STATE_JSON_CHARS
      } catch {
        return false
      }
    },
    { message: 'storageState payload exceeds 2 MiB limit.' },
  ),
])

const observedHeadersSchema = z.record(httpHeaderNameSchema, z.string().max(8192)).exactOptional()

/** IdP origins the session hops through; persisted in the same request as the persona (no follow-up meta call). */
const idpOriginsSchema = z.array(scopedAssetOrigin).max(64)

export const createBrowserSessionPersonaSchema = z.object({
  requestId: id,
  projectId: id,
  handle: personaHandle,
  roleLabel: personaRoleLabelSchema,
  tenantRef: optionalTenantRef,
  parentTenantRef: optionalTenantRef,
  platformScope: personaPlatformScopeSchema.unwrap().exactOptional(),
  privilege: personaPrivilegeSchema.unwrap().exactOptional(),
  originAllowlist: z.array(scopedAssetOrigin).min(1).max(64),
  captureToken: captureTokenSchema.exactOptional(),
  storageState: storageStatePayloadSchema.exactOptional(),
  observedHeaders: observedHeadersSchema,
  verifyOrigin: scopedAssetOrigin.exactOptional(),
  verifyPath: optionalVerifyPath,
  /** Renewal endpoint the unattended refresher may `POST` to; on an allowlisted or approved IdP origin. */
  refreshUrl: personaLoginUrl.exactOptional(),
  idpOrigins: idpOriginsSchema.exactOptional(),
  refreshIntervalSec: z.number().int().min(15).max(3600).exactOptional(),
  canaryMarkers: personaCanaryMarkers.default([]),
}).superRefine((data, ctx) => {
  if (!data.captureToken && data.storageState === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['storageState'],
      message: 'Provide either a captured session token or a storageState.json payload.',
    })
  }
})

export const updateBrowserSessionPersonaSchema = z.object({
  requestId: id,
  projectId: id,
  personaId: id,
  roleLabel: personaRoleLabelSchema,
  tenantRef: optionalTenantRef,
  parentTenantRef: optionalTenantRef,
  platformScope: personaPlatformScopeSchema.unwrap().exactOptional(),
  privilege: personaPrivilegeSchema.unwrap().exactOptional(),
  originAllowlist: z.array(scopedAssetOrigin).min(1).max(64),
  captureToken: captureTokenSchema.exactOptional(),
  storageState: storageStatePayloadSchema.exactOptional(),
  observedHeaders: observedHeadersSchema,
  /** `null` clears the stored verify origin; omitted keeps the captured/prior value. */
  verifyOrigin: scopedAssetOrigin.nullable().exactOptional(),
  /** `null` clears the stored verify path; omitted keeps it. */
  verifyPath: optionalVerifyPath.nullable(),
  /** `null` clears the stored refresh URL; omitted keeps it. */
  refreshUrl: personaLoginUrl.nullable().exactOptional(),
  /** `null` (or `[]`) clears the stored IdP origins; omitted keeps the captured/prior value. */
  idpOrigins: idpOriginsSchema.nullable().exactOptional(),
  refreshIntervalSec: z.number().int().min(15).max(3600).exactOptional(),
  canaryMarkers: personaCanaryMarkers.exactOptional(),
})

export const registerBrowserSessionPersona = createServerFn({ method: 'POST' })
  .validator(createBrowserSessionPersonaSchema)
  .handler(async ({ data: { verifyPath, ...data } }) => {
    const { actionContext, registerBrowserSessionPersona: register } = await import('./server/app/rpc/auth-capture.ts')
    return register(actionContext(), { ...data, ...(verifyPath !== undefined ? { verifyPath } : {}) })
  })

export const updateBrowserSessionPersonaAction = createServerFn({ method: 'POST' })
  .validator(updateBrowserSessionPersonaSchema)
  .handler(async ({ data: { verifyPath, ...data } }) => {
    const { actionContext, updateBrowserSessionPersona } = await import('./server/app/rpc/auth-capture.ts')
    return updateBrowserSessionPersona(actionContext(), { ...data, ...(verifyPath !== undefined ? { verifyPath } : {}) })
  })
