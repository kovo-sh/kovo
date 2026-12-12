/** Persona credential/login configuration schemas and the public persona view. */
import { z } from 'zod'
import { id, shortText } from './primitives.ts'
import { scopedAssetOrigin } from './project-inputs.ts'

// RFC 9110 tchar, with the persona field-name length limit and escaping for HTML pattern's v flag.
export const HTTP_HEADER_NAME_PATTERN = "[!#$%&'*+\\-.^_`\\|~0-9A-Za-z]{1,64}"
export const httpHeaderNameSchema = z
  .string()
  .regex(new RegExp(`^${HTTP_HEADER_NAME_PATTERN}$`, 'v'))

export const personaHandle = z
  .string()
  .trim()
  .regex(/^[a-z0-9][a-z0-9_-]{0,47}$/)

export const personaAuthKinds = ['login', 'cookie', 'bearer', 'header'] as const
export type PersonaAuthKind = (typeof personaAuthKinds)[number]

/**
 * The three universal persona login adapters: `browser_session` (headless-Chromium login, or a captured browser
 * session), `json` (headless JSON API login), and `imported` (operator-imported cookie/token custody).
 */
export const personaLoginAdapters = ['browser_session', 'json', 'imported'] as const
export type PersonaLoginAdapter = (typeof personaLoginAdapters)[number]

/** Login session refresh cadence bounds (seconds): operator config and credential-derived (`exp`) cadences alike. */
export const personaRefreshIntervalSec = Object.freeze({ min: 10, max: 3600 })

/** Persisted pre-universal adapter ids and the universal adapter each one maps onto (read-time migration). */
const legacyPersonaLoginAdapters: Readonly<Record<string, PersonaLoginAdapter>> = Object.freeze({
  auto: 'browser_session',
  form: 'browser_session',
  oidc: 'browser_session',
  clerk: 'browser_session',
  supabase: 'browser_session',
  clerk_client: 'imported',
})

/**
 * Deterministic adapter migration: a universal id passes through, a persisted legacy id maps onto its universal
 * adapter, an absent id is `browser_session`, and anything else is `null` (callers fail closed).
 */
export function canonicalPersonaLoginAdapter(raw: unknown): PersonaLoginAdapter | null {
  if (raw === undefined || raw === null) return 'browser_session'
  if (typeof raw !== 'string') return null
  const universal = personaLoginAdapters.find(adapter => adapter === raw)
  if (universal) return universal
  return Object.hasOwn(legacyPersonaLoginAdapters, raw)
    ? (legacyPersonaLoginAdapters[raw] ?? null)
    : null
}

const personaLoginUrl = z
  .string()
  .trim()
  .max(500)
  .transform((input, ctx) => {
    if (!input) return undefined
    try {
      const url = new URL(input)
      if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
        throw new Error()
      }
      return url.toString()
    } catch {
      ctx.addIssue({ code: 'custom', message: 'Enter a valid HTTP(S) login URL.' })
      return z.NEVER
    }
  })

export const personaLoginConfigSchema = z
  .object({
    adapter: z.preprocess(
      raw => canonicalPersonaLoginAdapter(raw) ?? raw,
      z.enum(personaLoginAdapters),
    ),
    email: z
      .string()
      .trim()
      .max(320)
      .transform(v => v || undefined)
      .optional(),
    loginUrl: personaLoginUrl.optional(),
    emailField: z.string().trim().min(1).max(64).optional(),
    passwordField: z.string().trim().min(1).max(64).optional(),
    tokenJsonPath: z.string().trim().min(1).max(160).optional(),
    refreshIntervalSec: z
      .number()
      .int()
      .min(personaRefreshIntervalSec.min)
      .max(personaRefreshIntervalSec.max)
      .optional(),
    // Optional public client key (e.g. Supabase anon/publishable key) or custom auth headers.
    apikey: z.string().trim().min(1).max(2048).optional(),
    apiKey: z.string().trim().min(1).max(2048).optional(),
    headers: z.record(httpHeaderNameSchema, z.string().trim().max(2048)).optional(),
    // Optional M2 session-hardening knobs (URLs/paths only — never tokens).
    refreshUrl: personaLoginUrl.optional(),
    refreshTokenJsonPath: z.string().trim().min(1).max(160).optional(),
    csrfPrefetchUrl: personaLoginUrl.optional(),
    // Optional browser_session verification & IdP allowlist hints (origins/paths only — never tokens).
    verifyOrigin: scopedAssetOrigin.optional(),
    verifyPath: z
      .string()
      .trim()
      .max(512)
      .refine(
        value => !value || (value.startsWith('/') && !value.startsWith('//')),
        'Verify path must start with "/".',
      )
      .optional(),
    idpOrigins: z.array(scopedAssetOrigin).max(32).optional(),
    // Optional non-secret JSON login body fields (e.g. tenant selector for multi-membership personas);
    // the email/password fields always win and can never be overridden by these.
    extraBodyFields: z
      .record(z.string().trim().min(1).max(64), z.string().trim().max(512))
      .optional(),
  })
  .superRefine((val, ctx) => {
    if (val.adapter !== 'imported' && !val.email) {
      ctx.addIssue({
        code: 'custom',
        path: ['email'],
        message: 'Email is required for password-based login adapters.',
      })
    }
  })
export type PersonaLoginConfig = z.output<typeof personaLoginConfigSchema>

/**
 * Typed verdict of a persona sign-in check (`testPersonaAuth`): `ok` signed in and differs from anonymous;
 * `inconclusive` could not be told apart from anonymous; `blocked` / `expired` per session-liveness detection;
 * `rejected` HTTP 401/403 or an explicit signed-out status; `failed` any other non-success response.
 */
export type PersonaAuthTestOutcome =
  | 'ok'
  | 'inconclusive'
  | 'expired'
  | 'blocked'
  | 'rejected'
  | 'failed'

/**
 * The retired per-persona canary marker count cap. Only sizes {@link PERSONA_CANARY_MARKERS_MAX_BYTES} so every
 * marker list the count cap ever accepted still validates; markers are no longer capped by count.
 */
const RETIRED_CANARY_MARKER_COUNT_CAP = 16
/** Worst-case UTF-8 bytes one UTF-16 code unit encodes to (a BMP code point; a surrogate pair is 4 bytes / 2 units). */
const UTF8_MAX_BYTES_PER_UTF16_UNIT = 3
const canaryMarkerMaxChars = shortText.maxLength
if (canaryMarkerMaxChars === null)
  throw new Error('shortText must declare a max length (canary byte ceiling).')

/**
 * Physical byte ceiling on one persona's canary markers (total UTF-8 bytes): the worst-case UTF-8 size of the retired
 * count envelope (`16 x shortText` = 7,680 bytes), so 24+ ordinary markers fit while the stored list stays bounded.
 * Registered in `src/server/run-safety-budgets.ts`.
 */
export const PERSONA_CANARY_MARKERS_MAX_BYTES =
  RETIRED_CANARY_MARKER_COUNT_CAP * canaryMarkerMaxChars * UTF8_MAX_BYTES_PER_UTF16_UNIT

/** Markers kept under {@link PERSONA_CANARY_MARKERS_MAX_BYTES}, how many were cut, and the input's total UTF-8 bytes. */
export interface PersonaCanaryByteCeilingResult {
  markers: string[]
  truncatedCount: number
  totalBytes: number
}

const canaryUtf8 = new TextEncoder()

/**
 * Keep the longest marker prefix whose total UTF-8 size fits {@link PERSONA_CANARY_MARKERS_MAX_BYTES}. Never silent:
 * `truncatedCount` counts every marker past the ceiling and `totalBytes` is the full input size.
 */
export function enforcePersonaCanaryByteCeiling(
  markers: readonly string[],
): PersonaCanaryByteCeilingResult {
  const kept: string[] = []
  let totalBytes = 0
  let truncatedCount = 0
  for (const marker of markers) {
    totalBytes += canaryUtf8.encode(marker).byteLength
    if (truncatedCount === 0 && totalBytes <= PERSONA_CANARY_MARKERS_MAX_BYTES) kept.push(marker)
    else truncatedCount += 1
  }
  return { markers: kept, truncatedCount, totalBytes }
}

/** Canary marker list bounded by total UTF-8 bytes; an over-ceiling list fails validation with its truncation counts. */
export const personaCanaryMarkers = z.array(shortText).superRefine((markers, ctx) => {
  const { truncatedCount, totalBytes } = enforcePersonaCanaryByteCeiling(markers)
  if (truncatedCount > 0) {
    ctx.addIssue({
      code: 'custom',
      message:
        `Canary markers total ${totalBytes} UTF-8 bytes, over the ${PERSONA_CANARY_MARKERS_MAX_BYTES}-byte ceiling; ` +
        `${truncatedCount} marker(s) would not fit.`,
    })
  }
})

/**
 * Declared persona privilege tiers, strictly ascending: `viewer < member < editor < admin < owner` (unauthenticated
 * `anon` sits below every declared tier). `editor` is the mid tier (an app's teacher / leader / operator role declared
 * above ordinary members but below administrators) and is preserved verbatim, never collapsed into `member`.
 */
export const personaPrivileges = ['viewer', 'member', 'editor', 'admin', 'owner'] as const
export type PersonaPrivilege = (typeof personaPrivileges)[number]
export const personaTenantRefSchema = z
  .string()
  .trim()
  .max(120)
  .transform(v => (v.length > 0 ? v : null))
  .nullable()
  .optional()
export const personaPrivilegeSchema = z.enum(personaPrivileges).nullable().optional()

export const createPersona = z
  .object({
    requestId: id,
    projectId: id,
    handle: personaHandle,
    roleLabel: shortText,
    tenantRef: personaTenantRefSchema,
    privilege: personaPrivilegeSchema,
    originAllowlist: z.array(scopedAssetOrigin).min(1).max(64),
    authKind: z.enum(personaAuthKinds),
    headerName: httpHeaderNameSchema.optional(),
    loginConfig: personaLoginConfigSchema.optional(),
    secret: z.string().min(1).max(4096),
    canaryMarkers: personaCanaryMarkers.default([]),
  })
  .superRefine((val, ctx) => {
    if (val.authKind === 'login') {
      if (!val.loginConfig) {
        ctx.addIssue({
          code: 'custom',
          path: ['loginConfig'],
          message: 'Email and login configuration are required for Email + Password personas.',
        })
      } else if (val.loginConfig.adapter === 'imported' && !val.secret.trim()) {
        ctx.addIssue({
          code: 'custom',
          path: ['secret'],
          message: 'Imported cookie or token value is required.',
        })
      }
    } else if (!val.secret.trim()) {
      ctx.addIssue({
        code: 'custom',
        path: ['secret'],
        message: 'Credential secret is required.',
      })
    }
  })

export const deletePersona = z.object({
  requestId: id,
  projectId: id,
  personaId: id,
})

export const updatePersona = z
  .object({
    requestId: id,
    projectId: id,
    personaId: id,
    roleLabel: shortText,
    tenantRef: personaTenantRefSchema,
    privilege: personaPrivilegeSchema,
    originAllowlist: z.array(scopedAssetOrigin).min(1).max(64),
    authKind: z.enum(personaAuthKinds),
    headerName: httpHeaderNameSchema.optional(),
    loginConfig: personaLoginConfigSchema.optional(),
    secret: z.string().max(4096).optional(),
    canaryMarkers: personaCanaryMarkers.optional(),
  })
  .superRefine((val, ctx) => {
    if (val.authKind === 'login' && !val.loginConfig) {
      ctx.addIssue({
        code: 'custom',
        path: ['loginConfig'],
        message: 'Email and login configuration are required for Email + Password personas.',
      })
    }
  })

export interface PublicPersona {
  id: string
  projectId: string
  handle: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  authKind: PersonaAuthKind
  headerName: string | null
  loginConfig: PersonaLoginConfig | null
  canaryMarkers: string[]
  createdAt: number
}
