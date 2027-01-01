/**
 * Multi-persona bundle loader for local-lab seeding.
 *
 * The bundle file is opened at the FD level with `O_NOFOLLOW` and checked with `fstat` on that same FD
 * (regular file, owned by the current uid, no group/world permission bits) so a symlink swap or a
 * permission race between check and read is impossible. Parsing is atomic: any malformed entry —
 * including the last one — rejects the whole bundle and loads zero personas.
 *
 * Errors name the entry index, handle, and field path only — never a credential value.
 */
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs'
import { z } from 'zod'
import {
  httpHeaderNameSchema,
  personaHandle,
  personaLoginConfigSchema,
  personaPlatformScopeSchema,
  personaPrivilegeSchema,
  personaTenantRefSchema,
  scopedAssetOrigin,
  shortText,
} from '../../../domain.ts'
import type { PersonaLoginConfig, PersonaPlantedRow, PersonaPrivilege } from '../../../domain.ts'
import { normalizePersonaExtraHeaders } from '../../boundary/custody/persona-extra-headers.ts'
import { parsePersonaPlantedRows } from '../../boundary/custody/persona-planted-rows.ts'
import type { CustodyHeaderMap } from '../../boundary/custody/vault-bundle.ts'
import { captureRefNames } from '../../boundary/custody/vault-login-headers.ts'

export type PersonaBundleErrorCode =
  | 'symlink'
  | 'open_failed'
  | 'not_regular_file'
  | 'owner_mismatch'
  | 'unsafe_mode'
  | 'invalid_json'
  | 'invalid_shape'
  | 'invalid_entry'
  | 'duplicate_handle'

/** Typed fail-closed bundle error; `entryIndex` is set for per-entry failures. */
export class PersonaBundleError extends Error {
  readonly code: PersonaBundleErrorCode
  readonly entryIndex: number | null

  constructor(code: PersonaBundleErrorCode, message: string, entryIndex: number | null = null) {
    super(message)
    this.name = 'PersonaBundleError'
    this.code = code
    this.entryIndex = entryIndex
  }
}

interface PersonaBundleEntryBase {
  handle: string
  roleLabel: string
  tenantRef: string | null
  /** Operator-declared parent tenant (`Persona.parentTenantRef`); `null` = undeclared. */
  parentTenantRef: string | null
  privilege: PersonaPrivilege | null
  /** Operator-declared platform-wide (cross-tenant by design) scope; absent = undeclared (`Persona.platformScope`). */
  platformScope?: boolean
  originAllowlist: string[]
  /** Static credential, or the login password / imported cookie-token for `login` personas. */
  secret: string
  canaryMarkers: string[]
  /**
   * Host-attested DB-plant row handles (`kovo-db-plant --auto`), each naming one of `canaryMarkers`; `[]` for a
   * legacy bundle without planted rows (its markers still bind; a planted row pk is never object custody).
   */
  plantedRows: PersonaPlantedRow[]
  /** Extra request headers; `login` personas may carry `$ref(capture:<name>)` slots resolved post-login. */
  extraHeaders: CustodyHeaderMap
}

export interface StaticPersonaBundleEntry extends PersonaBundleEntryBase {
  authKind: 'cookie' | 'bearer' | 'header'
  headerName: string | null
  /** Operator-declared seeded login identity (DB planting fallback when no whoami readback attests one). */
  email: string | null
  /** The signed-in page this persona is checked on (`Persona.verifyPath`); absent = undeclared. */
  verifyPath?: string
}

export interface LoginPersonaBundleEntry extends PersonaBundleEntryBase {
  authKind: 'login'
  loginConfig: PersonaLoginConfig
}

export type PersonaBundleEntry = StaticPersonaBundleEntry | LoginPersonaBundleEntry

const nullableTrimmed = z
  .string()
  .trim()
  .transform(v => (v.length > 0 ? v : null))
  .nullable()
  .optional()

const entryBaseShape = {
  handle: personaHandle,
  roleLabel: shortText.optional(),
  tenantRef: nullableTrimmed,
  parentTenantRef: personaTenantRefSchema,
  privilege: personaPrivilegeSchema,
  platformScope: personaPlatformScopeSchema,
  originAllowlist: z.array(scopedAssetOrigin).min(1),
  secret: z.string().trim().min(1),
  canaryMarkers: z.array(shortText).optional(),
  plantedRows: z.unknown().optional(),
  extraHeaders: z.record(z.string(), z.unknown()).optional(),
}

const bundleEntrySchema = z.discriminatedUnion('authKind', [
  z
    .object({
      ...entryBaseShape,
      authKind: z.enum(['cookie', 'bearer', 'header']),
      headerName: httpHeaderNameSchema.optional(),
      email: z.string().trim().min(1).optional(),
      verifyPath: personaLoginConfigSchema.shape.verifyPath,
    })
    .strict(),
  z
    .object({
      ...entryBaseShape,
      authKind: z.literal('login'),
      loginConfig: personaLoginConfigSchema,
    })
    .strict(),
])

const bundleEnvelopeSchema = z
  .object({ version: z.literal(1), personas: z.array(z.unknown()) })
  .strict()

function openBundleFd(filePath: string): number {
  try {
    return openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ELOOP') {
      throw new PersonaBundleError(
        'symlink',
        `Persona bundle "${filePath}" is a symlink; refusing to follow it.`,
      )
    }
    throw new PersonaBundleError(
      'open_failed',
      `Persona bundle "${filePath}" could not be opened (${code}).`,
    )
  }
}

/** Read the bundle through one `O_NOFOLLOW` FD after verifying regular-file, owner, and `0600` mode. */
function readBundleText(filePath: string): string {
  const fd = openBundleFd(filePath)
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) {
      throw new PersonaBundleError(
        'not_regular_file',
        `Persona bundle "${filePath}" is not a regular file.`,
      )
    }
    if (st.uid !== process.getuid?.()) {
      throw new PersonaBundleError(
        'owner_mismatch',
        `Persona bundle "${filePath}" is not owned by the current user.`,
      )
    }
    if ((st.mode & 0o077) !== 0) {
      const mode = (st.mode & 0o777).toString(8)
      throw new PersonaBundleError(
        'unsafe_mode',
        `Persona bundle "${filePath}" has unsafe permissions (${mode}); must be owner-only (0600).`,
      )
    }
    return readFileSync(fd, 'utf8')
  } finally {
    closeSync(fd)
  }
}

function bundleRows(filePath: string, text: string): unknown[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    // Never forward the SyntaxError message: V8 embeds an input excerpt (credential bytes) in it.
    throw new PersonaBundleError('invalid_json', `Persona bundle "${filePath}" is not valid JSON.`)
  }
  const envelope = bundleEnvelopeSchema.safeParse(parsed)
  const rows = Array.isArray(parsed) ? parsed : envelope.success ? envelope.data.personas : null
  if (rows && rows.length > 0) return rows
  throw new PersonaBundleError(
    'invalid_shape',
    `Persona bundle "${filePath}" must be { "version": 1, "personas": [...] } or a non-empty persona array.`,
  )
}

function parseEntry(filePath: string, index: number, raw: unknown): PersonaBundleEntry {
  const parsed = bundleEntrySchema.safeParse(raw)
  if (!parsed.success) {
    // Issue paths + messages only: never echo received values (entries carry credentials).
    const issues = parsed.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`)
    throw new PersonaBundleError(
      'invalid_entry',
      `Persona bundle "${filePath}" entry ${index} is invalid (${issues.join('; ')}).`,
      index,
    )
  }
  const entry = parsed.data
  let plantedRows: PersonaPlantedRow[]
  try {
    plantedRows = parsePersonaPlantedRows(entry.plantedRows, entry.canaryMarkers ?? [])
  } catch (err) {
    // Fail closed: a planted-row handle must name exactly one of the entry's own registered markers.
    throw new PersonaBundleError(
      'invalid_entry',
      `Persona bundle "${filePath}" entry ${index}: ${(err as Error).message}`,
      index,
    )
  }
  const headerName = entry.authKind === 'login' ? null : (entry.headerName ?? null)
  let extraHeaders: CustodyHeaderMap
  try {
    extraHeaders = normalizePersonaExtraHeaders(entry.extraHeaders, {
      authKind: entry.authKind,
      headerName,
    })
    for (const [name, value] of Object.entries(extraHeaders)) {
      if (captureRefNames(name, value).length > 0 && entry.authKind !== 'login') {
        throw new Error(
          `Persona header "${name}" uses a "$ref(capture:...)" slot, which requires authKind "login".`,
        )
      }
    }
  } catch (err) {
    throw new PersonaBundleError(
      'invalid_entry',
      `Persona bundle "${filePath}" entry ${index} ("${entry.handle}"): ${(err as Error).message}`,
      index,
    )
  }
  const base: PersonaBundleEntryBase = {
    handle: entry.handle,
    roleLabel: entry.roleLabel ?? entry.handle,
    tenantRef: entry.tenantRef ?? null,
    parentTenantRef: entry.parentTenantRef ?? null,
    privilege: entry.privilege ?? null,
    ...(entry.platformScope !== undefined ? { platformScope: entry.platformScope } : {}),
    originAllowlist: entry.originAllowlist,
    secret: entry.secret,
    canaryMarkers: entry.canaryMarkers ?? [],
    plantedRows,
    extraHeaders,
  }
  return entry.authKind === 'login'
    ? { ...base, authKind: 'login', loginConfig: entry.loginConfig }
    : {
        ...base,
        authKind: entry.authKind,
        headerName,
        email: entry.email ?? null,
        ...(entry.verifyPath ? { verifyPath: entry.verifyPath } : {}),
      }
}

/**
 * Load a `0600` multi-persona bundle (`{ version: 1, personas: [...] }` or a bare array). All-or-nothing:
 * the first invalid entry or duplicate handle throws `PersonaBundleError` and no persona is returned.
 */
export function loadPersonaBundleFile(filePath: string): PersonaBundleEntry[] {
  const rows = bundleRows(filePath, readBundleText(filePath))
  const entries: PersonaBundleEntry[] = []
  const seen = new Set<string>()
  for (const [index, raw] of rows.entries()) {
    const entry = parseEntry(filePath, index, raw)
    if (seen.has(entry.handle)) {
      throw new PersonaBundleError(
        'duplicate_handle',
        `Persona bundle "${filePath}" declares handle "${entry.handle}" more than once.`,
        index,
      )
    }
    seen.add(entry.handle)
    entries.push(entry)
  }
  return entries
}
