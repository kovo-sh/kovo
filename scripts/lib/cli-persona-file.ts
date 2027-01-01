/**
 * `--persona <handle:file>` credential-file loader and `--persona @<bundle>` multi-persona bundle loader (split from
 * `scripts/lib/cli-scan.ts`).
 */
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import type { z } from 'zod'
import {
  type createPersona,
  enforcePersonaCanaryByteCeiling,
  PERSONA_CANARY_MARKERS_MAX_BYTES,
  personaHandle,
  personaCustodyPolicies,
  personaCustodyPolicySchema,
  personaLoginConfigSchema,
  personaPlatformScopeSchema,
  personaPrincipalIdentifierSchema,
  personaPrivilegeSchema,
  personaPrivileges,
  personaTenantRefSchema,
} from '../../src/domain.ts'
import type {
  PersonaCustodyPolicy,
  PersonaLoginConfig,
  PersonaPlantedRow,
  PersonaPrivilege,
} from '../../src/domain.ts'
import { normalizePersonaExtraHeaders } from '../../src/server/boundary/custody/persona-extra-headers.ts'
import { parsePersonaPlantedRows } from '../../src/server/boundary/custody/persona-planted-rows.ts'
import { normalizePersonaRoutingHeaders } from '../../src/server/boundary/custody/persona-routing-headers.ts'
import {
  captureRefNames,
  loginHeaderTemplates,
} from '../../src/server/boundary/custody/vault-login-headers.ts'
import {
  captureDocumentOf,
  decodeCapture,
} from '../../src/server/boundary/custody/session-snapshot-codec.ts'
import {
  loadPersonaBundleFile,
  PersonaBundleError,
  type PersonaBundleEntry,
} from '../../src/server/runtime/lab/persona-bundle.ts'
import { validateOriginForCli } from './cli-args.ts'

interface ParsedPersonaBase {
  handle: string
  roleLabel: string
  tenantRef?: string | null
  /**
   * Operator-declared parent tenant (JSON persona files and `@bundle` entries; absent = undeclared): an HQ persona over
   * `tenantRef` children, judged by the same `declaredParentTenantOf` ancestry as UI/RPC-declared personas.
   */
  parentTenantRef?: string | null
  privilege?: PersonaPrivilege | null
  /**
   * Operator-attested platform scope (JSON persona files and `@bundle` entries; absent = undeclared): `true` makes the vault persona the
   * canonical `superadmin` (`declaredGridRoleOf`), never a host peer control.
   */
  platformScope?: boolean
  /** Operator-declared custody policy (JSON persona files only; omitted = the vault's lifecycle-implied default). */
  custody?: PersonaCustodyPolicy
  originAllowlist: string[]
  /** Static credential, or the login password / imported cookie-token for `login` personas. */
  secret: string
  canaryMarkers: string[]
  /** Host-attested DB-plant row handles (`kovo-db-plant --auto` bundles / JSON persona files; else `[]`). */
  plantedRows: PersonaPlantedRow[]
  /**
   * Operator-declared non-credential routing headers (JSON persona files only): sent on the wire, never secret needles,
   * replayed on anonymous controls. Credential-bearing names fail closed at load (`normalizePersonaRoutingHeaders`).
   */
  routingHeaders?: Record<string, string>
}

/** Static-credential persona: the secret is sent as-is (`Cookie`, `Authorization: Bearer`, or `headerName`). */
export interface ParsedStaticPersonaConfig extends ParsedPersonaBase {
  authKind: 'cookie' | 'bearer' | 'header'
  headerName?: string
  /** Optional extra request headers sent alongside the primary credential (JSON persona files only). */
  headers?: Record<string, string>
  /** Operator-declared principal behind an opaque cookie jar, bearer token or API key (JSON persona files only). */
  principalIdentifier?: string
  /** The signed-in page this persona is checked on; a `login` persona's is `loginConfig.verifyPath`. */
  verifyPath?: string
  loginConfig?: never
}

/** `login` persona: the vault signs in via `loginConfig`, so isolated prove sessions can be minted per persona. */
export interface ParsedLoginPersonaConfig extends ParsedPersonaBase {
  authKind: 'login'
  loginConfig: PersonaLoginConfig
  headerName?: never
  /** Post-login extra headers (may carry `$ref(capture:<name>)` slots); never sent on the login request itself. */
  headers?: Record<string, string>
}

export type ParsedPersonaConfig = ParsedStaticPersonaConfig | ParsedLoginPersonaConfig

const STATIC_AUTH_KINDS = ['cookie', 'bearer', 'header'] as const
/**
 * Persona-file-only kind for a captured browser session (`kovo auth-capture`): the file carries the captured
 * `storageState` bundle and loads as the vault's `login` persona with the `browser_session` adapter.
 */
export const BROWSER_SESSION_PERSONA_FILE_KIND = 'browser_session'
type PersonaFileAuthKind =
  | ParsedPersonaConfig['authKind']
  | typeof BROWSER_SESSION_PERSONA_FILE_KIND
/** `--persona @<file>` loads a multi-persona bundle instead of one `<handle>:<file>` credential. */
const PERSONA_BUNDLE_SPEC_PREFIX = '@'

/** Canary markers bounded by the registered physical byte ceiling; an over-ceiling list fails closed with its counts. */
function boundedCanaryMarkers(source: string, markers: readonly string[]): string[] {
  const bounded = enforcePersonaCanaryByteCeiling(markers)
  if (bounded.truncatedCount > 0) {
    throw new Error(
      `${source}: canary markers total ${bounded.totalBytes} UTF-8 bytes, over the ` +
        `${PERSONA_CANARY_MARKERS_MAX_BYTES}-byte ceiling (${bounded.truncatedCount} marker(s) would not fit).`,
    )
  }
  return bounded.markers
}

/** Static personas cannot carry `$ref(capture:...)` slots: no login response exists to resolve them. */
function staticPersonaHeaders(
  authKind: ParsedStaticPersonaConfig['authKind'],
  headerName: string | null | undefined,
  raw: unknown,
): Record<string, string> {
  const headers = normalizePersonaExtraHeaders(raw, { authKind, headerName })
  for (const [name, value] of Object.entries(headers)) {
    if (captureRefNames(name, value).length > 0) {
      throw new Error(
        `Persona header "${name}" uses a "$ref(capture:...)" slot, which requires authKind "login".`,
      )
    }
  }
  return headers
}

function parseAuthKind(filePath: string, raw: unknown): PersonaFileAuthKind {
  if (raw === undefined) return 'bearer'
  if (raw === 'login' || raw === BROWSER_SESSION_PERSONA_FILE_KIND) return raw
  const kind = STATIC_AUTH_KINDS.find(k => k === raw)
  if (kind) return kind
  throw new Error(
    `Persona JSON file "${filePath}": unsupported "authKind" (expected cookie, bearer, header, login, or browser_session).`,
  )
}

/**
 * A `browser_session` persona file's captured `storageState` (a `CaptureDocument` or a plain Playwright
 * `storageState`), normalized by the vault's own bundle normalizer and serialized as the vault secret. Errors never
 * echo the bundle (it holds cookies).
 */
function browserSessionSecret(
  filePath: string,
  parsed: Record<string, unknown>,
  targetOrigin: string,
): string {
  if (parsed.secret !== undefined)
    throw new Error(
      `Persona JSON file "${filePath}": authKind "browser_session" takes "storageState", not "secret".`,
    )
  if (parsed.storageState === undefined || parsed.storageState === null)
    throw new Error(
      `Persona JSON file "${filePath}": authKind "browser_session" requires a "storageState" object.`,
    )
  try {
    return JSON.stringify(captureDocumentOf(decodeCapture(parsed.storageState, targetOrigin)))
  } catch (err) {
    throw new Error(
      `Persona JSON file "${filePath}": invalid "storageState" (${(err as Error).message})`,
    )
  }
}

/**
 * A persona file's top-level `verifyPath`, parsed by the vault's own field schema (absent or blank = undeclared). A
 * `login` file declares it in `loginConfig`, so a top-level one there fails closed instead of being dropped.
 */
function parsePersonaFileVerifyPath(
  filePath: string,
  fileAuthKind: PersonaFileAuthKind,
  raw: unknown,
): { verifyPath?: string } {
  if (fileAuthKind === 'login' && raw !== undefined)
    throw new Error(
      `Persona JSON file "${filePath}": with authKind "login", "verifyPath" belongs inside "loginConfig".`,
    )
  const parsed = personaLoginConfigSchema.shape.verifyPath.safeParse(raw)
  if (!parsed.success)
    throw new Error(
      `Persona JSON file "${filePath}": "verifyPath" must be a path starting with "/".`,
    )
  return parsed.data ? { verifyPath: parsed.data } : {}
}

/** Validate a `login` persona's `loginConfig` against the vault's own schema; malformed configs fail closed. */
function parseLoginConfig(filePath: string, raw: unknown): PersonaLoginConfig {
  if (raw === undefined || raw === null) {
    throw new Error(
      `Persona JSON file "${filePath}": authKind "login" requires a "loginConfig" object.`,
    )
  }
  const parsed = personaLoginConfigSchema.safeParse(raw)
  if (parsed.success) return parsed.data
  // Issue paths + messages only: never echo received values (loginConfig may carry API keys).
  const issues = parsed.error.issues.map(i => `${i.path.join('.') || '<root>'}: ${i.message}`)
  throw new Error(`Persona JSON file "${filePath}": invalid "loginConfig" (${issues.join('; ')}).`)
}

export function loadPersonaFile(
  spec: string,
  defaultOrigins: readonly string[],
  localLab = false,
): ParsedPersonaConfig {
  const colonIdx = spec.indexOf(':')
  if (colonIdx <= 0 || colonIdx === spec.length - 1) {
    throw new Error(`Invalid --persona "${spec}": expected "<handle>:<file>".`)
  }
  const handle = personaHandle.parse(spec.slice(0, colonIdx))
  const filePath = resolve(spec.slice(colonIdx + 1))
  if (!existsSync(filePath)) {
    throw new Error(`Persona credential file not found: ${filePath}`)
  }
  const st = statSync(filePath)
  if (!st.isFile()) {
    throw new Error(`Persona credential path is not a regular file: ${filePath}`)
  }
  // Non-negotiable Invariant #2: Persona credential files MUST have 0600 owner-only permissions.
  if ((st.mode & 0o077) !== 0) {
    throw new Error(
      `Persona credential file "${filePath}" has unsafe permissions (${(st.mode & 0o777).toString(8)}); must be owner-only (0600).`,
    )
  }

  const raw = readFileSync(filePath, 'utf8').trim()
  if (!raw) {
    throw new Error(`Persona credential file "${filePath}" is empty.`)
  }

  if (raw.startsWith('{')) {
    let parsed: Record<string, unknown>
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>
    } catch {
      // Never forward the SyntaxError message: V8 embeds an input excerpt (credential bytes) in it.
      throw new Error(`Persona JSON file "${filePath}" is not valid JSON.`)
    }
    const fileAuthKind = parseAuthKind(filePath, parsed.authKind)
    const browserSession = fileAuthKind === BROWSER_SESSION_PERSONA_FILE_KIND
    // A captured browser session is the vault's `login` persona with the `browser_session` adapter.
    const authKind = browserSession ? 'login' : fileAuthKind
    const plainSecret = typeof parsed.secret === 'string' ? parsed.secret.trim() : ''
    if (!browserSession && !plainSecret)
      throw new Error(`Persona JSON file "${filePath}" missing non-empty "secret" field.`)
    if (browserSession && (parsed.headers !== undefined || parsed.headerName !== undefined))
      throw new Error(
        `Persona JSON file "${filePath}": "headers" / "headerName" are not valid with authKind "browser_session".`,
      )
    if (fileAuthKind !== 'login' && parsed.loginConfig !== undefined) {
      throw new Error(
        `Persona JSON file "${filePath}": "loginConfig" is only valid with authKind "login".`,
      )
    }
    const rawAllowlist =
      Array.isArray(parsed.originAllowlist) && parsed.originAllowlist.length > 0
        ? parsed.originAllowlist.map(o => validateOriginForCli(String(o), localLab))
        : [...defaultOrigins]
    if (!rawAllowlist.length) {
      throw new Error(
        `Persona "${handle}" requires at least one allowed origin (--origin or originAllowlist).`,
      )
    }
    const tenantRef =
      typeof parsed.tenantRef === 'string' && parsed.tenantRef.trim()
        ? parsed.tenantRef.trim()
        : null
    const parentTenantRef = parsePersonaFileParentTenantRef(filePath, parsed.parentTenantRef)
    const privilege = parsePersonaFilePrivilege(filePath, parsed.privilege)
    const custody = parsePersonaFileCustody(filePath, parsed.custody)
    const platformScope = parsePersonaFilePlatformScope(filePath, parsed.platformScope)
    const canaryMarkers = boundedCanaryMarkers(
      `Persona JSON file "${filePath}"`,
      Array.isArray(parsed.canaryMarkers) ? parsed.canaryMarkers.map(String) : [],
    )
    const base: ParsedPersonaBase = {
      handle,
      roleLabel:
        typeof parsed.roleLabel === 'string' && parsed.roleLabel.trim()
          ? parsed.roleLabel.trim()
          : handle,
      tenantRef,
      ...(parentTenantRef !== undefined ? { parentTenantRef } : {}),
      privilege,
      ...(platformScope !== undefined ? { platformScope } : {}),
      ...(custody !== undefined ? { custody } : {}),
      originAllowlist: rawAllowlist,
      secret: browserSession
        ? browserSessionSecret(filePath, parsed, rawAllowlist[0] ?? '')
        : plainSecret,
      canaryMarkers,
      plantedRows: personaFilePlantedRows(filePath, parsed.plantedRows, canaryMarkers),
    }
    const headerName = typeof parsed.headerName === 'string' ? parsed.headerName : undefined
    if (authKind === 'login' && headerName !== undefined) {
      // A login persona's session header name comes from its login adapter; a stored one would be dropped.
      throw new Error(
        `Persona JSON file "${filePath}": "headerName" is not valid with authKind "login".`,
      )
    }
    let headers: Record<string, string>
    try {
      headers =
        authKind === 'login'
          ? loginHeaderTemplates(parsed.headers as Record<string, string> | undefined)
          : staticPersonaHeaders(authKind, headerName, parsed.headers)
      const routingHeaders = normalizePersonaRoutingHeaders(
        parsed.routingHeaders,
        { authKind, headerName },
        headers,
      )
      if (Object.keys(routingHeaders).length > 0) base.routingHeaders = routingHeaders
    } catch (err) {
      throw new Error(`Persona JSON file "${filePath}": ${(err as Error).message}`)
    }
    const principalIdentifier = parsePrincipalIdentifier(
      filePath,
      authKind,
      parsed.principalIdentifier,
    )
    const verifyPath = parsePersonaFileVerifyPath(filePath, fileAuthKind, parsed.verifyPath)
    if (authKind === 'login') {
      return {
        ...base,
        authKind,
        loginConfig: browserSession
          ? { adapter: 'browser_session', ...verifyPath }
          : parseLoginConfig(filePath, parsed.loginConfig),
        ...(Object.keys(headers).length > 0 ? { headers } : {}),
      }
    }
    return {
      ...base,
      authKind,
      headerName,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(principalIdentifier !== undefined ? { principalIdentifier } : {}),
      ...verifyPath,
    }
  }

  if (!defaultOrigins.length) {
    throw new Error(`Persona "${handle}" requires at least one --origin.`)
  }
  return {
    handle,
    roleLabel: handle,
    authKind: raw.includes('=') && raw.includes(';') ? 'cookie' : 'bearer',
    originAllowlist: [...defaultOrigins],
    secret: raw,
    canaryMarkers: [],
    plantedRows: [],
  }
}

/** A JSON persona file's declared `principalIdentifier`: static personas only, a non-empty string, else fail closed. */
function parsePrincipalIdentifier(
  filePath: string,
  authKind: ParsedPersonaConfig['authKind'],
  raw: unknown,
): string | undefined {
  if (raw === undefined) return undefined
  const parsed = personaPrincipalIdentifierSchema.safeParse(raw)
  if (authKind === 'login' || !parsed.success || parsed.data === undefined)
    throw new Error(
      `Persona JSON file "${filePath}": "principalIdentifier" must be a non-empty string (at most 320 characters) ` +
        `on an authKind "cookie", "bearer" or "header" persona.`,
    )
  return parsed.data
}

/** DB-attested `plantedRows` of a persona JSON file, validated by the same custody parser as `@bundle` entries. */
function personaFilePlantedRows(
  filePath: string,
  raw: unknown,
  canaryMarkers: readonly string[],
): PersonaPlantedRow[] {
  try {
    return parsePersonaPlantedRows(raw, canaryMarkers)
  } catch (err) {
    throw new Error(`Persona JSON file "${filePath}": ${(err as Error).message}`)
  }
}

/** Legacy persona-file `privilege` spelling that predates the tier enum; it always meant the `member` tier. */
const LEGACY_MEMBER_PRIVILEGE = 'user'

/**
 * The declared `privilege` of a persona JSON file, parsed by the ONE domain enum the bundle loader and the vault RPC
 * use (`viewer < member < editor < admin < owner`, kept verbatim: never a role-label alias that folds `editor` into
 * `member`). Absent / `null` = undeclared. The one legacy spelling `"user"` (pre-enum persona files, trimmed and
 * case-insensitive) is the canonical `member` tier; any other value fails closed naming the accepted tiers.
 */
function parsePersonaFilePrivilege(filePath: string, raw: unknown): PersonaPrivilege | null {
  if (raw === undefined || raw === null) return null
  if (typeof raw === 'string' && raw.trim().toLowerCase() === LEGACY_MEMBER_PRIVILEGE)
    return 'member'
  const parsed = personaPrivilegeSchema.safeParse(raw)
  if (!parsed.success) {
    throw new Error(
      `Persona JSON file "${filePath}": "privilege" must be one of ${personaPrivileges.join(', ')} or null.`,
    )
  }
  return parsed.data ?? null
}

/** The declared `custody` of a persona JSON file (absent = undeclared); an unknown policy fails closed. */
function parsePersonaFileCustody(filePath: string, raw: unknown): PersonaCustodyPolicy | undefined {
  const parsed = personaCustodyPolicySchema.safeParse(raw)
  if (parsed.success) return parsed.data
  throw new Error(
    `Persona JSON file "${filePath}": "custody" must be one of ${personaCustodyPolicies.join(', ')}.`,
  )
}

/** The declared `parentTenantRef` of a persona JSON file, parsed by the vault's own tenant-ref schema; else fail closed. */
function parsePersonaFileParentTenantRef(
  filePath: string,
  raw: unknown,
): string | null | undefined {
  const parsed = personaTenantRefSchema.safeParse(raw)
  if (parsed.success) return parsed.data
  throw new Error(
    `Persona JSON file "${filePath}": "parentTenantRef" must be a string of at most 120 characters or null.`,
  )
}

/** The declared `platformScope` of a persona JSON file (absent = undeclared); a non-boolean fails closed. */
function parsePersonaFilePlatformScope(filePath: string, raw: unknown): boolean | undefined {
  const parsed = personaPlatformScopeSchema.safeParse(raw)
  if (parsed.success) return parsed.data
  throw new Error(`Persona JSON file "${filePath}": "platformScope" must be a boolean.`)
}

function bundleEntryConfig(
  filePath: string,
  entry: PersonaBundleEntry,
  localLab: boolean,
): ParsedPersonaConfig {
  // The bundle schema requires a non-empty `originAllowlist` per persona; each origin is CLI-validated here.
  const originAllowlist = entry.originAllowlist.map(o => validateOriginForCli(o, localLab))
  const base: ParsedPersonaBase = {
    handle: entry.handle,
    roleLabel: entry.roleLabel,
    tenantRef: entry.tenantRef,
    parentTenantRef: entry.parentTenantRef,
    privilege: entry.privilege,
    ...(entry.platformScope !== undefined ? { platformScope: entry.platformScope } : {}),
    originAllowlist,
    secret: entry.secret,
    canaryMarkers: boundedCanaryMarkers(
      `Persona bundle "${filePath}" persona "${entry.handle}"`,
      entry.canaryMarkers,
    ),
    plantedRows: entry.plantedRows,
  }
  const headers = Object.keys(entry.extraHeaders).length > 0 ? { headers: entry.extraHeaders } : {}
  return entry.authKind === 'login'
    ? { ...base, authKind: 'login', loginConfig: entry.loginConfig, ...headers }
    : {
        ...base,
        authKind: entry.authKind,
        ...(entry.headerName ? { headerName: entry.headerName } : {}),
        ...(entry.verifyPath !== undefined ? { verifyPath: entry.verifyPath } : {}),
        ...headers,
      }
}

/**
 * Load a `--persona` spec: `<handle>:<file>` yields one persona; `@<file>` yields every persona of a 0600
 * multi-persona bundle (`loadPersonaBundleFile`: `O_NOFOLLOW`, owner-only, all-or-nothing parse). A bundle load
 * emits one `cli.persona_bundle.loaded` telemetry line (counts only, never credential bytes) on stderr.
 */
export function loadPersonaSpecs(
  spec: string,
  defaultOrigins: readonly string[],
  localLab = false,
): ParsedPersonaConfig[] {
  if (!spec.startsWith(PERSONA_BUNDLE_SPEC_PREFIX))
    return [loadPersonaFile(spec, defaultOrigins, localLab)]
  const filePath = resolve(spec.slice(PERSONA_BUNDLE_SPEC_PREFIX.length))
  let entries: PersonaBundleEntry[]
  try {
    entries = loadPersonaBundleFile(filePath)
  } catch (err) {
    if (err instanceof PersonaBundleError)
      throw new Error(`Persona bundle rejected (${err.code}): ${err.message}`)
    throw err
  }
  const personas = entries.map(e => bundleEntryConfig(filePath, e, localLab))
  const telemetry = {
    event: 'cli.persona_bundle.loaded',
    personas: personas.length,
    loginPersonas: personas.filter(p => p.authKind === 'login').length,
    extraHeaderPersonas: personas.filter(p => p.headers !== undefined).length,
  }
  console.error(`[kovo] ${JSON.stringify(telemetry)}`)
  return personas
}

/** Vault `createProjectPersona` input for a parsed CLI persona; `login` personas keep `authKind` + `loginConfig`. */
export function cliPersonaCreateInput(
  p: ParsedPersonaConfig,
  projectId: string,
): z.output<typeof createPersona> {
  const base = {
    requestId: randomUUID(),
    projectId,
    handle: p.handle,
    roleLabel: p.roleLabel,
    ...(p.tenantRef !== undefined ? { tenantRef: p.tenantRef } : {}),
    ...(p.parentTenantRef !== undefined ? { parentTenantRef: p.parentTenantRef } : {}),
    ...(p.privilege !== undefined ? { privilege: p.privilege } : {}),
    ...(p.platformScope !== undefined ? { platformScope: p.platformScope } : {}),
    ...(p.custody !== undefined ? { custody: p.custody } : {}),
    originAllowlist: p.originAllowlist,
    secret: p.secret,
    canaryMarkers: p.canaryMarkers,
  }
  return p.authKind === 'login'
    ? { ...base, authKind: 'login', loginConfig: p.loginConfig }
    : {
        ...base,
        authKind: p.authKind,
        headerName: p.headerName,
        ...(p.principalIdentifier !== undefined
          ? { principalIdentifier: p.principalIdentifier }
          : {}),
        ...(p.verifyPath !== undefined ? { verifyPath: p.verifyPath } : {}),
      }
}
