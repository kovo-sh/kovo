/** `--persona <handle:file>` credential-file loader (split from `scripts/cli.ts`; re-exported there). */
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import type { z } from 'zod'
import { type createPersona, personaHandle, personaLoginConfigSchema } from '../../src/domain.ts'
import type { PersonaLoginConfig, PersonaPrivilege } from '../../src/domain.ts'
import { normalizeRole } from '../../src/server/oracle-invariants.ts'
import { normalizePersonaExtraHeaders } from '../../src/server/boundary/custody/persona-extra-headers.ts'
import { validateOriginForCli } from './cli-args.ts'

interface ParsedPersonaBase {
  handle: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  originAllowlist: string[]
  /** Static credential, or the login password / imported cookie-token for `login` personas. */
  secret: string
  canaryMarkers: string[]
}

/** Static-credential persona: the secret is sent as-is (`Cookie`, `Authorization: Bearer`, or `headerName`). */
export interface ParsedStaticPersonaConfig extends ParsedPersonaBase {
  authKind: 'cookie' | 'bearer' | 'header'
  headerName?: string
  /** Optional extra request headers sent alongside the primary credential (JSON persona files only). */
  headers?: Record<string, string>
  loginConfig?: never
}

/** `login` persona: the vault signs in via `loginConfig`, so isolated prove sessions can be minted per persona. */
export interface ParsedLoginPersonaConfig extends ParsedPersonaBase {
  authKind: 'login'
  loginConfig: PersonaLoginConfig
  headerName?: never
  /** The vault writes no extra-header sidecar for login personas. */
  headers?: never
}

export type ParsedPersonaConfig = ParsedStaticPersonaConfig | ParsedLoginPersonaConfig

const STATIC_AUTH_KINDS = ['cookie', 'bearer', 'header'] as const

function parseAuthKind(filePath: string, raw: unknown): ParsedPersonaConfig['authKind'] {
  if (raw === undefined) return 'bearer'
  if (raw === 'login') return raw
  const kind = STATIC_AUTH_KINDS.find(k => k === raw)
  if (kind) return kind
  throw new Error(
    `Persona JSON file "${filePath}": unsupported "authKind" (expected cookie, bearer, header, or login).`,
  )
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
    const secret = typeof parsed.secret === 'string' ? parsed.secret.trim() : ''
    if (!secret)
      throw new Error(`Persona JSON file "${filePath}" missing non-empty "secret" field.`)
    const authKind = parseAuthKind(filePath, parsed.authKind)
    if (authKind !== 'login' && parsed.loginConfig !== undefined) {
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
    const privilege = typeof parsed.privilege === 'string' ? normalizeRole(parsed.privilege) : null
    const base: ParsedPersonaBase = {
      handle,
      roleLabel:
        typeof parsed.roleLabel === 'string' && parsed.roleLabel.trim()
          ? parsed.roleLabel.trim()
          : handle,
      tenantRef,
      privilege,
      originAllowlist: rawAllowlist,
      secret,
      canaryMarkers: Array.isArray(parsed.canaryMarkers)
        ? parsed.canaryMarkers.map(String).slice(0, 16)
        : [],
    }
    if (authKind === 'login') {
      if (parsed.headers !== undefined || parsed.headerName !== undefined) {
        throw new Error(
          `Persona JSON file "${filePath}": "headers"/"headerName" are not supported with authKind "login".`,
        )
      }
      return { ...base, authKind, loginConfig: parseLoginConfig(filePath, parsed.loginConfig) }
    }
    const headerName = typeof parsed.headerName === 'string' ? parsed.headerName : undefined
    let headers: Record<string, string>
    try {
      headers = normalizePersonaExtraHeaders(parsed.headers, { authKind, headerName })
    } catch (err) {
      throw new Error(`Persona JSON file "${filePath}": ${(err as Error).message}`)
    }
    return {
      ...base,
      authKind,
      headerName,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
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
  }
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
    ...(p.privilege !== undefined ? { privilege: p.privilege } : {}),
    originAllowlist: p.originAllowlist,
    secret: p.secret,
    canaryMarkers: p.canaryMarkers,
  }
  return p.authKind === 'login'
    ? { ...base, authKind: 'login', loginConfig: p.loginConfig }
    : { ...base, authKind: p.authKind, headerName: p.headerName }
}
