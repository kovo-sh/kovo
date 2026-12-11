/** `--persona <handle:file>` credential-file loader (split from `scripts/cli.ts`; re-exported there). */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { personaHandle } from '../../src/domain.ts'
import type { PersonaPrivilege } from '../../src/domain.ts'
import { normalizeRole } from '../../src/server/oracle-invariants.ts'
import { normalizePersonaExtraHeaders } from '../../src/server/boundary/custody/persona-extra-headers.ts'
import { validateOriginForCli } from './cli-args.ts'

export interface ParsedPersonaConfig {
  handle: string
  roleLabel: string
  tenantRef?: string | null
  privilege?: PersonaPrivilege | null
  authKind: 'cookie' | 'bearer' | 'header'
  headerName?: string
  /** Optional extra request headers sent alongside the primary credential (JSON persona files only). */
  headers?: Record<string, string>
  originAllowlist: string[]
  secret: string
  canaryMarkers: string[]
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
    const authKind =
      parsed.authKind === 'cookie' || parsed.authKind === 'bearer' || parsed.authKind === 'header'
        ? parsed.authKind
        : 'bearer'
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
    const headerName = typeof parsed.headerName === 'string' ? parsed.headerName : undefined
    let headers: Record<string, string>
    try {
      headers = normalizePersonaExtraHeaders(parsed.headers, { authKind, headerName })
    } catch (err) {
      throw new Error(`Persona JSON file "${filePath}": ${(err as Error).message}`)
    }
    return {
      handle,
      roleLabel:
        typeof parsed.roleLabel === 'string' && parsed.roleLabel.trim()
          ? parsed.roleLabel.trim()
          : handle,
      tenantRef,
      privilege,
      authKind,
      headerName,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      originAllowlist: rawAllowlist,
      secret,
      canaryMarkers: Array.isArray(parsed.canaryMarkers)
        ? parsed.canaryMarkers.map(String).slice(0, 16)
        : [],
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
