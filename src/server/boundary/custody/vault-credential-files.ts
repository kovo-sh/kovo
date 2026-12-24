import { accessSync, constants, readFileSync, statSync } from 'node:fs'
import {
  CUSTODY_MANIFEST,
  ISSUED_HEADERS,
  SIGN_IN_HEADER_CUSTODY,
} from './custody-manifest-schema.ts'
import { undecidedIssuedValues } from './vault-header-custody.ts'
import { staticPersonaFrame } from './persona-extra-headers.ts'
import { loginPersonaFrame } from './vault-login-headers.ts'
import { withPersonaRoutingHeaders } from './persona-routing-headers.ts'
import type { LoginCredentialFilePayload, ResolvedPersona } from './vault-types.ts'
import {
  frameForSessionOrigin,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCredentialFrame,
} from './vault-bundle.ts'

export function readVerifiedSecretFile(path: string): {
  secret: string
  mtimeMs: number
  ino: number
} {
  const stat = statSync(path)
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona credential must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) throw new Error('Persona credential is unavailable.')
  accessSync(path, constants.R_OK)
  const secret = readFileSync(path, 'utf8').replace(/[\r\n]+$/, '')
  if (!secret) throw new Error('Persona credential is unavailable.')
  return { secret, mtimeMs: stat.mtimeMs, ino: stat.ino }
}

/** The parsed JSON of an owner-only session file, unvalidated; null when there is none. */
function readSessionPayload(
  path: string,
): { parsed: Partial<MintedPersonaSession>; mtimeMs: number; ino: number } | null {
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona session file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return null
  accessSync(path, constants.R_OK)
  const raw = readFileSync(path, 'utf8').trim()
  if (!raw) return null
  const parsed = JSON.parse(raw) as Partial<MintedPersonaSession>
  return { parsed, mtimeMs: stat.mtimeMs, ino: stat.ino }
}

function issuedHeadersOf(
  parsed: Partial<MintedPersonaSession>,
): MintedPersonaSession['issuedHeaders'] {
  if (parsed.issuedHeaders === undefined) return undefined
  const issued = ISSUED_HEADERS.safeParse(parsed.issuedHeaders)
  if (!issued.success) throw new Error('Invalid persona session issued headers.')
  return issued.data
}

function headerCustodyOf(
  parsed: Partial<MintedPersonaSession>,
): MintedPersonaSession['headerCustody'] {
  if (parsed.headerCustody === undefined) return undefined
  const custody = SIGN_IN_HEADER_CUSTODY.safeParse(parsed.headerCustody)
  if (!custody.success) throw new Error('Invalid persona session header custody.')
  return custody.data
}

/**
 * Recorded issued values that may be credentials, also from a file that holds no session. Always `heuristic_derived`:
 * a tenant selector may be among them.
 */
export function readLegacyIssuedHeaderNeedles(path: string): string[] {
  const payload = readSessionPayload(path)
  if (payload === null) return []
  const issuedHeaders = issuedHeadersOf(payload.parsed)
  const headerCustody = headerCustodyOf(payload.parsed)
  return undecidedIssuedValues({
    ...(issuedHeaders ? { issuedHeaders } : {}),
    ...(headerCustody ? { headerCustody } : {}),
  })
}

/** The headers the persona's last browser sign-in was issued, whether or not that sign-in left a session. */
export function readRecordedIssuedHeaders(
  path: string,
): NonNullable<MintedPersonaSession['issuedHeaders']> | null {
  const payload = readSessionPayload(path)
  return payload === null ? null : (issuedHeadersOf(payload.parsed) ?? null)
}

/** The persona's session; null when the file is absent or records issued headers alone. */
export function readVerifiedSessionFile(
  path: string,
): { session: MintedPersonaSession; mtimeMs: number; ino: number } | null {
  const payload = readSessionPayload(path)
  if (payload === null) return null
  const { parsed, mtimeMs, ino } = payload
  if (
    (parsed.headerType !== 'cookie' &&
      parsed.headerType !== 'bearer' &&
      parsed.headerType !== 'header') ||
    typeof parsed.value !== 'string' ||
    !parsed.value
  ) {
    return null
  }
  const bundle = normalizePersonaBundle(parsed.bundle)
  const custody =
    parsed.custodyManifest === undefined
      ? undefined
      : CUSTODY_MANIFEST.safeParse(parsed.custodyManifest)
  if (custody && !custody.success) throw new Error('Invalid persona session custody manifest.')
  const issued = issuedHeadersOf(parsed)
  const headerCustody = headerCustodyOf(parsed)
  const session: MintedPersonaSession = {
    headerType: parsed.headerType,
    ...(typeof parsed.headerName === 'string' && parsed.headerName
      ? { headerName: parsed.headerName }
      : {}),
    value: parsed.value,
    ...(typeof parsed.expiresAt === 'number' ? { expiresAt: parsed.expiresAt } : {}),
    adapterUsed: typeof parsed.adapterUsed === 'string' ? parsed.adapterUsed : 'login',
    ...(Array.isArray(parsed.scrubTokens)
      ? {
          scrubTokens: parsed.scrubTokens.filter(
            (v): v is string => typeof v === 'string' && v.length > 0,
          ),
        }
      : {}),
    ...(bundle ? { bundle } : {}),
    ...(custody?.data ? { custodyManifest: custody.data } : {}),
    ...(issued ? { issuedHeaders: issued } : {}),
    ...(headerCustody ? { headerCustody } : {}),
    ...(typeof parsed.updatedAt === 'number' ? { updatedAt: parsed.updatedAt } : {}),
  }
  return { session, mtimeMs, ino }
}

/**
 * Normalize an operator-imported credential (`imported` adapter): trim it and drop a leading `Cookie:` /
 * `Authorization:` header name. `''` when nothing remains; the auth layer validates the credential's form.
 */
export function normalizeImportedSecret(raw: string): string {
  return raw
    .trim()
    .replace(/^(?:cookie|authorization)\s*:\s*/i, '')
    .trim()
}

export function readLoginCredentialFile(
  path: string,
  options: { allowEmptyEmail?: boolean } = {},
): {
  email: string
  password: string
  mtimeMs: number
  ino: number
} {
  const { secret: raw, mtimeMs, ino } = readVerifiedSecretFile(path)
  let parsed: Partial<LoginCredentialFilePayload>
  try {
    parsed = JSON.parse(raw) as Partial<LoginCredentialFilePayload>
  } catch {
    throw new Error('Persona login credential file is corrupted.')
  }
  if (
    typeof parsed.email !== 'string' ||
    (!options.allowEmptyEmail && !parsed.email) ||
    typeof parsed.password !== 'string' ||
    !parsed.password
  ) {
    throw new Error(
      options.allowEmptyEmail
        ? 'Persona login credential file is missing credential secret.'
        : 'Persona login credential file is missing email or password.',
    )
  }
  return { email: parsed.email, password: parsed.password, mtimeMs, ino }
}

function appendHistory(persona: ResolvedPersona, values: readonly (string | undefined)[]) {
  const history = persona.secretHistory ?? (persona.secret ? [persona.secret] : [])
  for (const val of values) {
    if (val && !history.includes(val)) history.push(val)
  }
  persona.secretHistory = history
}

export function refreshPersonaSecret(persona: ResolvedPersona): string {
  if (persona.authKind === 'login') {
    refreshPersonaSession(persona)
    return persona.secret
  }
  if (!persona.secretPath) return persona.secret
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(persona.secretPath)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return persona.secret
    throw err
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona credential must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return persona.secret
  if (stat.mtimeMs !== persona.secretMtimeMs || stat.ino !== persona.secretIno) {
    accessSync(persona.secretPath, constants.R_OK)
    const fresh = readFileSync(persona.secretPath, 'utf8').replace(/[\r\n]+$/, '')
    if (fresh) {
      appendHistory(persona, [persona.secret, fresh])
      persona.secret = fresh
      persona.secretMtimeMs = stat.mtimeMs
      persona.secretIno = stat.ino
    }
  }
  return persona.secret
}

/**
 * Install a custody-adopted session (rotation escrow / re-mint) on the persona and pin the session file's CURRENT
 * `mtimeMs` / `ino`, so {@link refreshPersonaSession} never silently overwrites the adopted credential with the older
 * file; a later rewrite of the file (a newer credential) still wins. An absent file leaves the stamp as is.
 */
export function adoptPersonaSession(persona: ResolvedPersona, session: MintedPersonaSession): void {
  persona.session = session
  if (!persona.sessionPath) return
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(persona.sessionPath)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return
    throw err
  }
  persona.sessionMtimeMs = stat.mtimeMs
  persona.sessionIno = stat.ino
}

export function refreshPersonaSession(persona: ResolvedPersona): MintedPersonaSession | null {
  if (persona.authKind !== 'login') return null
  if (!persona.sessionPath) return persona.session ?? null
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(persona.sessionPath)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return persona.session ?? null
    throw err
  }
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona session file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return persona.session ?? null
  if (
    stat.mtimeMs !== persona.sessionMtimeMs ||
    stat.ino !== persona.sessionIno ||
    !persona.session
  ) {
    const read = readVerifiedSessionFile(persona.sessionPath)
    if (read) {
      appendHistory(persona, [
        persona.session?.value,
        ...(persona.session?.scrubTokens ?? []),
        read.session.value,
        ...(read.session.scrubTokens ?? []),
      ])
      persona.session = read.session
      persona.sessionMtimeMs = read.mtimeMs
      persona.sessionIno = read.ino
    }
  }
  return persona.session ?? null
}

export function buildPersonaHeader(
  persona: ResolvedPersona,
  origin: string,
): Record<string, string> | null {
  if (!persona.originAllowlist.includes(origin)) return null
  let frame: PersonaCredentialFrame | null = null
  if (persona.authKind === 'login') {
    const session = refreshPersonaSession(persona)
    frame = loginPersonaFrame(
      persona,
      session,
      frameForSessionOrigin(session, persona.originAllowlist, origin, persona.headerName),
    )
  } else {
    frame = staticPersonaFrame(persona, refreshPersonaSecret(persona))
  }
  if (frame) frame = withPersonaRoutingHeaders(frame, persona.routingHeaders)
  if (!frame || !Object.keys(frame.headers).length) return null
  return frame.headers
}
