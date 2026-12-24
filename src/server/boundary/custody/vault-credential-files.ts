import { accessSync, constants, readFileSync, statSync } from 'node:fs'
import {
  CUSTODY_MANIFEST,
  ISSUED_HEADERS,
  SIGN_IN_HEADER_CUSTODY,
} from './custody-manifest-schema.ts'
import { headerCredentialValues, undecidedIssuedValues } from './vault-header-custody.ts'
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

/** A session file as written; `issuedHeaders` only by a version that compared accounts with each other. */
type SessionPayload = Partial<MintedPersonaSession> & { readonly issuedHeaders?: unknown }

/** The parsed JSON of an owner-only session file, unvalidated; null when there is none. */
function readSessionPayload(
  path: string,
): { parsed: SessionPayload; mtimeMs: number; ino: number } | null {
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
  const parsed = JSON.parse(raw) as SessionPayload
  return { parsed, mtimeMs: stat.mtimeMs, ino: stat.ino }
}

const scrubTokensOf = ({ scrubTokens }: SessionPayload): string[] =>
  Array.isArray(scrubTokens)
    ? scrubTokens.filter((v): v is string => typeof v === 'string' && v.length > 0)
    : []

/** The recorded issued values of an older file that may be credentials. */
function legacyIssuedValues(parsed: SessionPayload): string[] {
  if (parsed.issuedHeaders === undefined) return []
  const issued = ISSUED_HEADERS.safeParse(parsed.issuedHeaders)
  if (!issued.success) throw new Error('Invalid persona session issued headers.')
  return undecidedIssuedValues(issued.data, headerCustodyOf(parsed))
}

/**
 * A header session of a version that told credentials from selectors by comparing accounts: it may send a selector in
 * place of the session token, so it is no session any more and the persona signs in afresh.
 */
const isUntrustedHeaderSession = (parsed: SessionPayload): boolean =>
  parsed.issuedHeaders !== undefined && parsed.headerType === 'header'

function headerCustodyOf(parsed: SessionPayload): MintedPersonaSession['headerCustody'] {
  if (parsed.headerCustody === undefined) return undefined
  const custody = SIGN_IN_HEADER_CUSTODY.safeParse(parsed.headerCustody)
  if (!custody.success) throw new Error('Invalid persona session header custody.')
  return custody.data
}

/**
 * The values of an older session file that may be credentials, also when the file is no session (any more). Always
 * `heuristic_derived`: a tenant selector may be among them.
 */
export function readLegacyIssuedHeaderNeedles(path: string): string[] {
  const payload = readSessionPayload(path)
  if (payload === null) return []
  const { parsed } = payload
  const issued = legacyIssuedValues(parsed)
  if (!isUntrustedHeaderSession(parsed)) return issued
  const headerCustody = headerCustodyOf(parsed)
  const bundle = normalizePersonaBundle(parsed.bundle)
  const held = headerCredentialValues({
    ...(bundle ? { bundle } : {}),
    ...(headerCustody ? { headerCustody } : {}),
  })
  const value = typeof parsed.value === 'string' && parsed.value ? [parsed.value] : []
  return [...new Set([...value, ...scrubTokensOf(parsed), ...held, ...issued])]
}

/** The persona's session; null when the file is absent, holds none, or holds one this version does not trust. */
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
    !parsed.value ||
    isUntrustedHeaderSession(parsed)
  ) {
    return null
  }
  const bundle = normalizePersonaBundle(parsed.bundle)
  const custody =
    parsed.custodyManifest === undefined
      ? undefined
      : CUSTODY_MANIFEST.safeParse(parsed.custodyManifest)
  if (custody && !custody.success) throw new Error('Invalid persona session custody manifest.')
  const scrubTokens = [...scrubTokensOf(parsed), ...legacyIssuedValues(parsed)]
  const headerCustody = headerCustodyOf(parsed)
  const session: MintedPersonaSession = {
    headerType: parsed.headerType,
    ...(typeof parsed.headerName === 'string' && parsed.headerName
      ? { headerName: parsed.headerName }
      : {}),
    value: parsed.value,
    ...(typeof parsed.expiresAt === 'number' ? { expiresAt: parsed.expiresAt } : {}),
    adapterUsed: typeof parsed.adapterUsed === 'string' ? parsed.adapterUsed : 'login',
    ...(Array.isArray(parsed.scrubTokens) || scrubTokens.length > 0 ? { scrubTokens } : {}),
    ...(bundle ? { bundle } : {}),
    ...(custody?.data ? { custodyManifest: custody.data } : {}),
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
