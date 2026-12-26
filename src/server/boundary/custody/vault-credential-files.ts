import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'
import { accessSync, constants, readFileSync, type Stats, statSync } from 'node:fs'
import {
  CUSTODY_MANIFEST,
  ISSUED_HEADERS,
  SIGN_IN_HEADER_CUSTODY,
} from './custody-manifest-schema.ts'
import { issuedHeaderValues } from './vault-header-custody.ts'
import { staticPersonaFrame } from './persona-extra-headers.ts'
import { loginPersonaFrame } from './vault-login-headers.ts'
import { withPersonaRoutingHeaders } from './persona-routing-headers.ts'
import {
  parseStoredSessionFile,
  sessionOfSnapshot,
  type StoredSessionFile,
} from './session-snapshot-codec.ts'
import type { LoginCredentialFilePayload, ResolvedPersona } from './vault-types.ts'
import {
  frameForSessionOrigin,
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCredentialBundle,
  type PersonaCredentialFrame,
  type PersonaStorageSnapshot,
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

/** A legacy (`<credId>.session`) file as written; `issuedHeaders` only by a version that compared accounts. */
type SessionPayload = Partial<MintedPersonaSession> & {
  readonly issuedHeaders?: unknown
  readonly bundle?: PersonaCredentialBundle & {
    readonly storage?: PersonaStorageSnapshot
    readonly storageOrigins?: readonly string[]
  }
}

/** A session file of either version, unvalidated for a legacy one. */
export type SessionFileRead = { readonly mtimeMs: number; readonly ino: number } & (
  | { readonly kind: 'v3'; readonly file: StoredSessionFile }
  | { readonly kind: 'legacy'; readonly parsed: SessionPayload }
)

export const SESSION_SNAPSHOT_SUFFIX = PERSONA_SIDECARS.session_v3.suffix
export const LEGACY_SESSION_SUFFIX = PERSONA_SIDECARS.session_legacy.suffix

/** The `<credId>` file a session file belongs to. */
export function credentialPathOf(sessionPath: string): string {
  for (const suffix of [SESSION_SNAPSHOT_SUFFIX, LEGACY_SESSION_SUFFIX])
    if (sessionPath.endsWith(suffix)) return sessionPath.slice(0, -suffix.length)
  return sessionPath
}

export function statIfPresent(path: string): Stats | null {
  try {
    return statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * The file that holds the session of `sessionPath`: itself, or its legacy sibling when that is the only one or the
 * newer one (a rolled-back server signed in again after the snapshot was written).
 */
function activeSessionFile(sessionPath: string): { path: string; stat: Stats } | null {
  const own = statIfPresent(sessionPath)
  const legacyPath = credentialPathOf(sessionPath) + LEGACY_SESSION_SUFFIX
  const legacy = sessionPath.endsWith(SESSION_SNAPSHOT_SUFFIX) ? statIfPresent(legacyPath) : null
  if (legacy !== null && (own === null || legacy.mtimeMs > own.mtimeMs))
    return { path: legacyPath, stat: legacy }
  return own === null ? null : { path: sessionPath, stat: own }
}

/** The session file of `sessionPath`; null when there is none. */
export function readSessionFile(sessionPath: string): SessionFileRead | null {
  const active = activeSessionFile(sessionPath)
  if (active === null) return null
  const { path, stat } = active
  if ((stat.mode & 0o077) !== 0)
    throw new Error('Persona session file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return null
  accessSync(path, constants.R_OK)
  const raw = readFileSync(path, 'utf8').trim()
  if (!raw) return null
  const parsed = JSON.parse(raw) as SessionPayload & { readonly v?: unknown }
  const at = { mtimeMs: stat.mtimeMs, ino: stat.ino }
  return parsed.v === 3
    ? { kind: 'v3', file: parseStoredSessionFile(parsed), ...at }
    : { kind: 'legacy', parsed, ...at }
}

/** A legacy bundle; one written before per-origin storage keyed its one snapshot by `storageOrigins`. */
function legacyBundleOf({ bundle }: SessionPayload): PersonaCredentialBundle | undefined {
  if (!bundle?.storage || bundle.storageByOrigin) return normalizePersonaBundle(bundle)
  const { storage } = bundle
  const byOrigin = (bundle.storageOrigins ?? []).map(origin => [origin, storage] as const)
  return normalizePersonaBundle({ ...bundle, storageByOrigin: Object.fromEntries(byOrigin) })
}

const scrubTokensOf = ({ scrubTokens }: SessionPayload): string[] =>
  Array.isArray(scrubTokens)
    ? scrubTokens.filter((v): v is string => typeof v === 'string' && v.length > 0)
    : []

/**
 * A session of a version that told credentials from selectors by comparing accounts: whatever its `headerType`, its
 * bundle may send a selector in place of the session token, or nothing at all where a header was withdrawn. It is no
 * session any more and the persona signs in afresh.
 */
const isUntrustedHeaderSession = (parsed: SessionPayload): boolean =>
  parsed.issuedHeaders !== undefined

function headerCustodyOf(parsed: SessionPayload): MintedPersonaSession['headerCustody'] {
  if (parsed.headerCustody === undefined) return undefined
  const custody = SIGN_IN_HEADER_CUSTODY.safeParse(parsed.headerCustody)
  if (!custody.success) throw new Error('Invalid persona session header custody.')
  return custody.data
}

/**
 * The secrets of a session file {@link isUntrustedHeaderSession} drains, all primary needles: nothing says which issued
 * value was a selector, so none is left out. Empty for every other file. A `Cookie` value is not repeated whole: the
 * writer already put the cookie values worth scrubbing among `scrubTokens`.
 */
export function readLegacyIssuedHeaderNeedles(path: string): string[] {
  const read = readSessionFile(path)
  if (read?.kind !== 'legacy') return []
  const { parsed } = read
  if (!isUntrustedHeaderSession(parsed)) return []
  const recorded = ISSUED_HEADERS.safeParse(parsed.issuedHeaders)
  if (!recorded.success) throw new Error('Invalid persona session issued headers.')
  const issued = Object.values(recorded.data).flatMap(headers => Object.values(headers))
  const headerCustody = headerCustodyOf(parsed)
  const bundle = legacyBundleOf(parsed)
  const held = issuedHeaderValues({
    ...(bundle ? { bundle } : {}),
    ...(headerCustody ? { headerCustody } : {}),
  })
  const value =
    typeof parsed.value === 'string' && parsed.headerType !== 'cookie' ? [parsed.value] : []
  const values = [...value, ...scrubTokensOf(parsed), ...held, ...issued]
  return [...new Set(values.filter(Boolean))]
}

/** The persona's session; null when the file is absent, holds none, or holds one this version does not trust. */
export function readVerifiedSessionFile(
  path: string,
): { session: MintedPersonaSession; mtimeMs: number; ino: number } | null {
  const read = readSessionFile(path)
  if (read === null) return null
  const { mtimeMs, ino } = read
  if (read.kind === 'v3') {
    const { session, scrubTokens, updatedAt } = read.file
    if (session === null) return null
    const minted = { ...sessionOfSnapshot(session), scrubTokens: [...scrubTokens], updatedAt }
    return { session: minted, mtimeMs, ino }
  }
  const { parsed } = read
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
  const bundle = legacyBundleOf(parsed)
  const custody =
    parsed.custodyManifest === undefined
      ? undefined
      : CUSTODY_MANIFEST.safeParse(parsed.custodyManifest)
  if (custody && !custody.success) throw new Error('Invalid persona session custody manifest.')
  const headerCustody = headerCustodyOf(parsed)
  const session: MintedPersonaSession = {
    headerType: parsed.headerType,
    ...(typeof parsed.headerName === 'string' && parsed.headerName
      ? { headerName: parsed.headerName }
      : {}),
    value: parsed.value,
    ...(typeof parsed.expiresAt === 'number' ? { expiresAt: parsed.expiresAt } : {}),
    adapterUsed: typeof parsed.adapterUsed === 'string' ? parsed.adapterUsed : 'login',
    ...(Array.isArray(parsed.scrubTokens) ? { scrubTokens: scrubTokensOf(parsed) } : {}),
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

/** The current stamp of the file `refreshPersonaSession` compares against. */
export function sessionFileStamp(sessionPath: string): { mtimeMs: number; ino: number } | null {
  const stat = activeSessionFile(sessionPath)?.stat
  return stat === undefined ? null : { mtimeMs: stat.mtimeMs, ino: stat.ino }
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

export function refreshPersonaSession(persona: ResolvedPersona): MintedPersonaSession | null {
  if (persona.authKind !== 'login') return null
  if (!persona.sessionPath) return persona.session ?? null
  const stat = activeSessionFile(persona.sessionPath)?.stat
  if (stat === undefined) return persona.session ?? null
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
  origin: CanonicalOrigin,
): PersonaCredentialFrame['headers'] | null {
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
