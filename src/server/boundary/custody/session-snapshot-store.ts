/**
 * The one writer of persona session files. A commit replaces `<credId>.v3.session` atomically and keeps every secret any
 * generation held; the same needles are mirrored to `<credId>.retired`, which an older server also reads, so neither a
 * rotation nor a rollback ever leaves one unredacted. The credential file and a legacy `<credId>.session` are never
 * rewritten: a rolled-back server still reads both. A commit is synchronous, so writers of one process never interleave
 * and an abort never lands inside one.
 */
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import {
  type CaptureSnapshot,
  decodeCapture,
  parseStoredSessionFile,
  sessionOfSnapshot,
  snapshotOfSession,
  type StoredSessionFile,
} from './session-snapshot-codec.ts'
import type { MintedPersonaSession } from './vault-bundle.ts'
import {
  credentialPathOf,
  LEGACY_SESSION_SUFFIX,
  readLegacyIssuedHeaderNeedles,
  readSessionFile,
  readVerifiedSecretFile,
  readVerifiedSessionFile,
  SESSION_SNAPSHOT_SUFFIX,
  sessionFileStamp,
  statIfPresent,
} from './vault-credential-files.ts'
import { issuedHeaderValues, rollHeaderCustody } from './vault-header-custody.ts'
import { readRetiredPersonaNeedles, writeRetiredPersonaNeedles } from './vault-retired-needles.ts'
import { createSecretNeedleBuilder, looksLikeCookieHeaderString } from './vault-secret-needles.ts'
import type { ResolvedPersona } from './vault-types.ts'

/** The session file of a credential file. */
export const sessionPathOf = (credentialPath: string): string =>
  credentialPath + SESSION_SNAPSHOT_SUFFIX

/** What the credential's session file recorded as its full browser state; null when it holds none. */
function storedCaptureOf(sessionPath: string): CaptureSnapshot | null {
  const read = readSessionFile(sessionPath)
  return read?.kind === 'v3' ? read.file.capture : null
}

/** Atomically replace an owner-only file. */
function replaceOwnerOnlyFile(path: string, body: string): void {
  const dir = dirname(path)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  const staging = `${path}.${randomUUID()}.tmp`
  try {
    writeFileSync(staging, body, { mode: 0o600, flag: 'wx' })
    chmodSync(staging, 0o600)
    renameSync(staging, path)
  } catch (err) {
    rmSync(staging, { force: true })
    throw err
  }
}

/** Add `values` to the credential's retired needles; writes only when one is new. */
function retireNeedles(credentialPath: string, values: readonly string[]): void {
  const held = new Set(readRetiredPersonaNeedles(credentialPath))
  const fresh = values.filter(value => value !== '' && !held.has(value))
  if (fresh.length > 0) writeRetiredPersonaNeedles(credentialPath, [...held, ...fresh])
}

function commit(
  sessionPath: string,
  session: MintedPersonaSession,
  capture: CaptureSnapshot | null,
): MintedPersonaSession {
  // An unreadable or corrupt prior file fails closed: overwriting it would silently drop its needles.
  const prior = readSessionFile(sessionPath)
  const priorSession = readVerifiedSessionFile(sessionPath)?.session ?? null
  const needles = createSecretNeedleBuilder()
  const addToken = (token: string, isCookieHeader: boolean) => {
    if (!token) return
    if (isCookieHeader || looksLikeCookieHeaderString(token))
      needles.addCookieHeader('[session]', token, 'heuristic_derived')
    else needles.addRaw('[session]', token, 'heuristic_derived')
  }
  if (prior?.kind === 'v3') for (const token of prior.file.scrubTokens) addToken(token, false)
  // Oldest first: a header whose value changed on one origin between generations becomes a needle.
  for (const held of [prior?.kind === 'v3' ? prior.file.capture : null, capture])
    if (held !== null) needles.addCapture('[session]', held)
  for (const held of [priorSession, session]) {
    if (held === null) continue
    addToken(held.value, held.headerType === 'cookie')
    for (const token of held.scrubTokens ?? []) addToken(token, false)
    needles.addBundle('[session]', held.bundle)
  }
  const scrubTokens = needles.values()
  // Issued headers keep their tier across rotations: the shape gate above would drop a short retired token. A file this
  // version drains is no session, but all it recorded is retired the same way.
  const drained = priorSession === null ? readLegacyIssuedHeaderNeedles(sessionPath) : []
  const headerCustody = rollHeaderCustody(
    drained.length > 0
      ? { headerCustody: { minted: {}, companions: {}, retired: drained } }
      : priorSession,
    session,
  )
  const updatedAt = Date.now()
  const stored = headerCustody ? { ...session, headerCustody } : session
  const scoped = snapshotOfSession(stored, updatedAt)
  const file: StoredSessionFile = {
    v: 3,
    revision: prior?.kind === 'v3' ? prior.file.revision + 1 : 1,
    updatedAt,
    session: scoped,
    capture: capture ?? (prior?.kind === 'v3' ? prior.file.capture : null),
    scrubTokens,
  }
  const body = JSON.stringify(file)
  parseStoredSessionFile(JSON.parse(body)) // never store what a later read would refuse
  // Needles first: a crash between the two writes over-redacts, never under-redacts.
  retireNeedles(credentialPathOf(sessionPath), [
    ...scrubTokens,
    ...issuedHeaderValues(stored),
  ])
  replaceOwnerOnlyFile(sessionPath, body)
  return { ...sessionOfSnapshot(scoped), scrubTokens, updatedAt }
}

/** Store a minted session; a captured browser state beside it is kept. */
export function commitPersonaSessionSnapshot(
  sessionPath: string,
  session: MintedPersonaSession,
): MintedPersonaSession {
  return commit(sessionPath, session, null)
}

/** Store a browser sign-in: its full state and the session scoped from it, as one generation. */
export function commitCapturedSession(
  credentialPath: string,
  captured: { readonly capture: CaptureSnapshot; readonly session: MintedPersonaSession },
): MintedPersonaSession {
  return commit(sessionPathOf(credentialPath), captured.session, captured.capture)
}

/**
 * The full browser state of a captured persona: the last committed one, else the credential file as it was imported. A
 * credential file newer than the commit wins (a rolled-back server refreshed it).
 */
export function readPersonaCapture(credentialPath: string): {
  readonly capture: CaptureSnapshot
  readonly mtimeMs: number
  readonly ino: number
} {
  const { secret, mtimeMs, ino } = readVerifiedSecretFile(credentialPath)
  const sessionPath = sessionPathOf(credentialPath)
  const stored = storedCaptureOf(sessionPath)
  if (stored !== null && (statIfPresent(sessionPath)?.mtimeMs ?? 0) >= mtimeMs)
    return { capture: stored, mtimeMs, ino }
  let document: unknown
  try {
    document = JSON.parse(secret)
  } catch {
    throw new Error('Persona browser session credential file is corrupted.')
  }
  return { capture: decodeCapture(document), mtimeMs, ino }
}

/**
 * Forget the minted session after an edit. The refreshed browser state stays: it is the persona's live credential. An
 * unreadable file is removed whole, since an edit is how an operator recovers from one.
 */
export function dropMintedSession(credentialPath: string): void {
  const sessionPath = sessionPathOf(credentialPath)
  let stored: StoredSessionFile | null = null
  try {
    const read = readSessionFile(sessionPath)
    if (read?.kind === 'v3') stored = read.file
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    console.warn(JSON.stringify({ type: 'custody.snapshot.unreadable_dropped', error }))
  }
  removeSessionFiles(credentialPath)
  if (stored === null || stored.capture === null) return
  const revision = stored.revision + 1
  const kept = { ...stored, revision, updatedAt: Date.now(), session: null, scrubTokens: [] }
  replaceOwnerOnlyFile(sessionPath, JSON.stringify(kept satisfies StoredSessionFile))
}

/** Remove every session file of a credential. */
export function removeSessionFiles(credentialPath: string): void {
  for (const suffix of [SESSION_SNAPSHOT_SUFFIX, LEGACY_SESSION_SUFFIX])
    rmSync(credentialPath + suffix, { force: true })
}

/**
 * Keep an adopted credential (rotation escrow / re-mint) among the needles on disk, so every later read of the run
 * redacts it too. A persona deleted or re-credentialed mid-run has no file to keep needles beside.
 */
export function recordAdoptedNeedle(
  persona: Pick<ResolvedPersona, 'secretPath'>,
  carrier: 'cookie' | 'header',
  value: string,
): void {
  if (!persona.secretPath || statIfPresent(persona.secretPath) === null) return
  const needles = createSecretNeedleBuilder()
  if (carrier === 'cookie') needles.addCookieHeader('[adopted]', value, 'primary_credential')
  else needles.addRaw('[adopted]', value, 'primary_credential')
  retireNeedles(persona.secretPath, needles.values())
}

/**
 * Install a custody-adopted session on the persona and pin the session file's CURRENT stamp, so `refreshPersonaSession`
 * never overwrites the adopted credential with the older file; a later rewrite of the file still wins.
 */
export function adoptPersonaSession(persona: ResolvedPersona, session: MintedPersonaSession): void {
  persona.session = session
  recordAdoptedNeedle(persona, session.headerType === 'cookie' ? 'cookie' : 'header', session.value)
  const stamp = persona.sessionPath ? sessionFileStamp(persona.sessionPath) : null
  if (stamp === null) return
  persona.sessionMtimeMs = stamp.mtimeMs
  persona.sessionIno = stamp.ino
}
