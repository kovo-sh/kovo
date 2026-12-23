/**
 * What the project's other browser sign-ins observed: the headers each one was issued per origin, kept in its session
 * file (`MintedPersonaSession.issuedHeaders`), also when that sign-in proved no credential and holds no session. One account alone cannot tell its session token from a project id the
 * app also insists on, but two accounts can: a value two accounts share names neither of them, so the header carrying
 * it is tenant context for every persona. The accounts are the distinct sign-in identifiers, never two personas of one.
 */
import { canonicalPersonaLoginAdapter } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { isBrowserSessionConfig } from '../custody/vault.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import type { PersonaOriginAttachment } from '../custody/vault-bundle.ts'
import { writePersonaSessionFile } from '../custody/vault-browser-session.ts'
import { readRecordedIssuedHeaders } from '../custody/vault-credential-files.ts'

/** Header values one account was issued on one origin, by candidate name (`issued-session-headers.ts`). */
export interface PeerIssuedHeaders {
  /** The peer's sign-in identifier, normalized by {@link accountOf}. */
  readonly account: string
  readonly headers: ReadonlyMap<string, string>
}

/** Header names per origin that turned out to be tenant context. */
export type TenantContextHeaders = ReadonlyMap<string, ReadonlySet<string>>

/** The project's other browser sign-ins, read afresh on every call. */
export interface SignInPeers {
  /** Headers issued on `origin` to every other account. */
  readonly issuedOn: (origin: string) => readonly PeerIssuedHeaders[]
  /** Drop headers now known to be tenant context from the sessions the other personas already hold. */
  readonly withdraw: (context: TenantContextHeaders) => void
}

export const accountOf = (identifier: string): string => identifier.trim().toLowerCase()

/** Candidate names under which two of the accounts (`own` and `peers`) were issued the same value. */
export function sharedHeaderNames(
  own: PeerIssuedHeaders,
  peers: readonly PeerIssuedHeaders[],
): Set<string> {
  const holder = new Map<string, string>()
  const shared = new Set<string>()
  for (const { account, headers } of [own, ...peers])
    for (const [name, value] of headers) {
      const key = `${name}\0${value}`
      const first = holder.get(key) ?? account
      holder.set(key, first)
      if (first !== account) shared.add(name)
    }
  return shared
}

/** `session` without the issued headers in `context`; null when it carries none. Declared headers are the operator's. */
function withoutContextHeaders(
  session: MintedPersonaSession,
  context: TenantContextHeaders,
  declared: ReadonlySet<string>,
): MintedPersonaSession | null {
  let changed = false
  const attachments = (session.bundle?.attachments ?? []).map(
    (attachment): PersonaOriginAttachment => {
      const names = context.get(attachment.origin)
      const kept = Object.entries(attachment.headers ?? {}).filter(
        ([name]) => !names?.has(name) || declared.has(name.toLowerCase()),
      )
      if (kept.length === Object.keys(attachment.headers ?? {}).length) return attachment
      changed = true
      const { headers: _dropped, ...rest } = attachment
      return kept.length > 0 ? { ...rest, headers: Object.fromEntries(kept) } : rest
    },
  )
  if (!changed) return null
  const next = { ...session, bundle: { ...session.bundle, attachments } }
  if (session.headerType !== 'header') return next
  // The primary credential of a header session is one of its attachment headers: name one it still carries.
  const { headerName: _name, value: _value, ...rest } = next
  const primary = attachments.flatMap(({ headers }) => Object.entries(headers ?? {}))[0]
  return primary
    ? { ...rest, headerName: primary[0], value: String(primary[1]) }
    : { ...rest, headerType: 'cookie', value: 'imported-session-state' }
}

/** The {@link SignInPeers} of `persona` (signing in as `identifier`) among the project's stored sessions. */
export function projectSignInPeers(input: {
  readonly storage: Store
  readonly projectId: string
  readonly persona: Pick<ResolvedPersona, 'id' | 'handle'>
  readonly identifier: string
  readonly custody: CustodyVault
  /** A held session changed on disk: live copies of it follow. */
  readonly onWithdrawn: (handle: string, session: MintedPersonaSession) => void
}): SignInPeers {
  const { storage, projectId, persona, custody } = input
  const own = accountOf(input.identifier)
  /** Every other browser sign-in that recorded issued headers; an unreadable one is logged and proves nothing. */
  const holders = () =>
    storage.session.listProjectPersonas(projectId).flatMap(row => {
      const { loginConfig } = row
      if (row.id === persona.id || row.authKind !== 'login' || !loginConfig) return []
      if (canonicalPersonaLoginAdapter(loginConfig.adapter) !== 'browser_session') return []
      if (isBrowserSessionConfig(loginConfig)) return []
      try {
        const peer = custody.resolvePersonas(storage, projectId, [row.id]).get(row.handle)
        const { session, sessionPath, secretPath } = peer ?? {}
        if (!sessionPath || !secretPath) return []
        const issued = readRecordedIssuedHeaders(sessionPath)
        if (issued === null) return []
        const account = accountOf(custody.readLoginCredentials(secretPath).email)
        const declared = new Set(Object.keys(loginConfig.headers ?? {}).map(n => n.toLowerCase()))
        return [{ handle: row.handle, account, issued, session, sessionPath, declared }]
      } catch (error) {
        console.warn(
          JSON.stringify({
            type: 'auth.session_headers.peer_unreadable',
            persona: persona.handle,
            peer: row.handle,
            error: error instanceof Error ? error.name : 'unknown',
          }),
        )
        return []
      }
    })
  return {
    issuedOn: origin =>
      holders()
        .filter(({ account }) => account !== own)
        .map(({ account, issued }) => ({
          account,
          headers: new Map(Object.entries(issued[origin] ?? {})),
        })),
    withdraw: context => {
      for (const { handle, session, sessionPath, declared } of holders()) {
        if (!session) continue
        const next = withoutContextHeaders(session, context, declared)
        if (next === null) continue
        input.onWithdrawn(handle, writePersonaSessionFile(sessionPath, next))
        console.info(JSON.stringify({ type: 'auth.session_headers.withdrawn', persona: handle }))
      }
    },
  }
}
