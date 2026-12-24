/**
 * What the project's other browser sign-ins observed: the headers each one was issued per origin, kept in its session
 * file (`MintedPersonaSession.issuedHeaders`), also when that sign-in proved no credential and holds no session. One
 * account alone cannot tell its session token from a project id the app also insists on, but two accounts can: a value
 * two accounts share names neither of them, so this sign-in never keeps the header carrying it. The accounts are the
 * distinct sign-in identifiers, never two personas of one. Peers are only read: no sign-in changes another's session.
 */
import { canonicalPersonaLoginAdapter } from '../../../domain.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'
import type { CustodyVault } from '../custody/spi.ts'
import { isBrowserSessionConfig, type ResolvedPersona } from '../custody/vault.ts'
import { readRecordedIssuedHeaders } from '../custody/vault-credential-files.ts'

/** Header values one account was issued on one origin, by candidate name (`issued-session-headers.ts`). */
export interface PeerIssuedHeaders {
  /** The peer's sign-in identifier, normalized by {@link accountOf}. */
  readonly account: string
  readonly headers: ReadonlyMap<string, string>
}

/** The project's other browser sign-ins, read afresh on every call. */
export interface SignInPeers {
  /** Headers issued on `origin` to every other account. */
  readonly issuedOn: (origin: string) => readonly PeerIssuedHeaders[]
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

/** The {@link SignInPeers} of `persona` (signing in as `identifier`) among the project's stored sessions. */
export function projectSignInPeers(input: {
  readonly storage: Store
  readonly projectId: string
  readonly persona: Pick<ResolvedPersona, 'id' | 'handle'>
  readonly identifier: string
  readonly custody: CustodyVault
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
        const { sessionPath, secretPath } = peer ?? {}
        if (!sessionPath || !secretPath) return []
        const issued = readRecordedIssuedHeaders(sessionPath)
        if (issued === null) return []
        const account = accountOf(custody.readLoginCredentials(secretPath).email)
        return [{ account, issued }]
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
  }
}
