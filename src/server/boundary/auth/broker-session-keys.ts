/**
 * Session keys and broker session handles: which login or jar an exchange uses, as pure string functions of the round,
 * persona, assignment and fork that ask. `broker-session-isolation.ts` caches and mints the logins these keys name and
 * re-exports every public name here.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { sessionScopeKey, sessionScopeOf } from '../../core/auth/principal-binding.ts'
import type { RuntimeHopRound } from '../../core/ports/kovo-scan-runtime-http.ts'

/**
 * Run-scoped `PersonaSessionKeeper` key of ONE persona session: the shared run-wide session and every distinct isolated
 * session (`resolveIsolatedSessionKey`) get disjoint health + single-flight state, so a shared re-auth and an isolated
 * re-mint (or two isolated re-mints) never coalesce and hand one arm's refreshed credential to another. The `runKey\0`
 * prefix is kept so `PersonaSessionKeeper.disposeRun` still releases every session of the run.
 */
export function personaSessionKeeperKey(
  runKey: string,
  personaHandle: string,
  isolatedKey: string | null,
): string {
  return isolatedKey
    ? `${runKey}\0${personaHandle}\0isolated\0${isolatedKey}`
    : `${runKey}\0${personaHandle}\0shared`
}

/**
 * Round-scoped jar handle of a caller round key (`explore:3`, `r1:7`): a `round_jar` `SessionScope` (`jar-<28 hex>`,
 * within `/^[a-z0-9_-]{1,32}$/`). The jar is a clone of its persona's baseline jar, so Set-Cookie / CSRF state stays
 * inside the round, but it rides the persona's EXISTING upstream session: it never replays the target's login. A fresh
 * login per round exhausted target login rate limits (HTTP 429 -> `isolated_session_mint_failed`) and could evict the
 * shared single-session login.
 */
export function roundJarSessionHandle(roundKey: string): string {
  return sessionScopeKey({ kind: 'round_jar', jarId: roundJarIdOf(roundKey) })
}

function roundJarIdOf(roundKey: string): string {
  if (roundKey.trim().length === 0)
    throw new TypeError('round session key must be a non-empty string.')
  return createHash('shake256', { outputLength: 14 }).update(roundKey).digest('hex')
}

/**
 * Class of a round's ephemeral anonymous jar: `control` (the anonymous control's anti-forgery surface, warmed before the
 * round's window opens), `unarmed` (the anonymous control's jar once its origin's warm-up armed no anti-forgery pair:
 * no warm-up hop ever rode it, so none of the cookies that warm-up collected ride the control), `closure` (a
 * credential-free redirect closure: only the cookies its `Location` hop sets), `absent` (one absent-object control:
 * released right after its send, so the next one starts with no cookie at all) and `guest` (one signed-out visit: only the
 * cookies the start page hands every visitor, released once the probed page was read with them).
 */
export type RoundEphemeralJarClass = 'control' | 'unarmed' | 'closure' | 'absent' | 'guest'

export const ROUND_EPHEMERAL_JAR_CLASSES: readonly RoundEphemeralJarClass[] = [
  'control',
  'unarmed',
  'closure',
  'absent',
  'guest',
]

/**
 * The round session key of `roundKey`'s ephemeral `jarClass` jar (distinct per class, derived only from the round). The
 * class leads the key, so even an `upstream_login` round's control jar resolves as a plain round jar (never a login).
 */
export function roundEphemeralJarSessionKey(
  roundKey: string,
  jarClass: RoundEphemeralJarClass,
): string {
  if (roundKey.trim().length === 0)
    throw new TypeError('round session key must be a non-empty string.')
  return `jar:${jarClass}\0${roundKey}`
}

/** The class of a raw {@link roundEphemeralJarSessionKey} key (`null`: any other session key). */
function ephemeralJarClassOfKey(sessionKey: string): RoundEphemeralJarClass | null {
  for (const c of ROUND_EPHEMERAL_JAR_CLASSES) {
    const prefix = `jar:${c}\0`
    if (sessionKey.startsWith(prefix) && sessionKey.slice(prefix.length).trim().length > 0) return c
  }
  return null
}

/**
 * DJ-7 S2: the broker handle of a round-ephemeral jar key, a `round_jar` scope whose jar id leads with its class
 * (`jar-control-<20 hex>` / `jar-unarmed-<20 hex>` / `jar-closure-<20 hex>`, within `/^[a-z0-9_-]{1,32}$/`).
 * A hashed round jar id is pure hex, so the class prefix never collides with one: the broker reads a host-minted ephemeral jar
 * off the handle alone.
 */
function ephemeralJarBrokerHandle(sessionKey: string, jarClass: RoundEphemeralJarClass): string {
  const digest = createHash('shake256', { outputLength: 10 }).update(sessionKey).digest('hex')
  return sessionScopeKey({ kind: 'round_jar', jarId: `${jarClass}-${digest}` })
}

/**
 * DJ-7 S2: whether `session` names a host-minted round-ephemeral `control` / `closure` jar, as its raw round key
 * ({@link roundEphemeralJarSessionKey}) or as the broker handle {@link roundSessionBrokerHandle} maps it to.
 */
export function isRoundEphemeralJarSession(session: string | undefined): boolean {
  if (session === undefined) return false
  if (ephemeralJarClassOfKey(session) !== null) return true
  const scope = sessionScopeOf(session)
  if (scope?.kind !== 'round_jar') return false
  return ROUND_EPHEMERAL_JAR_CLASSES.some(c => {
    const digest = scope.jarId.startsWith(`${c}-`) ? scope.jarId.slice(c.length + 1) : ''
    return digest.length === 20 && [...digest].every(ch => '0123456789abcdef'.includes(ch))
  })
}

/**
 * The round's frozen readback jar key (a `frozen_jar` `SessionScope`, `frz-<28 hex>`, its own broker handle): per
 * persona, a clone of that persona's baseline jar on first use (riding its existing upstream session, like a round jar)
 * that never absorbs a response's `Set-Cookie` / anti-forgery carrier. Repeated reads of one persona on it present ONE
 * credential snapshot, however the server rotates its cookies; the round's own writes never touch it. Released with the
 * round (`roundEphemeralJarSessionKeys`).
 */
export function roundReadbackJarSessionKey(roundKey: string): string {
  return sessionScopeKey({ kind: 'frozen_jar', jarId: roundJarIdOf(roundKey) })
}

/**
 * An `upstream_login` `SessionScope` key of a round that needs its OWN upstream login (it ends / revokes a session as
 * evidence, so the shared persona session must survive it). Its broker handle is an explicit isolated session.
 */
export function upstreamLoginSessionKey(roundKey: string): string {
  if (roundKey.trim().length === 0)
    throw new TypeError('round session key must be a non-empty string.')
  return sessionScopeKey({ kind: 'upstream_login', origin: roundKey })
}

export function isUpstreamLoginSessionKey(sessionKey: string): boolean {
  return sessionScopeOf(sessionKey)?.kind === 'upstream_login'
}

/**
 * Broker handle of an explicit isolated session key: a deterministic 32-hex digest, so any key maps onto the broker's
 * handle alphabet and distinct keys never share a session. Resolves as an isolated upstream login (never `jar-`).
 */
export function brokerSessionHandle(session: string): string {
  if (session.trim().length === 0) throw new TypeError('session key must be a non-empty string.')
  return createHash('shake256', { outputLength: 16 }).update(session).digest('hex')
}

/**
 * THE broker session handle of a prove-host round key, shared by every prove transport (live seam, Verify-Fix replay
 * retest, Gate-6 retest) so a retest re-settles under the same session semantics as confirmation: a round-scoped
 * cookie/CSRF jar riding the persona's existing session (`explore:3`, `r1:7`; zero upstream logins), a round's frozen
 * readback jar key as is, or, for an `upstreamLoginSessionKey`, an explicit isolated session that mints its own login.
 * Round-end jar release resolves it too.
 */
export function roundSessionBrokerHandle(sessionKey: string): string {
  if (isUpstreamLoginSessionKey(sessionKey)) return brokerSessionHandle(sessionKey)
  const ephemeral = ephemeralJarClassOfKey(sessionKey)
  if (ephemeral !== null) return ephemeralJarBrokerHandle(sessionKey, ephemeral)
  // A frozen readback jar key already is a broker handle (`roundReadbackJarSessionKey`).
  return sessionScopeOf(sessionKey)?.kind === 'frozen_jar'
    ? sessionKey
    : roundJarSessionHandle(sessionKey)
}

/** The broker's `roundId` of a hop's host-stamped round: the handle its round end releases (`null`: no round sent it). */
export function brokerRoundIdOf(round: RuntimeHopRound): string | null {
  switch (round.kind) {
    case 'round':
      return roundSessionBrokerHandle(round.session)
    case 'no_round':
      return null
    default:
      return assertNever(round, 'RuntimeHopRound')
  }
}

/**
 * Determine whether a brokered request should use an isolated per-`(runId, sessionKey, personaHandle)`
 * credential instead of the shared run-wide persona session.
 *
 * Triggers for:
 *  - any `sessionGroupRole === 'control'` request (isolated from both shared run state and probe arms),
 *  - an `upstream_login` `SessionScope` key (`upstreamLoginSessionKey`) on any non-cleanup role, or
 *  - an explicit distinct named `session` without `sessionGroupRole` (structural only: the label text is never read).
 *
 * Skips anonymous requests, explicit `authMutation` probes, `cleanup` requests, synchronized race bursts,
 * round-scoped jar handles (`roundJarSessionHandle`) and round-jar forks (`forkFromRound`, a `kovo.diff` control /
 * probe page): those isolate only the jar, never the upstream login. An
 * `authMutation` probe thus rides the shared persona session, which the session shield keeps closed to every
 * session-destructive route (`sessionGuardOutcome`: a mutated credential is never a shield opt-in).
 */
export function resolveIsolatedSessionKey(
  req: {
    sessionGroupRole?: string
    session?: string
    forkFromRound?: string
    assignmentId?: string
    authMutation?: unknown
  },
  options: { raceBurst?: boolean; personaHandle?: string } = {},
): string | null {
  if (!options.personaHandle || req.authMutation || options.raceBurst) return null
  if (req.forkFromRound !== undefined) return null
  const assignment = isolatedKeyAssignment(
    typeof req.assignmentId === 'string' && req.assignmentId.trim()
      ? req.assignmentId.trim()
      : 'default',
  )
  const rawSession = typeof req.session === 'string' ? req.session.trim() : ''
  if (req.sessionGroupRole === 'control') {
    return `control:${assignment}:${rawSession || 'default'}`
  }
  const scope = sessionScopeOf(rawSession)
  const named = scope === null && req.sessionGroupRole === undefined
  if (req.sessionGroupRole !== 'cleanup' && (scope?.kind === 'upstream_login' || named)) {
    return `session:${assignment}:${rawSession}`
  }
  return null
}

/**
 * The session key of one persona login inside lab fork `forkId`: `ownKey`'s isolated session, or the fork's copy of the
 * shared one (`null`). No live session key starts with `fork:`, so a fork login never resolves for a live hop.
 */
export function forkSessionKey(forkId: string, ownKey: string | null): string {
  return `fork:${encodeURIComponent(forkId)}:${ownKey ?? 'shared'}`
}

/**
 * The assignment component of an isolated session key, percent-encoded so it never holds the `:` delimiter. Assignment
 * ids nest (a swarm worker's `${sessionAssignmentId}::w:${workerId}` extends its run session's id), so a raw component
 * would let one assignment's key prefix-match a sibling's; the encoded form makes ownership an exact component match.
 */
function isolatedKeyAssignment(assignmentId: string): string {
  return encodeURIComponent(assignmentId)
}
