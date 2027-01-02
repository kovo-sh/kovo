/**
 * Whether the session a persona was served on still lived, asked before those serves count as the persona's own. An app that
 * ended a session answers its next request with a `401`, `403` or `404`, which a living session gets just as well for a
 * record that is not its own; and a page open to anybody who sends a cookie serves the dead session as it served the living
 * one. So the app is asked:
 *
 * - the account names a check page: that page, on the very session and jar of the hop, after the first refusal that follows
 *   an unverified serve and again when the round ends (an app may never refuse the dead session at all);
 * - it names none: after such a refusal, the page the persona was last served, as an account nobody has
 *   (`made-up-account.ts`), and then once more as the persona. Only a page that tells the two apart shows a living session.
 *   What that leaves open (a write, which nobody repeats) the refused page may settle: an app that answers the stranger with
 *   another status than the persona knew the persona. Only where no served page gave an answer, the refusal of a page that
 *   no account was ever served leaves everything as it was: it turns everybody away for all the host knows.
 *
 * A login the clock is about to replace is asked about first, in the same way: nobody can ask about it afterwards.
 *
 * One rule covers the rest: serves the answer does not show alive (a refusal, a throttle, a server error, no answer, no page
 * to ask) count for nobody ({@link PersonaSessionWindows.voidUnverified}). The check of a refusal runs after the refused hop
 * was projected: its cookies are in the jar and in the renewed cookie ledger by then.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { freezeHostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { madeUpAccountOf } from '../auth/made-up-account.ts'
import { stableAuthDocument } from '../auth/stable-auth-document.ts'
import { reauthErrorClass } from '../auth/session-liveness.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import { personaCompanionHeaders } from '../custody/vault-header-custody.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { BrokerWireBindingBase } from './broker-exchange-wire-binding.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import type { SessionJar } from './broker-jar-types.ts'
import { identityReadRequest, ridesOwnSession } from './broker-renewal-proof.ts'
import {
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  normalizeRunKey,
} from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'
import type { PersonaSessionStamp } from '../../core/ports/persona-session-stamp.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'
import type { CustodyExchange, RunPersonaCustodyBinding } from './persona-auth-custody-types.ts'
import { PERSONA_LIVENESS_PROBE_CLASS, readFirstHop } from './persona-custody-host.ts'
import { isSettledStatus } from './persona-identity-reads.ts'
import { checkReadOf } from './persona-session-standing.ts'
import {
  isDeclaredHop,
  type ServedGet,
  sessionLoginOf,
  type UnverifiedServes,
} from './persona-session-window.ts'

/** Storage event: the app gave no answer about a session; what it was served since the last one counts for nobody. */
export const SESSION_CHECK_FAILED_EVENT = 'broker.persona_session.refusal_check_failed'

/** Whether `twin`, the answer to an account nobody has, is the page the persona was served. */
export function sameAsMadeUp(
  served: Pick<ServedGet, 'body' | 'canaries'>,
  twin: { readonly status: number; readonly body: string | null },
): boolean {
  const { body } = twin
  if (!isHttp2xxStatus(twin.status) || body === null || served.body.kind !== 'complete')
    return false
  // The values this round minted say it exactly, whatever else of the page changes between two answers.
  if (served.canaries.length > 0) return served.canaries.every(c => body.includes(c))
  return stableAuthDocument(body, 'diff') === stableAuthDocument(served.body.text, 'diff')
}

/** The headers of a round's own request that may ride another `GET` of its page: no credential, nothing about its body. */
const framingOf = (headers: BrokerHttpRequest['headers']): Record<string, string> =>
  Object.fromEntries(
    Object.entries(headers ?? {}).filter(([name]) => {
      const lower = name.trim().toLowerCase()
      return lower !== 'host' && !lower.startsWith('content-') && !isRedactionCandidateHeader(name)
    }),
  )

/** `result` once its session was found over: its credentials name nobody, as if it had been known before. */
function signedOutResult(result: BrokerExchangeResult): BrokerExchangeResult {
  const { wireAuth, ...rest } = result
  const { renewedPersona: _renewed, ...unbound } = wireAuth ?? {
    ...{ wireCredentialAtoms: [], setCookieTransitions: [] },
  }
  return {
    ...rest,
    evidenceInvalid: 'stale_generation',
    ...(wireAuth === undefined
      ? {}
      : {
          wireAuth: {
            ...unbound,
            wireCredentialAtoms: unbound.wireCredentialAtoms.map(a => ({
              ...a,
              vaultOrigin: 'in_run_jar' as const,
            })),
          },
        }),
    armIdentity: freezeHostArmIdentity({ kind: 'unattested', reason: 'ambiguous_source' }),
  }
}

/** One persona hop the app can be asked about: its session, its jar and what it was sent under. */
interface AskedHop {
  readonly x: CustodyExchange
  readonly jar: SessionJar | undefined
  readonly req: BrokerHttpRequest & JarIsolationScope
  readonly grant: Grant
  readonly signal: AbortSignal
  /** Prove the session cookie the hop's answer handed out, where nothing has proved it yet. */
  readonly proveRenewal: (() => Promise<void>) | null
  /** Broker counter before the refusal was sent; `null`: nothing was refused, or the refusal says "signed out" itself. */
  readonly refusedAt: number | null
}

type RoundHop = Omit<AskedHop, 'signal' | 'proveRenewal' | 'refusedAt'>

/** The newest hop of each login of a round; `ended_by_round`: the round ends that session itself, so it is not judged. */
type RoundLogins = Map<string, RoundHop | 'ended_by_round'>

/**
 * What becomes of serves the app's answers leave open. `unanswered`: no served page could be asked, or it only failed.
 * `unverified`: the app answered and did not show the session alive. Both count for nobody. `not_in_doubt`: the refusal was
 * no sign of a session's end.
 */
type Undecided = 'unanswered' | 'unverified' | 'not_in_doubt'

/** What a round's end found of one login: which of its hops count for nobody. */
export type RoundSessionGaps = Pick<PersonaSessionStamp, 'login' | 'gaps'>

/** Refused-session layer of `RequestBroker`. */
export abstract class BrokerRefusedSessionBase extends BrokerWireBindingBase {
  /** Run key -> broker round handle -> the logins the round used. */
  readonly #rounds = new Map<string, Map<string, RoundLogins>>()

  protected abstract credentialPlaceAt(
    ...args: Parameters<RequestBroker['credentialPlaceAt']>
  ): ReturnType<RequestBroker['credentialPlaceAt']>

  /** Ask what the refusal `s` ended with says of its session, and return `result` as that answer leaves it. */
  protected async verifyRefusedSessionStanding(
    result: BrokerExchangeResult,
    s: ExchangeHopState,
    req: BrokerHttpRequest & JarIsolationScope,
    grant: Grant,
  ): Promise<BrokerExchangeResult> {
    const x = s.custodyExchange
    const { status } = s.response
    if (x === null || !s.includePersona || req.forkDial !== undefined) return result
    if (req.probeClass === PERSONA_LIVENESS_PROBE_CLASS) return result
    this.#noteRoundLogin({ x, jar: s.jar, req, grant })
    if (isDeclaredHop(req) || s.loginRide !== 'whole') return result
    const isRefused = status === 401 || status === 403 || status === 404 || s.readsSignedOut
    if (!isRefused || x.callerAuthHeaders.length > 0) return result
    if (s.sessionVerifiedAlive || s.personaSession === null) return result
    if (this.authCustody.sessionWindows.unverifiedServes(x) === null) return result
    const signal = s.signal ?? s.deadline
    const proveRenewal = () => this.proveHopRenewal(s, req, grant)
    const refusedAt = status === 401 || s.readsSignedOut ? null : s.sessionSentAt
    await this.#verifyServes({ x, jar: s.jar, req, grant, signal, proveRenewal, refusedAt })
    this.authCustody.sessionWindows.settle(s, req, x, s.personaSession.answeredAt)
    const stamped = { ...result, personaSession: s.personaSession }
    return s.personaSession.isOver ? signedOutResult(stamped) : stamped
  }

  /**
   * A proof round ends, and nothing of it was judged yet: ask the check page about every login of the round that was served
   * something nothing has verified since, then name the stretches that count for nobody. An account without a check page
   * is asked nothing here: no refusal put its session in doubt. `leaseOn`: the hold the round has on an origin now.
   */
  async verifyRoundSessions(
    runId: string,
    round: string,
    leaseOn: (origin: string) => string | null,
    signal: AbortSignal,
  ): Promise<readonly RoundSessionGaps[]> {
    const windows = this.authCustody.sessionWindows
    const found: RoundSessionGaps[] = []
    for (const hop of this.#rounds.get(normalizeRunKey(runId))?.get(round)?.values() ?? []) {
      if (hop === 'ended_by_round') continue
      const { x } = hop
      if (personaVerifyPathOn(x.persona, requireCanonicalOrigin(x.origin)) !== null) {
        const { leaseToken: _past, ...unheld } = hop.req
        const leaseToken = leaseOn(x.origin)
        const req = leaseToken === null ? unheld : { ...unheld, leaseToken }
        await this.#verifyServes({ ...hop, req, signal, proveRenewal: null, refusedAt: null })
      }
      found.push({ login: sessionLoginOf(x), gaps: windows.gapsOf(x) })
    }
    return found
  }

  /** Also asks about a shared login before the clock replaces it ({@link verifyBeforePeriodicRenewal}). */
  override bindRunPersonaCustody(runId: string, binding: RunPersonaCustodyBinding): () => void {
    const runKey = normalizeRunKey(runId)
    const unbind = super.bindRunPersonaCustody(runId, binding)
    const unobserve = binding.pool.observeBeforePeriodicRefresh(
      runKey === 'default' ? undefined : runKey,
      async ({ handle, signal }) => {
        if (this.authCustody.bindings.get(runKey) === binding)
          await this.verifyBeforePeriodicRenewal(runKey, handle, signal)
      },
    )
    return () => {
      unobserve()
      unbind()
    }
  }

  /**
   * The clock is about to replace the shared login of `handle`: ask about what the open rounds were served on it, on the
   * session and jar they used. Nothing is given up here: a login that is really replaced takes along whatever the answers
   * did not show alive (`PersonaSessionWindows`), and one that stays can still be asked about later.
   */
  protected async verifyBeforePeriodicRenewal(
    runKey: string,
    handle: string,
    signal: AbortSignal,
  ): Promise<void> {
    const sharedKey = personaSessionKeeperKey(runKey, handle, null)
    const open = [...(this.#rounds.get(runKey)?.values() ?? [])].flatMap(r => [...r.values()])
    for (const hop of open) {
      if (hop === 'ended_by_round' || hop.x.personaKey !== sharedKey) continue
      const serves = this.authCustody.sessionWindows.unverifiedServes(hop.x)
      if (serves === null) continue
      // The round may have closed the hold its last hop was in; one still open must be entered, never waited for.
      const { leaseToken, ...unheld } = hop.req
      const isHeld = leaseToken !== undefined && this.originQuiesce.hasLiveLease(runKey, leaseToken)
      const req = isHeld ? hop.req : unheld
      await this.#askAbout({ ...hop, req, signal, proveRenewal: null, refusedAt: null }, serves)
    }
  }

  #noteRoundLogin(hop: RoundHop): void {
    const { x, req } = hop
    const { roundId } = req.egress
    if (roundId === null) return
    const isDeclared = isDeclaredHop(req)
    // A hop that changes the login says nothing of the session the round's other hops ride.
    if (isDeclared && !ridesOwnSession(req)) return
    const run = this.#rounds.get(x.runKey) ?? new Map<string, RoundLogins>()
    const logins: RoundLogins = run.get(roundId) ?? new Map()
    this.#rounds.set(x.runKey, run.set(roundId, logins))
    const login = sessionLoginOf(x)
    if (logins.get(login) === 'ended_by_round') return
    logins.set(login, isDeclared ? 'ended_by_round' : hop)
  }

  override releaseRoundSessionJar(runId: string, session: string): number {
    const [runKey, round] = [normalizeRunKey(runId), session.trim()]
    this.#rounds.get(runKey)?.delete(round)
    this.authCustody.sessionWindows.roundEnded(runKey, round)
    return super.releaseRoundSessionJar(runId, session)
  }

  override disposeRun(runId: string): void {
    super.disposeRun(runId)
    this.#rounds.delete(normalizeRunKey(runId))
  }

  /** Ask the app about what the login of `hop` was served, and give up every serve its answer does not show alive. */
  async #verifyServes(hop: AskedHop): Promise<void> {
    const windows = this.authCustody.sessionWindows
    const serves = windows.unverifiedServes(hop.x)
    if (serves === null) return
    let left: Undecided = 'unanswered'
    try {
      left = await this.#askAbout(hop, serves)
    } finally {
      if (left !== 'not_in_doubt') windows.voidUnverified(hop.x, serves.span.until)
    }
  }

  /** Ask the app about `serves`; the windows keep what its answers show alive, the caller settles what they leave open. */
  async #askAbout(hop: AskedHop, serves: UnverifiedServes): Promise<Undecided> {
    const { x, grant } = hop
    let left: Undecided = 'unanswered'
    try {
      hop.signal.throwIfAborted()
      if (personaVerifyPathOn(x.persona, requireCanonicalOrigin(x.origin)) !== null)
        await this.#askCheckPage(hop)
      else {
        if (serves.get !== null) left = await this.#askServedPage(hop, serves.get)
        if (this.authCustody.sessionWindows.unverifiedServes(x) !== null)
          left = await this.#askRefusedPage(hop, left)
      }
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      this.runEventOf(x.runKey, grant)(
        SESSION_CHECK_FAILED_EVENT,
        'The app gave no answer about a session; what it was served counts for nobody.',
        { persona: x.handle, status: x.status, errorClass: reauthErrorClass(err) },
      )
    }
    return left
  }

  /** The account's check page, on the session of the hop. The windows read the answer that names the persona or nobody. */
  async #askCheckPage({ x, jar, req, grant, signal, proveRenewal }: AskedHop): Promise<void> {
    const { standing, sessionWindows, identityReads } = this.authCustody
    const read = checkReadOf(x)
    if (read === null) return
    // The refusal may have replaced the session cookie: the page is asked about that one, and once is enough.
    const store = jar && { personaHandle: x.handle, jarId: jar.jarKey, origin: read.origin }
    if (
      store &&
      proveRenewal &&
      this.wireAuthCustody.renewed(x.runKey).unprovenOn(store) !== null
    ) {
      await proveRenewal()
      if (sessionWindows.unverifiedServes(x) === null) return
    }
    if (identityReads.readOf(x.runKey, x.origin, x.handle) !== null) {
      await this.askAsHost(identityReadRequest(req, read), grant, signal, {})
      return
    }
    // A page that tells no two accounts apart is compared with what it answers somebody signed out.
    const host = this.brokerCustodyHost(req, grant, x.handle, signal, signal, 'own_session')
    await standing.asksAlive(x, read, host)
  }

  /**
   * The page the persona was last served, as an account nobody has in the form of its own, then as the persona. A page that
   * shows an account nobody has the same, with or without a cookie, tells a dead session from a living one as little.
   */
  async #askServedPage(hop: AskedHop, get: ServedGet): Promise<Exclude<Undecided, 'not_in_doubt'>> {
    const { x } = hop
    const stranger = this.#strangerOf(hop, get)
    if (stranger === null) return 'unanswered'
    const madeUp = await stranger()
    if (!isSettledStatus(madeUp.status)) return 'unanswered'
    const windows = this.authCustody.sessionWindows
    const opensToAnyLogin = isHttp2xxStatus(madeUp.status)
    if (opensToAnyLogin) {
      // Without a value of the round nothing says that the two were served different data.
      if (sameAsMadeUp(get, madeUp) || get.canaries.length === 0) return 'unverified'
    } else {
      // The page turns strangers away and served the persona, whose session lived then.
      windows.noteVerifiedAlive(x, get.answeredAt)
      if (windows.unverifiedServes(x) === null) return 'unverified'
    }
    const sentAt = windows.tick()
    const again = await this.#readAgain(hop, get)
    if (!again.isServed) return 'unverified'
    // The list may have moved on since: then the made-up account was merely asked too late.
    if (opensToAnyLogin && !get.canaries.every(c => again.body?.includes(c))) return 'unverified'
    windows.noteVerifiedAlive(x, sentAt)
    return 'unverified'
  }

  /** The refused page, as an account nobody has: another status than the persona's shows that the app knew the persona. */
  async #askRefusedPage(
    hop: AskedHop,
    servedPage: 'unanswered' | 'unverified',
  ): Promise<'unverified' | 'not_in_doubt'> {
    const { x, req, refusedAt } = hop
    if (refusedAt === null || x.method.toUpperCase() !== 'GET') return 'unverified'
    const { sessionWindows, servedAddresses } = this.authCustody
    // A served page that did not show the session alive is a doubt of its own, whatever address refused it later.
    if (servedPage === 'unanswered' && !servedAddresses.servedAnyone(x)) return 'not_in_doubt'
    const page = { pathAndQuery: x.pathAndQuery, headers: req.headers }
    const madeUp = await this.#strangerOf(hop, page)?.()
    if (madeUp === undefined || !isSettledStatus(madeUp.status)) return 'unverified'
    if (madeUp.status !== x.status) sessionWindows.noteVerifiedAlive(x, refusedAt)
    return 'unverified'
  }

  /** `GET`s the page of `x` as nobody: an account nobody has, in the form of its own. */
  #strangerOf(
    { x, req, grant, signal }: Pick<AskedHop, 'x' | 'req' | 'grant' | 'signal'>,
    { pathAndQuery, headers }: Pick<ServedGet, 'pathAndQuery' | 'headers'>,
  ) {
    if (x.persona === undefined) return null
    const origin = requireCanonicalOrigin(x.origin)
    const url = new URL(pathAndQuery, origin)
    const runKey = this.resolveScopeRunKey(req, grant)
    const place = this.credentialPlaceAt({ runKey, persona: x.persona, method: 'GET', url })
    const made = madeUpAccountOf(x.persona, origin, place)
    if (made === null) return null
    const { persona, secrets } = made
    const ask: BrokerHttpRequest & JarIsolationScope = {
      ...{ origin, method: 'GET', pathAndQuery, personaHandle: persona.handle },
      headers: {
        ...framingOf(headers),
        ...Object.fromEntries(personaCompanionHeaders(x.persona, url)),
      },
      ...{ jarIsolation: 'isolated', discardResponseCookies: true, followRedirects: false },
      ...{ disableAutoReauth: true, probeClass: PERSONA_LIVENESS_PROBE_CLASS },
      ...{ hopCustody: req.hopCustody, egress: { plane: 'auth_handshake', roundId: null } },
      ...(req.leaseToken !== undefined && req.origin === origin
        ? { leaseToken: req.leaseToken }
        : {}),
      ...(req.runId !== undefined ? { runId: req.runId } : {}),
      ...(req.assignmentId !== undefined ? { assignmentId: req.assignmentId } : {}),
      ...(req.scopeRevision !== undefined ? { scopeRevision: req.scopeRevision } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    }
    const asNobody: Grant = {
      ...grant,
      personas: new Map([[persona.handle, persona]]),
      secrets: [...(grant.secrets ?? []), ...secrets],
    }
    return async () => {
      const { res, body } = await this.askAsHost(ask, asNobody, signal, { madeUpTwin: true })
      return { status: res.status, body }
    }
  }

  /** `page` once more as the persona, on the session and jar of the hop. */
  async #readAgain(
    { x, req, grant, signal }: AskedHop,
    { pathAndQuery, headers }: ServedGet,
  ): Promise<{ readonly isServed: boolean; readonly body: string | null }> {
    let body: string | null = null
    const page = { origin: requireCanonicalOrigin(x.origin), pathAndQuery }
    const read = { ...identityReadRequest(req, page), headers: framingOf(headers) }
    const send = async () => {
      const asked = await this.askAsHost(read, grant, signal, {})
      body = asked.body
      const { status, respHeaders } = asked.res
      return { status, respHeaders, captured: readCompleteBrokerBody(asked.res) }
    }
    const io = { personaHandle: x.handle, persona: x.persona, request: req, send }
    const hop = await readFirstHop(io, { ...page, template: page.pathAndQuery }, 'persona')
    return {
      isServed: isHttp2xxStatus(hop.status) && hop.redirect === null && hop.expiry === null,
      body,
    }
  }
}
