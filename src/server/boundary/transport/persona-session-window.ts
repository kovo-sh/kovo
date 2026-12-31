/**
 * When a shared persona session was last known to live. An app may end a session at any time and say nothing, and a page
 * that answers anybody who sends a cookie still answers `200` to the dead one. Only the page the account's sign-in is
 * checked on tells the two apart, so only its answers count here: one that names the persona proves the session lived when
 * it was asked, and one that refuses the whole login proves it is over. What the persona was served in between is nobody's
 * known read ({@link SessionGap}), and until the session is renewed or named again, no hop speaks for the persona.
 *
 * What was served since that page last named the persona is unverified. Where the account names no check page, the broker
 * asks such a served page as an account nobody has (`broker-refused-session.ts`): one that serves it all the same says
 * nothing of the session, so that stretch is a gap as well, and the session stays open.
 *
 * Nothing is asked here. A session the round itself set out to end (`isDeclaredHop`) is not judged, and neither is a fork.
 * Order is the broker's own counter, never a wall clock: two hops of one millisecond stay ordered.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { PersonaSessionStamp, SessionGap } from '../../core/ports/persona-session-stamp.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { ridesOwnSession } from './broker-renewal-proof.ts'
import { type CapturedResponseBody, readCompleteBrokerBody } from './broker-response-custody.ts'
import type { SessionEndObservation } from './broker-session-generations.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { vaultCarried } from './persona-caller-carrier.ts'
import { ridesWhatThePageProves } from './persona-session-standing.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'
import { isSettledStatus, type PersonaIdentityReads } from './persona-identity-reads.ts'

/**
 * What a persona hop's vault credentials stand for. `open`: nothing says the session is over. `ended`: the check page said
 * so. `declared`: the caller may be ending the session itself, so its credentials are read as sent.
 */
export type PersonaHopStanding = 'open' | 'ended' | 'declared'

/** Whether the caller changed the login, or may be ending the session on purpose (a revocation round). */
export const isDeclaredHop = (req: BrokerHttpRequest): boolean =>
  req.allowSessionDestructive === true ||
  !ridesOwnSession(req) ||
  (req.disableAutoReauth === true && req.probeClass !== PERSONA_LIVENESS_PROBE_CLASS)

/** What an answer of the account's check page says of the session; `silent`: another page, or part of the login. */
type CheckAnswer = 'alive' | 'over' | 'silent'

export interface CheckHop {
  readonly s: Pick<
    ExchangeHopState,
    | 'response'
    | 'initialOrigin'
    | 'companionProof'
    | 'renewalProofOnlyCookies'
    | 'loginRide'
    | 'sessionSentAt'
  >
  readonly req: BrokerHttpRequest
  readonly x: CustodyExchange
  /** The hop's answer reads as signed out (`classifyBrokerSession`). */
  readonly isExpired: boolean
  readonly reads: Pick<PersonaIdentityReads, 'readOf'>
}

const ridesWholeLogin = (s: CheckHop['s']): boolean =>
  s.companionProof === null && s.renewalProofOnlyCookies === null && s.loginRide === 'whole'

function checkAnswerOf({ s, x, isExpired, reads }: CheckHop): CheckAnswer {
  const page = personaVerifyPathOn(x.persona, s.initialOrigin as CanonicalOrigin)
  if (page === null || x.pathAndQuery !== page || x.origin !== s.initialOrigin) return 'silent'
  if (x.method.toUpperCase() !== 'GET' || !vaultCarried(x)) return 'silent'
  if (s.companionProof?.rides === 'steady') return 'silent'
  const whole = readCompleteBrokerBody(s.response)
  const answer = { status: s.response.status, body: whole.kind === 'complete' ? whole.text : null }
  const identity = reads.readOf(x.runKey, x.origin, x.handle)
  if (identity?.names(answer)) return 'alive'
  // A token beside the cookie may outlive the session the page refused: nobody can tell which of the two it looked at.
  if (!ridesWhatThePageProves(x, s.initialOrigin)) return 'silent'
  // Asked with some of its cookies, the page may refuse a session that lives.
  if (!ridesWholeLogin(s) || !isSettledStatus(answer.status)) return 'silent'
  // The page named the persona before: any settled answer that does not is one to somebody else (a `304` has no body).
  const isNobody =
    identity !== null &&
    answer.status !== 304 &&
    (!isHttp2xxStatus(answer.status) || !identity.mayName(answer))
  return isExpired || isNobody ? 'over' : 'silent'
}

/**
 * The newest unverified `GET` a proof round was served as the persona; one that carried a value of the round is kept over
 * one that did not.
 */
export interface ServedGet {
  readonly pathAndQuery: string
  readonly body: CapturedResponseBody
  /** The round's own minted values the whole body carried. */
  readonly canaries: readonly string[]
}

/** What a persona was served since its session was last verified. */
export interface UnverifiedServes {
  readonly span: SessionGap
  readonly get: (ServedGet & { readonly at: number }) | null
}

interface SessionRecord {
  /** Counter when the last read that named the persona was sent, its login was renewed, or its last gap ended. */
  aliveAfter: number
  /** `sessionSentAt` of the newest read that named the persona. */
  namedAt: number
  renewedAt: number
  /** Counter when the newest unverified serve was answered. */
  lastServedAt: number
  lastServedGet: (ServedGet & { readonly at: number }) | null
  /** `lastServedAt` when the app was last asked about the serves up to it, and its answer settled nothing. */
  askedUpTo: number
  gap: SessionGap | null
  isOver: boolean
  /** `sessionSentAt` of the read that was served and cleared the session cookie (`null`: none). */
  endedByRead: number | null
}

/** The state of one exchange the windows fill in. */
type StandingSlots = Pick<
  ExchangeHopState,
  | 'evidenceInvalid'
  | 'sessionSentAt'
  | 'sessionStanding'
  | 'personaSession'
  | 'wireCredentialProvenance'
>

export class PersonaSessionWindows {
  /** Persona key (`runKey\0` prefix) -> origin -> what its check page there showed. */
  readonly #records = new Map<string, Map<string, SessionRecord>>()
  #clock = 0

  tick(): number {
    return (this.#clock += 1)
  }

  /** Read one answered persona hop that was sent at `sentAt`. */
  noteAnswer(hop: CheckHop, sentAt: number): void {
    if (isDeclaredHop(hop.req) || hop.req.forkDial !== undefined) return
    const answer = checkAnswerOf(hop)
    if (answer === 'silent') return
    const record = this.#recordOf(hop.x)
    // The page named the persona on a later request: this answer is out of date.
    if (sentAt < record.aliveAfter) return
    if (answer === 'alive') {
      record.aliveAfter = sentAt
      record.namedAt = sentAt
      record.isOver = false
      return
    }
    this.#close(record)
  }

  /**
   * The response of `hop`, or an earlier one, cleared the session cookie (`SessionEndTripwire`), so no page is asked. A
   * refusal that clears it reports a session that was over before. A write that was served may have been the sign-out, so
   * the session is over from here on only. A read that was served and cleared it may be either: it alone counts for nobody.
   */
  noteWireEnd(hop: CheckHop, jar: SessionEndObservation['kind']): void {
    const { s, req, x, isExpired } = hop
    if (jar !== 'tripped' && !(jar === 'dead_jar' && isExpired)) return
    if (isDeclaredHop(req) || req.forkDial !== undefined || !vaultCarried(x)) return
    if (!ridesWholeLogin(s) || !ridesWhatThePageProves(x, s.initialOrigin)) return
    const record = this.#recordOf(x)
    if (isExpired) return this.#close(record)
    record.aliveAfter = this.tick()
    record.isOver = true
    if (!x.mutating) record.endedByRead = s.sessionSentAt
  }

  #close(record: SessionRecord): void {
    record.gap = { after: record.aliveAfter, until: this.tick() }
    record.isOver = true
    record.lastServedGet = null
  }

  /** The persona was served one hop, answered at `answeredAt`, and nothing says yet that its session lived. */
  noteServed({ s, req, x }: CheckHop, answeredAt: number): void {
    if (isDeclaredHop(req) || req.forkDial !== undefined) return
    if (req.probeClass === PERSONA_LIVENESS_PROBE_CLASS || !isHttp2xxStatus(x.status)) return
    if (!ridesWholeLogin(s) || !vaultCarried(x)) return
    // Only what a proof round was served can become evidence, so nothing is asked for any other serve.
    if (req.egress.roundId === null) return
    const record = this.#recordOf(x)
    // The answer named the persona itself.
    if (record.namedAt === s.sessionSentAt) return
    record.lastServedAt = Math.max(record.lastServedAt, answeredAt)
    // Only an account without a check page is asked about the served page itself.
    const { roundMints } = req
    if (x.method.toUpperCase() !== 'GET' || roundMints === undefined) return
    if (personaVerifyPathOn(x.persona, x.origin as CanonicalOrigin) !== null) return
    const body = readCompleteBrokerBody(s.response)
    const canaries =
      body.kind === 'complete' ? roundMints.filter(m => m !== '' && body.text.includes(m)) : []
    const held = record.lastServedGet
    const isHeldOpen = held !== null && held.at > Math.max(record.aliveAfter, record.askedUpTo)
    if (isHeldOpen && held.canaries.length > 0 && canaries.length === 0) return
    record.lastServedGet = { at: answeredAt, pathAndQuery: x.pathAndQuery, body, canaries }
  }

  /** What the persona was served since its session was last verified; `null`: nothing, or its session is over. */
  unverifiedServes(personaKey: string, origin: string): UnverifiedServes | null {
    const record = this.#records.get(personaKey)?.get(origin)
    if (record === undefined || record.isOver || record.lastServedAt <= record.aliveAfter)
      return null
    const { aliveAfter: after, lastServedAt: until, lastServedGet: get } = record
    return { span: { after, until }, get: get !== null && get.at > after ? get : null }
  }

  /** Whether the persona was served anything since the app was last asked about its session. */
  hasUnverifiedServe(personaKey: string, origin: string): boolean {
    const span = this.unverifiedServes(personaKey, origin)?.span
    const asked = this.#records.get(personaKey)?.get(origin)?.askedUpTo ?? 0
    return span !== undefined && span.until > asked
  }

  /** The app answered about the serves of `span` and nothing followed from it: it is not asked about them again. */
  noteAsked(personaKey: string, origin: string, { until }: SessionGap): void {
    const record = this.#records.get(personaKey)?.get(origin)
    if (record !== undefined) record.askedUpTo = Math.max(record.askedUpTo, until)
  }

  /** The check page served the persona on a request sent after `sentAt`, on the very login that hop rode. */
  wasVerifiedAliveAfter(personaKey: string, origin: string, sentAt: number): boolean {
    const record = this.#records.get(personaKey)?.get(origin)
    if (record === undefined || record.isOver) return false
    return record.namedAt > sentAt && record.renewedAt <= sentAt
  }

  /** The check page, asked at `sentAt`, answered the persona as it answers somebody signed out. */
  noteCheckDead(x: Pick<CustodyExchange, 'personaKey' | 'origin'>, sentAt: number): void {
    const record = this.#recordOf(x)
    if (sentAt >= record.aliveAfter) this.#close(record)
  }

  /**
   * Nobody can say whether the session lived while `span` was served, and no check page can be asked. Those serves count
   * for nobody. The session itself stays open: a page open to everybody proves no end, and nothing could reopen it.
   */
  noteUnverifiedEnd(x: Pick<CustodyExchange, 'personaKey' | 'origin'>, span: SessionGap): void {
    const record = this.#recordOf(x)
    if (record.isOver) return
    record.gap = span
    record.aliveAfter = Math.max(record.aliveAfter, span.until)
  }

  /**
   * An account nobody has is served `get` just as well. One that carries a value of the round is public with it, so nothing
   * served up to it shows a session. Any other page (a sign-up form) counts for nobody itself, and says nothing of the rest.
   */
  notePublicServe(
    x: Pick<CustodyExchange, 'personaKey' | 'origin'>,
    { span, get }: UnverifiedServes,
  ): void {
    if (get === null) return
    const after = get.canaries.length > 0 ? span.after : get.at - 1
    this.noteUnverifiedEnd(x, { after, until: get.at })
    this.noteAsked(x.personaKey, x.origin, span)
  }

  /** The persona's login was replaced on every origin: the new one is not the one that ended. */
  renewed(personaKey: string): void {
    for (const origin of this.#records.get(personaKey)?.keys() ?? [])
      this.renewedOn(personaKey, origin)
  }

  /** The login of `origin` alone was replaced (an isolated login is per origin): what ended elsewhere stays over. */
  renewedOn(personaKey: string, origin: string): void {
    const record = this.#records.get(personaKey)?.get(origin)
    if (record === undefined) return
    record.aliveAfter = this.tick()
    record.renewedAt = record.aliveAfter
    record.isOver = false
    record.lastServedGet = null
  }

  /** Stamp one persona hop answered at `answeredAt`, once every question its answer raised was asked. */
  settle(
    s: StandingSlots,
    req: BrokerHttpRequest,
    x: Pick<CustodyExchange, 'personaKey' | 'origin'>,
    answeredAt: number,
  ): void {
    if (req.forkDial !== undefined) return
    if (isDeclaredHop(req)) {
      s.sessionStanding = 'declared'
      return
    }
    const record = this.#records.get(x.personaKey)?.get(x.origin)
    const isOver =
      record?.isOver === true &&
      answeredAt > record.aliveAfter &&
      s.wireCredentialProvenance.callerAuthHeaderNames.length === 0
    const isLastRead = record !== undefined && record.endedByRead === s.sessionSentAt
    s.personaSession = { answeredAt, gap: record?.gap ?? null, isOver: isOver || isLastRead }
    if (!isOver) return
    s.sessionStanding = 'ended'
    if (req.probeClass !== PERSONA_LIVENESS_PROBE_CLASS) s.evidenceInvalid = 'stale_generation'
  }

  #recordOf({ personaKey, origin }: Pick<CustodyExchange, 'personaKey' | 'origin'>): SessionRecord {
    const byOrigin = this.#records.get(personaKey) ?? new Map<string, SessionRecord>()
    this.#records.set(personaKey, byOrigin)
    const record = byOrigin.get(origin) ?? {
      ...{ aliveAfter: 0, gap: null, isOver: false, endedByRead: null },
      ...{ namedAt: -1, renewedAt: 0, lastServedAt: 0, lastServedGet: null, askedUpTo: 0 },
    }
    byOrigin.set(origin, record)
    return record
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.#records.keys()])
      if (key.startsWith(prefix)) this.#records.delete(key)
  }
}

/** A `401` nobody can check (the account names no page there): what `x`'s persona was served since counts for nobody. */
export function noteUncheckedEnd(windows: PersonaSessionWindows, x: CustodyExchange): void {
  const serves = x.declared ? null : windows.unverifiedServes(x.personaKey, x.origin)
  if (serves === null) return
  if (personaVerifyPathOn(x.persona, x.origin as CanonicalOrigin) === null)
    windows.noteUnverifiedEnd(x, serves.span)
}
