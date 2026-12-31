/**
 * When a shared persona session was last known to live. An app may end a session at any time and say nothing, and a page
 * that answers anybody who sends a cookie still answers `200` to the dead one. Only the page the account's sign-in is
 * checked on tells the two apart, so only its answers count here: one that names the persona proves the session lived when
 * it was asked, and one that refuses the whole login proves it is over. What the persona was served in between is nobody's
 * known read ({@link SessionGap}), and until the session is renewed or named again, no hop speaks for the persona.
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
import { readCompleteBrokerBody } from './broker-response-custody.ts'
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
  const isNobody = identity !== null && isHttp2xxStatus(answer.status) && !identity.mayName(answer)
  return isExpired || isNobody ? 'over' : 'silent'
}

interface SessionRecord {
  /** Counter when the last read that named the persona was sent, or its login was renewed. */
  aliveAfter: number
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
    record.isOver = false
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

  #recordOf({ personaKey, origin }: CustodyExchange): SessionRecord {
    const byOrigin = this.#records.get(personaKey) ?? new Map<string, SessionRecord>()
    this.#records.set(personaKey, byOrigin)
    const record = byOrigin.get(origin) ?? {
      ...{ aliveAfter: 0, gap: null, isOver: false, endedByRead: null },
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
