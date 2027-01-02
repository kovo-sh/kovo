/**
 * When a shared persona session was last known to live. An app may end a session at any time and say nothing, and a page
 * that answers anybody who sends a cookie still answers `200` to the dead one. So what a persona was served is unverified
 * until the app shows, on a request sent after it, that the session still lives. One rule covers every other outcome: what
 * is unverified when the session is replaced, refused or cannot be checked is nobody's read ({@link SessionGap}).
 *
 * The app is asked by the broker (`broker-refused-session.ts`); this file only keeps what the answers prove. A session the
 * round itself set out to end (`isDeclaredHop`) is not judged, and neither is a fork.
 * Order is the broker's own counter, never a wall clock: two hops of one millisecond stay ordered.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { PersonaSessionStamp, SessionGap } from '../../core/ports/persona-session-stamp.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { ridesOwnSession } from './broker-renewal-proof.ts'
import { type CapturedResponseBody, readCompleteBrokerBody } from './broker-response-custody.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { RiddenLogin } from './login-machine.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { vaultCarried } from './persona-caller-carrier.ts'
import { ridesWhatThePageProves } from './persona-session-standing.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'
import {
  type IdentityMatch,
  isSettledStatus,
  type PersonaIdentityReads,
} from './persona-identity-reads.ts'

/**
 * What a persona hop's vault credentials stand for. `open`: nothing says the session is over. `ended`: the check page said
 * so, or the app refused a login found dead. `declared`: the caller may be ending the session itself, so its credentials are
 * read as sent.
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

/** What the match says by itself. `over` still needs a settled answer to the whole login. */
function answerOfMatch(match: IdentityMatch): CheckAnswer {
  switch (match) {
    case 'exact':
    case 'anchored':
      return 'alive'
    case 'unreadable':
      return 'silent'
    case 'mismatch':
      return 'over'
    default:
      return assertNever(match)
  }
}

function checkAnswerOf({ s, x, isExpired, reads }: CheckHop): CheckAnswer {
  const page = personaVerifyPathOn(x.persona, s.initialOrigin)
  if (page === null || x.pathAndQuery !== page || x.origin !== s.initialOrigin) return 'silent'
  if (x.method.toUpperCase() !== 'GET' || !vaultCarried(x)) return 'silent'
  if (s.companionProof !== null && s.companionProof.rides !== 'renewed') return 'silent'
  const whole = readCompleteBrokerBody(s.response)
  const answer = { status: s.response.status, body: whole.kind === 'complete' ? whole.text : null }
  const identity = reads.readOf(x.runKey, x.origin, x.handle)
  const match = identity?.match(answer) ?? null
  const says = match === null ? 'silent' : answerOfMatch(match)
  // An answer that reads as signed out needs every value of the persona to show the session alive all the same.
  if (says === 'alive' && (match === 'exact' || !isExpired)) return 'alive'
  // A token beside the cookie may outlive the session the page refused: nobody can tell which of the two it looked at.
  if (!ridesWhatThePageProves(x, s.initialOrigin)) return 'silent'
  // Asked with some of its cookies, the page may refuse a session that lives.
  if (!ridesWholeLogin(s) || !isSettledStatus(answer.status)) return 'silent'
  // The page named the persona before: any settled answer that does not is one to somebody else (a `304` has no body).
  const isNobody = says === 'over' && answer.status !== 304
  return isExpired || isNobody ? 'over' : 'silent'
}

/**
 * The newest unverified `GET` a proof round was served as the persona; one that carried a value of the round is kept over
 * one that did not.
 */
export interface ServedGet {
  readonly pathAndQuery: string
  /** The headers the round itself sent. */
  readonly headers: BrokerHttpRequest['headers']
  /** Broker counter when it was answered. */
  readonly answeredAt: number
  readonly body: CapturedResponseBody
  /** The round's own minted values the whole body carried. */
  readonly canaries: readonly string[]
}

/** What a persona was served since its session was last verified. */
export interface UnverifiedServes {
  readonly span: SessionGap
  readonly get: ServedGet | null
}

/** Whose session, and where: one login of one persona has one record per origin. */
export type SessionRef = Pick<CustodyExchange, 'personaKey' | 'origin'>

interface SessionRecord {
  /**
   * Names the login all of this is about: the counter when it began, or when its page served it again. A login that began
   * later is another one, and nothing here speaks for it ({@link PersonaSessionWindows}).
   */
  epoch: number
  /** What was answered up to here is settled: the session was shown alive, or the serves were given up. */
  verifiedAt: number
  /** Counter when the newest read that showed the current login alive was sent. */
  aliveAt: number
  /** Counter when the newest unverified serve was answered. */
  lastServedAt: number
  lastServedGet: ServedGet | null
  /** The open proof rounds those serves went to. */
  servedRounds: ReadonlySet<string>
  /** Every stretch whose serves count for nobody, oldest first; replaced on a change, never edited. */
  gaps: readonly SessionGap[]
  isOver: boolean
  /** `sessionSentAt` of the read that was served and cleared the session cookie (`null`: none). */
  endedByRead: number | null
}

/** The name a stamp gives the login of `x` on its origin. */
export const sessionLoginOf = ({ personaKey, origin }: SessionRef): string =>
  JSON.stringify([personaKey, origin])

/** The state of one exchange the windows fill in. */
type StandingSlots = Pick<
  ExchangeHopState,
  | 'evidenceInvalid'
  | 'readsSignedOut'
  | 'response'
  | 'sessionSentAt'
  | 'sessionStanding'
  | 'personaSession'
  | 'wireCredentialProvenance'
>

/** `gaps` with `gap`; stretches that touch become one. */
function withGap(gaps: readonly SessionGap[], gap: SessionGap): readonly SessionGap[] {
  const apart = gaps.filter(g => g.until < gap.after || g.after > gap.until)
  const touching = gaps.filter(g => !apart.includes(g))
  const after = Math.min(gap.after, ...touching.map(g => g.after))
  const until = Math.max(gap.until, ...touching.map(g => g.until))
  return [...apart, { after, until }].toSorted((a, b) => a.after - b.after)
}

/** Whether an answer to a request sent at `sentAt` is news of this very login. */
const isNews = (record: SessionRecord, sentAt: number): boolean =>
  sentAt >= Math.max(record.verifiedAt, record.epoch)

export class PersonaSessionWindows {
  /** Persona key (`runKey\0` prefix) -> origin -> what is known of its session there. */
  readonly #records = new Map<string, Map<string, SessionRecord>>()
  /** When the login in use on `x` began, by {@link tick}. */
  readonly #beganAt: (x: SessionRef) => number
  /** Whether the login in use on `x` was found dead, and nothing renewed it. */
  readonly #isEnded: (x: SessionRef) => boolean
  #clock = 0

  constructor(beganAt: (x: SessionRef) => number, isEnded: (x: SessionRef) => boolean) {
    this.#beganAt = beganAt
    this.#isEnded = isEnded
  }

  tick(): number {
    return (this.#clock += 1)
  }

  /** Read one answered persona hop that was sent at `sentAt`. */
  noteAnswer(hop: CheckHop, sentAt: number): void {
    if (isDeclaredHop(hop.req) || hop.req.forkDial !== undefined) return
    const answer = checkAnswerOf(hop)
    if (answer === 'silent') return
    if (answer === 'over') return this.noteCheckDead(hop.x, sentAt)
    const record = this.#recordOf(hop.x)
    if (!isNews(record, sentAt)) return
    record.isOver = false
    this.noteVerifiedAlive(hop.x, sentAt)
  }

  /**
   * The app served the persona's own session on a request sent at `sentAt`: every serve answered before it was the
   * persona's. An answer to an earlier login, or about a session found over, shows nothing.
   */
  noteVerifiedAlive(x: SessionRef, sentAt: number): void {
    const record = this.#recordOf(x)
    if (record.isOver || !isNews(record, sentAt)) return
    record.verifiedAt = sentAt
    record.aliveAt = sentAt
  }

  /**
   * The response of `hop`, or an earlier one, cleared the session cookie (`riddenLoginOf`), so no page is asked. A
   * refusal that clears it reports a session that was over before. A write that was served may have been the sign-out, so
   * the session is over from here on only. A read that was served and cleared it may be either: it alone counts for nobody.
   */
  noteWireEnd(hop: CheckHop, jar: RiddenLogin | 'tripped'): void {
    const { s, req, x, isExpired } = hop
    if (jar !== 'tripped' && !(jar === 'dead_jar' && isExpired)) return
    if (isDeclaredHop(req) || req.forkDial !== undefined || !vaultCarried(x)) return
    if (!ridesWholeLogin(s) || !ridesWhatThePageProves(x, s.initialOrigin)) return
    const record = this.#recordOf(x)
    if (isExpired) return this.#close(record)
    record.verifiedAt = this.tick()
    record.isOver = true
    if (!x.mutating) record.endedByRead = s.sessionSentAt
  }

  #close(record: SessionRecord): void {
    record.gaps = withGap(record.gaps, { after: record.verifiedAt, until: this.tick() })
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
    if (record.aliveAt === s.sessionSentAt) return
    // It was sent on a login that was replaced before the answer came: no later question is about that one.
    if (s.sessionSentAt < record.epoch) {
      record.gaps = withGap(record.gaps, { after: answeredAt - 1, until: answeredAt })
      return
    }
    const isFirst = record.lastServedAt <= record.verifiedAt
    if (isFirst) record.lastServedGet = null
    record.servedRounds = new Set([...(isFirst ? [] : record.servedRounds), req.egress.roundId])
    record.lastServedAt = Math.max(record.lastServedAt, answeredAt)
    // Only an account without a check page is asked about the served page itself.
    const { roundMints: mints } = req
    if (x.method.toUpperCase() !== 'GET' || mints === undefined) return
    const origin = toCanonicalOrigin(x.origin)
    if (origin !== null && personaVerifyPathOn(x.persona, origin) !== null) return
    const body = readCompleteBrokerBody(s.response)
    const canaries =
      body.kind === 'complete' ? mints.filter(m => m !== '' && body.text.includes(m)) : []
    if ((record.lastServedGet?.canaries.length ?? 0) > 0 && canaries.length === 0) return
    const { pathAndQuery } = x
    record.lastServedGet = { pathAndQuery, headers: req.headers, answeredAt, body, canaries }
  }

  /** What the persona was served since its session was last verified; `null`: nothing, or its session is over. */
  unverifiedServes(x: SessionRef): UnverifiedServes | null {
    const record = this.#known(x)
    if (record === undefined || record.isOver || record.lastServedAt <= record.verifiedAt)
      return null
    const { verifiedAt: after, lastServedAt: until, lastServedGet: get } = record
    return { span: { after, until }, get }
  }

  /** The app showed the session alive on a request sent after `sentAt`, on the very login that hop rode. */
  wasVerifiedAliveAfter(x: SessionRef, sentAt: number): boolean {
    const record = this.#known(x)
    if (record === undefined || record.isOver) return false
    return record.aliveAt > sentAt && record.epoch <= sentAt
  }

  /** The check page, asked at `sentAt`, answered the persona as it answers somebody signed out. */
  noteCheckDead(x: SessionRef, sentAt: number): void {
    const record = this.#recordOf(x)
    if (isNews(record, sentAt)) this.#close(record)
  }

  /**
   * The app was asked about the serves up to `until`, and what it did not show alive counts for nobody. The session itself
   * stays open: no answer proves no end.
   */
  voidUnverified(x: SessionRef, until: number): void {
    const record = this.#recordOf(x)
    if (record.isOver || until <= record.verifiedAt) return
    record.gaps = withGap(record.gaps, { after: record.verifiedAt, until })
    record.verifiedAt = until
  }

  /** `round` was judged and is over: what it was served is no evidence any more, so nobody asks about it. */
  roundEnded(runKey: string, round: string): void {
    for (const [personaKey, byOrigin] of this.#records)
      for (const origin of personaKey.startsWith(`${runKey}\0`) ? byOrigin.keys() : []) {
        const record = this.#known({ personaKey, origin })
        if (!record?.servedRounds.has(round)) continue
        record.servedRounds = new Set([...record.servedRounds].filter(r => r !== round))
        if (record.servedRounds.size === 0)
          record.verifiedAt = Math.max(record.verifiedAt, record.lastServedAt)
      }
  }

  gapsOf(x: SessionRef): readonly SessionGap[] {
    return this.#known(x)?.gaps ?? []
  }

  /**
   * The page that refused the session of `x` serves it again: it lives from now on, on this origin alone. Nobody can tell
   * what it was served in between.
   */
  reopened(x: SessionRef): void {
    const record = this.#known(x)
    if (record !== undefined) this.#startOver(record, this.tick())
  }

  /** What is known of the login in use. Of an earlier one only its gaps are left, and what nothing verified is one. */
  #known(x: SessionRef): SessionRecord | undefined {
    const record = this.#records.get(x.personaKey)?.get(x.origin)
    const began = this.#beganAt(x)
    if (record !== undefined && record.epoch < began) this.#startOver(record, began)
    return record
  }

  #startOver(record: SessionRecord, epoch: number): void {
    if (record.lastServedAt > record.verifiedAt)
      record.gaps = withGap(record.gaps, { after: record.verifiedAt, until: record.lastServedAt })
    record.epoch = epoch
    record.verifiedAt = epoch
    record.isOver = false
    record.lastServedGet = null
  }

  /** Stamp one persona hop answered at `answeredAt`, once every question its answer raised was asked. */
  settle(s: StandingSlots, req: BrokerHttpRequest, x: SessionRef, answeredAt: number): void {
    if (req.forkDial !== undefined) return
    if (isDeclaredHop(req)) {
      s.sessionStanding = 'declared'
      return
    }
    const record = this.#known(x)
    const isClosed = record?.isOver === true && answeredAt > record.verifiedAt
    // A dead login is refused for being dead. What the app still serves it is judged like any other serve, and a redirect
    // is one (a write answers `303`) unless it reads as signed out.
    const { status } = s.response
    const isRefusal = status >= 400 || (s.readsSignedOut && !isHttp2xxStatus(status))
    const isDeadRefusal = isRefusal && this.#isEnded(x)
    const isOver =
      (isClosed || isDeadRefusal) && s.wireCredentialProvenance.callerAuthHeaderNames.length === 0
    const isLastRead = record !== undefined && record.endedByRead === s.sessionSentAt
    const login = sessionLoginOf(x)
    s.personaSession = { login, answeredAt, gaps: record?.gaps ?? [], isOver: isOver || isLastRead }
    if (!isOver) return
    s.sessionStanding = 'ended'
    if (req.probeClass !== PERSONA_LIVENESS_PROBE_CLASS) s.evidenceInvalid = 'stale_generation'
  }

  #recordOf(x: SessionRef): SessionRecord {
    const known = this.#known(x)
    if (known !== undefined) return known
    const { personaKey, origin } = x
    const byOrigin = this.#records.get(personaKey) ?? new Map<string, SessionRecord>()
    this.#records.set(personaKey, byOrigin)
    const record: SessionRecord = {
      ...{ epoch: this.#beganAt(x), verifiedAt: 0, aliveAt: -1 },
      ...{ lastServedAt: 0, lastServedGet: null },
      servedRounds: new Set(),
      ...{ gaps: [], isOver: false, endedByRead: null },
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
