/**
 * Persona session sentinel of a lab fork hop (`BrokerHttpRequest.forkDial`): the fork counterpart of
 * `runPersonaSessionSentinel`. A fork is a clone of the target, so its sessions expire, rotate and end on their own; an
 * expiry there says nothing about the live persona session. The recovery therefore only ever replaces the fork's own
 * login (`forkSessionKey`, minted against the fork): no broker-wide re-auth, no liveness probe, no credential escrow, no
 * account fence and no run-wide round lease, each of which reads or writes the live run's custody.
 *
 * A clone may also lack the session while its app answers signed-out pages nobody would call an expiry. One comparison
 * with the signed-out answer, on the fork alone, finds that out ({@link ensureForkSession}).
 *
 * What a fork `2xx` teaches is the persona's own principal id: the clone holds the live ids, so the own-principal veto
 * learns it as before.
 */
import type { SessionExpirySignal } from '../auth/session-liveness.ts'
import {
  lostInClone,
  noteForkLogin,
  shouldLatchForkLogin,
  type CloneLineage,
  type ForkBounce,
  type ForkBounceKey,
  type ForkCarryChange,
  type ForkCarryKey,
  type ForkLoginKey,
  type ForkLoginLatches,
  type ForkSessionCarryStatus,
} from '../auth/fork-session-contracts.ts'
import { reauthErrorClass } from '../auth/session-liveness.ts'
import { rateLimitAnswer } from '../auth/sign-in-rate-limit.ts'
import {
  compareSignedOut,
  type CheckAnswer,
  type SignedOutDifferential,
} from '../auth/signed-out-differential.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { readCompleteBrokerBody } from './broker-response-custody.ts'
import { forkSessionFeed } from './persona-auth-health.ts'
import type { PersonaRecoveryOutcome } from './broker-reauth-recovery.ts'
import { personaLoginKey } from './broker-session-generations.ts'
import type { ForkRide, PersonaSessionSentinel } from './persona-session-sentinel.ts'
import { callerCarrierRejected, vaultCarried } from './persona-caller-carrier.ts'
import { exchangeSessionEnd, sessionExpiryTrigger } from './persona-custody-host.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  ForkHopSession,
  ForkSessionGap,
  RuntimeForkDial,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import type { BrokerOptions } from './broker.ts'
import { normalizeHeaders, type BrokerHttpRequest, type RawHttpResponse } from './broker-types.ts'

/** Storage event: a fork's own re-login failed; the exchange is no evidence and the live session is untouched. */
const FORK_RELOGIN_FAILED_EVENT = 'broker.fork_session.relogin_failed'

/** Storage event: whether the run's forks hold a persona's session changed ({@link ForkSessionCarryStatus}). */
const FORK_CARRY_EVENT = 'broker.fork_session.carry_settled'

/** Storage event: a comparison got no answer; the status stays as it was. */
const FORK_CARRY_CHECK_FAILED_EVENT = 'broker.fork_session.carry_check_failed'

/** Storage event and counter: the run's other forks of this `S_0` sign the persona in before its first hop. */
export const FORK_LOGIN_LATCHED_EVENT = 'broker.persona_auth.fork_epoch_login_latched'

/** Storage event and counter: two clones of one VM template drew the same session id for two personas. */
const SIBLING_COLLISION_EVENT = 'broker.fork_sessions.same_template_collision_exempted'

export function noteSiblingCloneCollision(storage: BrokerOptions['storage'], runId: string): void {
  storage?.event(
    runId === 'default' ? null : runId,
    SIBLING_COLLISION_EVENT,
    'Two clones of one VM template drew the same session credential: each login keeps its own.',
    {},
  )
}

/**
 * The VM clone a fork hop's credential was drawn on. `null`: the fork booted on its own, or the hop rides a credential
 * no login of that clone drew, which its siblings' shared seed cannot explain.
 */
export const cloneDrawnOn = (
  { forkDial }: Pick<BrokerHttpRequest, 'forkDial'>,
  { credentialSource }: Pick<ExchangeHopState['effectivePersona'], 'credentialSource'>,
): CloneLineage | null =>
  forkDial !== undefined && forkDial.templateId !== null && credentialSource === 'fork_local_login'
    ? forkDial
    : null

/** One answer of a fork, as a side of the signed-out comparison; `expired`: the session classifier says signed out. */
export interface ForkPageAnswer {
  readonly answer: CheckAnswer
  readonly expired: boolean
}

/** What the sentinel may ask the hop's own fork. Nothing here reaches the live target. */
export interface ForkPageReads {
  readonly forkId: string
  /** The page the persona's sign-in is verified on (`null`: none is known on the target). */
  readonly signedInPage: string | null
  /** The exchange's own answer. */
  readonly own: ForkPageAnswer
  /** One `GET` on the fork, as the clone's copy of the shared session or signed out; throws when it says nothing. */
  read(as: 'persona' | 'signed_out', pathAndQuery: string): Promise<ForkPageAnswer>
}

/** The page a sign-in of `persona` is verified on, when `origin` serves it. */
export const signedInPageOf = (
  persona: ResolvedPersona | undefined,
  origin: CanonicalOrigin,
): string | null => personaVerifyPathOn(persona, origin)

/** One wire answer as a side of the comparison (`redirect`: where a `3xx` points, without its query). */
export const forkPageAnswer = (
  res: Pick<RawHttpResponse, 'status' | 'headers' | 'body' | 'bodyTruncated'>,
  redirect: string | null,
  expired: boolean,
): ForkPageAnswer => ({
  answer: {
    ...{ status: res.status, redirectPath: redirect, body: readCompleteBrokerBody(res) },
    throttled: rateLimitAnswer(
      res.status,
      Object.entries(normalizeHeaders(res.headers)),
      Date.now(),
    ),
  },
  expired,
})

/**
 * The recovery of one fork hop, and whether its answer is evidence. `void`: a signed-out answer in the persona's name.
 * `session_doubt`: no role is denied, because nothing shows the persona was signed in: a signed-out answer on a fork it
 * wrote nothing on, or a refusal after a redirected write, which either ended the session or found none.
 */
export interface ForkSentinelResult {
  readonly recovery: PersonaRecoveryOutcome | null
  readonly evidence: 'valid' | 'session_doubt' | 'void'
}

/**
 * Record a hop that may have ended the shared session on its own fork, whatever its answer was classed as. A refused
 * write changed nothing. An undeclared write answered with a redirect is either: a sign-out and a refusal of somebody
 * signed out both lead to the login page, so it is no proof that the clone held the session ({@link refusesNobody}).
 * So is any write that carried part of the session: it may have been served without what it left out.
 */
function noteForkWrite(
  latches: ForkLoginLatches,
  key: ForkCarryKey,
  rode: ForkRide,
  hop: Pick<PersonaSessionSentinel, 'signal' | 'callerRevocation'> & {
    readonly exchange: Pick<PersonaSessionSentinel['exchange'], 'mutating' | 'status'>
  },
): void {
  const { signal, callerRevocation, exchange } = hop
  if (!exchange.mutating && !callerRevocation) return
  const redirected = signal.reason === 'login_redirect' || signal.reason === 'rpc_login_redirect'
  const refused = signal.expired
    ? !redirected
    : !callerRevocation && exchange.status >= 400 && exchange.status < 500
  if (refused) return
  const bounced = redirected || (exchange.status >= 300 && exchange.status < 400)
  if (rode === 'part' || (bounced && !callerRevocation)) latches.noteRedirectedWrite(key)
  else latches.noteTouched(key)
}

/**
 * Recover a fork hop whose session is gone (single-flighted per fork, persona and origin) and say whether its answer
 * counts. The session is gone when the answer says so, or when the clones never held it ({@link ensureForkSession}).
 * An answer the classifier calls inconclusive (a `403`, a `5xx`) recovers and teaches nothing, but is judged as evidence.
 */
export async function runForkSessionSentinel(
  x: PersonaSessionSentinel,
  reads: ForkPageReads,
): Promise<ForkSentinelResult> {
  const { forkLogin: fork, exchange, signal } = x
  if (fork?.rode === 'own') settleBounce(x, fork, reads.forkId)
  const key: ForkCarryKey | null =
    fork && fork.rode !== 'own' && !x.livenessProbe && vaultCarried(exchange)
      ? {
          ...{ runId: exchange.runKey, s0Epoch: fork.s0Epoch },
          ...{ forkId: reads.forkId, personaHandle: exchange.handle },
        }
      : null
  // An answer to part of the session teaches nothing about it, but a write may have ended all of it, and nobody is signed
  // in on a fork that is known to have lost it.
  const known = fork && key ? fork.latches.carryOf(key).kind : null
  const carry = fork?.rode === 'shared' && key ? { latches: fork.latches, key, reads } : null
  if (fork && key) noteForkWrite(fork.latches, key, fork.rode, x)
  const recovery = signal.inconclusive ? null : await recoverForkSession(x, carry, reads.forkId)
  // A dead fork login nobody could replace denies nobody.
  const dead = recovery?.kind === 'failed'
  const lost = (carry === null ? known : carry.latches.carryOf(carry.key).kind) === 'lost'
  if (dead || lost) return { recovery, evidence: 'void' }
  const doubted =
    carry !== null && recovery?.kind !== 'recovered' && (await refusesNobody(x, carry))
  return { recovery, evidence: doubted ? 'session_doubt' : 'valid' }
}

/**
 * Whether an answer may be the one to somebody not signed in on the fork: a signed-out answer where the session wrote
 * nothing, or any refusal after a redirected write. It is, until a page proves that the clone held the session: a route
 * that takes no cookie answers a live session the same way. The doubt is this answer's alone, so its siblings keep theirs.
 */
async function refusesNobody(x: PersonaSessionSentinel, carry: ForkCarry): Promise<boolean> {
  const { latches, key } = carry
  const { status } = x.exchange
  const unproven = latches.onlyRedirected(key)
    ? status >= 400 && status < 500
    : x.signal.expired && !latches.isTouched(key)
  if (!unproven) return false
  // The comparison's own reads arrive here without `autoReauth`: they never start another one.
  if (x.autoReauth) await comparePages(x, carry, 'unisolatable_static_persona')
  return latches.carryOf(key).kind !== 'carried'
}

/** The carry status one hop of the shared session reads and settles. */
interface ForkCarry {
  readonly latches: ForkLoginLatches
  readonly key: ForkCarryKey
  readonly reads: ForkPageReads
}

async function recoverForkSession(
  x: PersonaSessionSentinel,
  carry: ForkCarry | null,
  forkId: string,
): Promise<PersonaRecoveryOutcome | null> {
  const { keeper, custody, exchange, signal, host } = x
  const loginKey = personaLoginKey(exchange.personaKey, x.initialOrigin)
  if (!signal.expired) {
    const status = carry && (await ensureForkSession(x, carry))
    if (status?.kind === 'lost') {
      // A write is sent once: its answer is void, and never replayed under a new login.
      const signsIn = status.reason === 'signed_out_differential' && x.autoReauth
      return signsIn && !exchange.mutating ? signInToFork(x, carry, loginKey, forkId) : null
    }
    keeper.noteSuccess(loginKey, exchange.template)
    if (!x.livenessProbe && vaultCarried(exchange))
      custody.selfPrincipals.observe(exchange, x.response, host)
    return null
  }
  const trigger = forkRefreshTrigger(x, signal)
  if (trigger === null || callerCarrierRejected(exchange, host)) return null
  if (!keeper.gate(loginKey, exchange.template, trigger).refresh) return null
  return signInToFork(x, carry, loginKey, forkId)
}

/**
 * Replace the fork's session by a login on that fork, and settle what its outcome says about the clones. A session the
 * clone is known to hold is asked for first: while it is served, the refusal is the route's and nobody signs in.
 */
async function signInToFork(
  x: PersonaSessionSentinel,
  carry: ForkCarry | null,
  loginKey: string,
  forkId: string,
): Promise<PersonaRecoveryOutcome> {
  const { exchange, signal, host } = x
  const result = await forkLoginOutcome(x, carry, loginKey)
  if (result.kind === 'aborted' || result.kind === 'session_lives') return result
  noteBounceOutcome(x, signal, result, forkId)
  switch (result.kind) {
    case 'recovered':
    // An outcome of the live session's renewal: it teaches nothing about the clones.
    case 'throttled':
      return result
    case 'failed':
      host.event(
        FORK_RELOGIN_FAILED_EVENT,
        `Re-login of persona "${exchange.handle}" inside its lab fork failed (${result.errorClass}).`,
        { persona: exchange.handle, template: exchange.template, error: result.errorClass },
      )
      await settleUnhealed(x, carry, 'fork_login_failed')
      return result
    case 'unconfigured':
    case 'unisolatable':
      await settleUnhealed(x, carry, 'unisolatable_static_persona')
      return result
    default:
      return assertNever(result, 'PersonaRecoveryOutcome')
  }
}

async function forkLoginOutcome(
  x: PersonaSessionSentinel,
  carry: ForkCarry | null,
  loginKey: string,
): Promise<PersonaRecoveryOutcome> {
  const { refresh } = x
  if (refresh === null) return { kind: 'unconfigured' }
  const renew = async (flightSignal: AbortSignal): Promise<PersonaRecoveryOutcome> =>
    (await stillCarried(x, carry)) ? { kind: 'session_lives' } : refresh(flightSignal)
  const flight = await x.keeper.refresh(loginKey, renew, x.callerSignal)
  if (flight.kind === 'aborted') return { kind: 'aborted' }
  if (flight.result.kind === 'recovered' && flight.joined) x.clearJar(flight.result.rebuilt)
  return flight.result
}

/**
 * Whether the fork still serves the session its clones are known to carry, on the page of the persona's sign-in. A page
 * that says nothing, or the very page that turned the session away, answers no: the login then decides.
 */
async function stillCarried(x: PersonaSessionSentinel, carry: ForkCarry | null): Promise<boolean> {
  if (carry === null || carry.latches.carryOf(carry.key).kind !== 'carried') return false
  const page = signInPageOf(x, carry.reads)
  if (page === null || page.answer !== null) return false
  const found = await askPage(x, carry, () => pageVerdict(carry.reads, page, UNDECIDED))
  return found?.kind === 'carried'
}

type LostReason = Extract<ForkSessionCarryStatus, { readonly kind: 'lost' }>['reason']
const UNDECIDED: ForkSessionCarryStatus = { kind: 'undecided' }

/** A page of the fork to compare. Only on the page of a sign-in does an answer nobody else gets differ prove a loss. */
interface ForkPage {
  readonly kind: 'signed_in' | 'visited'
  readonly template: string
  readonly pathAndQuery: string
  /** The shared session's answer when the exchange itself got it; `null`: ask for it. */
  readonly answer: ForkPageAnswer | null
}

/**
 * Whether the clones of the hop's `S_0` hold the persona's session: compared once on the page its sign-in is verified on,
 * by the first hop that is answered. A persona without such a page stays `undecided`, and is reported so. After a loss,
 * every new page may still prove the opposite: one refusal can be the route's, not the session's.
 */
async function ensureForkSession(
  x: PersonaSessionSentinel,
  carry: ForkCarry,
): Promise<ForkSessionCarryStatus> {
  const { latches, key, reads } = carry
  const { exchange } = x
  const { method, template, pathAndQuery } = exchange
  // Nothing is learned from an unattested `S_0`: no round on such a fork is ever sealed.
  const judges = x.autoReauth && !latches.isTouched(key) && key.s0Epoch !== null
  const signIn = signInPageOf(x, reads)
  if (judges && signIn !== null) await comparePage(x, carry, signIn, 'signed_out_differential')
  const held = latches.carryOf(key)
  if (judges && method === 'GET' && held.kind === 'lost' && staysSignedOut(held)) {
    const own: ForkPage = { kind: 'visited', template, pathAndQuery, answer: reads.own }
    await comparePage(x, carry, own, held.reason)
  }
  if (method === 'GET' && exchange.status < 300)
    latches.noteVisited(key, { template, pathAndQuery })
  if (x.autoReauth) reportCarry(x, carry, latches.settleCarry(key, UNDECIDED))
  return latches.carryOf(key)
}

/** An expired answer no login healed: `lost` only when the page of the sign-in shows the clones never held the session. */
async function settleUnhealed(
  x: PersonaSessionSentinel,
  carry: ForkCarry | null,
  reason: LostReason,
): Promise<void> {
  if (carry === null) return
  const { latches, key } = carry
  if (!latches.isTouched(key)) await comparePages(x, carry, reason)
  const status: ForkSessionCarryStatus =
    latches.carryOf(key).kind === 'lost' ? { kind: 'lost', reason } : UNDECIDED
  reportCarry(x, carry, latches.settleCarry(key, status))
}

/** Compare every page known to the hop, until one decides. */
async function comparePages(
  x: PersonaSessionSentinel,
  carry: ForkCarry,
  reason: LostReason,
): Promise<void> {
  const { latches, key, reads } = carry
  const { method, template, pathAndQuery } = x.exchange
  const pages: readonly (ForkPage | null)[] = [
    signInPageOf(x, reads),
    ...latches
      .visitedPages(key)
      .map((visited): ForkPage => ({ kind: 'visited', ...visited, answer: null })),
    method === 'GET' ? { kind: 'visited', template, pathAndQuery, answer: reads.own } : null,
  ]
  for (const page of pages)
    if (page !== null && latches.carryOf(key).kind === 'undecided')
      await comparePage(x, carry, page, reason)
}

/** The page of the persona's sign-in; the exchange's own answer serves when it asked for that very page. */
function signInPageOf({ exchange }: PersonaSessionSentinel, reads: ForkPageReads): ForkPage | null {
  const page = reads.signedInPage
  if (page === null) return null
  const own = exchange.method === 'GET' && exchange.pathAndQuery === page
  return { kind: 'signed_in', template: page, pathAndQuery: page, answer: own ? reads.own : null }
}

/**
 * Compare one page with its signed-out answer (`compareSignedOut`), once per `S_0` and persona. On a fork whose session a
 * redirected write may have ended, only proof that it was held counts; anything else leaves the page to be asked again.
 */
async function comparePage(
  x: PersonaSessionSentinel,
  carry: ForkCarry,
  page: ForkPage,
  reason: LostReason,
): Promise<void> {
  const { latches, key, reads } = carry
  const lost: ForkSessionCarryStatus = { kind: 'lost', reason }
  const redirected = latches.onlyRedirected(key)
  const compare = async (): Promise<ForkSessionCarryStatus> => {
    // The shared session was served this page before, and nobody signed out is: it was held, whatever ended it since.
    if (redirected && page.kind === 'visited' && page.answer === null)
      if (turnsAway(await reads.read('signed_out', page.pathAndQuery))) return { kind: 'carried' }
    return pageVerdict(reads, page, lost)
  }
  const ask = async (): Promise<ForkSessionCarryStatus | null> => {
    const found = await askPage(x, carry, compare)
    return redirected && found?.kind !== 'carried' ? null : found
  }
  reportCarry(x, carry, await latches.checkOnce(key, `${page.kind} ${page.template}`, ask))
}

/** What one page of the fork says now of the shared session's copy there (`lost`: the verdict of a loss). */
async function pageVerdict(
  reads: ForkPageReads,
  page: ForkPage,
  lost: ForkSessionCarryStatus,
): Promise<ForkSessionCarryStatus> {
  const first = page.answer ?? (await reads.read('persona', page.pathAndQuery))
  if (page.kind === 'signed_in' && first.expired) return lost
  const compared = await compareSignedOut(first.answer, {
    signedIn: async () => (await reads.read('persona', page.pathAndQuery)).answer,
    signedOut: async () => (await reads.read('signed_out', page.pathAndQuery)).answer,
  })
  return carryVerdict(page.kind, first, compared, lost)
}

/** What `compare` found; `null`: the fork gave no answer to compare, and the run log says so. */
async function askPage(
  x: PersonaSessionSentinel,
  { key }: ForkCarry,
  compare: () => Promise<ForkSessionCarryStatus>,
): Promise<ForkSessionCarryStatus | null> {
  try {
    return await compare()
  } catch (err) {
    if (err instanceof KillSwitchTrippedError) throw err
    x.host.event(
      FORK_CARRY_CHECK_FAILED_EVENT,
      `Whether forks hold the session of persona "${key.personaHandle}" could not be compared.`,
      { persona: key.personaHandle, errorClass: reauthErrorClass(err) },
    )
    return null
  }
}

/** Whether a page refuses whoever asked: a rate limit refuses anybody, so it says nothing. */
const turnsAway = ({ answer: { status, throttled }, expired }: ForkPageAnswer): boolean =>
  expired || (throttled === null && (status === 401 || status === 403))

function carryVerdict(
  page: ForkPage['kind'],
  { answer: { status }, expired }: ForkPageAnswer,
  compared: SignedOutDifferential,
  lost: ForkSessionCarryStatus,
): ForkSessionCarryStatus {
  switch (compared.kind) {
    case 'differs':
      // Apps may refuse a dead session in other words than none, and a broken server differs by itself.
      return expired || status >= 500 ? UNDECIDED : { kind: 'carried' }
    case 'same': {
      // Anybody may see a visited page, and a route that takes no cookie refuses everybody: neither says a word about the
      // session. A sign-in page answered like nobody's shows nobody is signed in.
      const signedOut = status < 300 || status === 401 || status === 403
      return page === 'signed_in' && (expired || signedOut) ? lost : UNDECIDED
    }
    case 'varies':
    case 'unreadable':
      return UNDECIDED
    default:
      return assertNever(compared, 'SignedOutDifferential')
  }
}

/** Whether the persona's fork answers are signed-out ones no login replaces. */
const staysSignedOut = (status: ForkSessionCarryStatus | null): boolean =>
  status?.kind === 'lost' && status.reason !== 'signed_out_differential'

/** Put one change of the carry status on the run log, and before the agents when it leaves the persona signed out. */
function reportCarry(
  x: PersonaSessionSentinel,
  { latches, key }: ForkCarry,
  change: ForkCarryChange | null,
): void {
  if (change === null) return
  const { prior, status } = change
  const persona = key.personaHandle
  const reason = status.kind === 'lost' ? status.reason : null
  x.host.event(
    FORK_CARRY_EVENT,
    `Session of persona "${persona}" on forks of this target: ${status.kind}${reason ? ` (${reason})` : ''}.`,
    { persona, status: status.kind, reason, s0Epoch: key.s0Epoch, forkId: key.forkId },
  )
  const isLost = reason === 'signed_out_differential'
  if (shouldLatchForkLogin({ carryKind: status.kind, retryStatus: null, lostInClone: isLost }))
    latchForkLogin(x, latches, key, { status: x.exchange.status, reason: x.signal.reason })
  if (staysSignedOut(status) || staysSignedOut(prior))
    forkSessionFeed.publish(key.runId, { persona, status })
}

/** The request `x` sent on `forkId`, as its bounce and its retry both name it. */
const bounceKeyOf = (
  { exchange }: PersonaSessionSentinel,
  s0Epoch: ForkLoginKey['s0Epoch'],
  forkId: string,
): ForkBounceKey => ({
  ...{ runId: exchange.runKey, s0Epoch, forkId, personaHandle: exchange.handle },
  ...{ method: exchange.method, pathAndQuery: exchange.pathAndQuery },
})

/** Check the fork's re-login, and keep the bounce it healed until the retried request is answered. */
function noteBounceOutcome(
  x: PersonaSessionSentinel,
  signal: SessionExpirySignal,
  result: PersonaRecoveryOutcome,
  forkId: string,
): void {
  const { exchange, forkLogin } = x
  const healed = result.kind === 'recovered'
  const error = result.kind === 'failed' ? result.errorClass : null
  noteForkLogin({ healed, latched: false, status: exchange.status, error })
  if (!healed || forkLogin?.rode !== 'shared') return
  if (x.callerRevocation || !lostInClone(signal)) return
  const key = bounceKeyOf(x, forkLogin.s0Epoch, forkId)
  forkLogin.latches.noteBounce(key, { status: exchange.status, reason: signal.reason })
}

/** Teach the fork's siblings what the answer to a retried bounce says about the clones. */
function settleBounce(
  x: PersonaSessionSentinel,
  { latches, s0Epoch }: NonNullable<PersonaSessionSentinel['forkLogin']>,
  forkId: string,
): void {
  const key = bounceKeyOf(x, s0Epoch, forkId)
  const bounce = latches.takeBounce(key)
  if (bounce === null) return
  const carryKind = latches.carryOf(key).kind
  const retryStatus = x.exchange.status
  // A new login that is sent to sign in again (a `302` to the login page) is refused like a `401`.
  if (shouldLatchForkLogin({ carryKind, retryStatus, lostInClone: !x.signal.expired }))
    latchForkLogin(x, latches, key, bounce)
}

function latchForkLogin(
  { exchange, host }: PersonaSessionSentinel,
  latches: ForkLoginLatches,
  key: ForkLoginKey,
  { status, reason }: ForkBounce,
): void {
  if (latches.latch(key))
    host.event(
      FORK_LOGIN_LATCHED_EVENT,
      `Forks of this target drop the session of persona "${exchange.handle}": siblings sign in first.`,
      { persona: exchange.handle, status, reason },
    )
}

function forkRefreshTrigger(x: PersonaSessionSentinel, signal: SessionExpirySignal) {
  if (!x.autoReauth) return null
  return sessionExpiryTrigger(
    signal.reason,
    exchangeSessionEnd({ callerRevocation: x.callerRevocation }),
  )
}

/** Why the cookies one hop sends are not all its fork's own (`null`: they are, or they are vault cookies). */
export function forkCookieGapOf(
  req: Pick<BrokerHttpRequest, 'hostCookieSlotSwap'>,
  { binding, eligibleJarEntries }: NonNullable<ExchangeHopState['hopCookieLineage']>,
): ForkSessionGap | null {
  if (req.hostCookieSlotSwap !== undefined) return 'caller_credential'
  const inherited = binding.jarCookieNames.some(name =>
    (eligibleJarEntries.get(name) ?? []).some(entry => entry.liveSeeded),
  )
  return inherited ? 'live_jar_cookie' : null
}

/** The session an exchange on `dial` rode, every redirect hop included. A gap outranks the credential's own custody. */
export function forkHopSessionOf(
  { forkId }: Pick<RuntimeForkDial, 'forkId'>,
  s: Pick<
    ExchangeHopState,
    | 'effectivePersona'
    | 'forkCookieGap'
    | 'initialOrigin'
    | 'personaHandle'
    | 'url'
    | 'wireCredentialProvenance'
  >,
): ForkHopSession {
  const gap = (reason: ForkSessionGap): ForkHopSession => ({ kind: 'unattested', reason })
  const { authMutated, callerAuthHeaderNames } = s.wireCredentialProvenance
  if (s.url.origin !== s.initialOrigin) return gap('cross_origin_hop')
  if (authMutated || callerAuthHeaderNames.length > 0) return gap('caller_credential')
  if (s.forkCookieGap !== null) return gap(s.forkCookieGap)
  const { personaHeaders, credentialSource } = s.effectivePersona
  if (!s.personaHandle || personaHeaders === undefined) return { kind: 'anonymous', forkId }
  switch (credentialSource) {
    case 'live':
      return gap('live_credential')
    case 's0_immutable_vault':
    case 'fork_local_login':
      return { kind: credentialSource, forkId, personaHandle: s.personaHandle }
    default:
      return assertNever(credentialSource, 'BrokerCredentialSource')
  }
}
