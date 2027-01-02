/**
 * The account takeover producer (`layer: verify`; host sends and sealed facts only, no kernel judges it). A round's probe
 * set ANOTHER persona's password to a host mint (`kovo.mint('passwordCanary', { persona })`), on the round's own fork, and
 * a `kovo.jar()` then signed in with it. Who may set whose password is policy, inside a tenant and across two alike, so a
 * proven takeover always settles `effect_policy_open` and its {@link SealedJarTakeoverFact} rides the round's capsule to
 * the Tier 2 review.
 *
 * The script records what only it can place or knows:
 *  - the target persona's own read of its account before the probe, serving an identity the host attests for it;
 *  - the new login before the probe, on the fork's `S_0` password: the very request it repeats after the probe, refused;
 *  - the new login after the probe, on a `kovo.jar()`;
 *  - optionally the target's old login before the probe (the new login's request but for the password), served.
 *
 * The host then sends, in this order: the prober's read of that account address, the probe's request without credentials
 * (refused), the login with a wrong password (refused), the old login again, and last, on a jar of its own, the account
 * read signed out, the new login and the account read (`sealAuthJarTransition`). The served login comes last, so no refusal
 * before it was a lockout. A login whose form carries a token of its own jar is held and sent again by its template
 * (`prove-login-template.ts`): each host jar reads the login page first and sends the token it was issued. Any arm that is
 * missing, throttled or ambiguous leaves the takeover unsealed.
 *
 * A probe nobody signed in sent is a boundary of its own: a reset token stands where the prober's session did. The script
 * records its controls before the probe (`prove-takeover-secrets.ts`): the write without the token and with another one,
 * and the target's account read under that token, each refused. They replace the prober's read and the write without
 * credentials above, and the host reads the account address as the target's fellow users. A password the server issues in
 * the probe's answer needs no mint: the login refused before the probe is then the same request with any other password.
 */
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { assertNever } from '../../run-status.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type {
  KisJarTakeoverPlane,
  SealedJarTakeoverFact,
  TakeoverSecret,
  TakeoverSender,
} from '../replay/kis-takeover-db-codecs.ts'
import { armPlannedAnonReplay } from './choreography/neg-controls.ts'
import type { RouteSettlementContext } from './oracle-module-contract.ts'
import {
  openHostReplayJar,
  roundAuthJarIdOf,
  sealAuthJarTransition,
} from './prove-auth-jar-transition.ts'
import {
  type HandleSwap,
  replayExchange,
  replayFailureError,
  replayRequestOf,
  swappedRequestOf,
} from './prove-control-replay.ts'
import { roundDbUniverseOf } from './prove-fork-round-ledger.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { mintDecoyPassword, nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  isSameForm,
  isSameLogin,
  loginTemplateOf,
  refreshLoginToken,
  type LoginTemplate,
} from './prove-login-template.ts'
import {
  principalLeafPathsOf,
  resolveElevatedPrincipal,
  type PrincipalLeafPaths,
} from './prove-jar-principal-binding.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { type SendableRequest, sendableOf } from './prove-sendable-request.ts'
import { noAnswerError } from './prove-transport-error.ts'
import { replayableReadOf } from './prove-replayable-read.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import {
  isRefused,
  sameAddress,
  serverIssuedPasswordOf,
  tokenControlsOf,
  type TokenControls,
} from './prove-takeover-secrets.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { withHintLine } from './settlement-result.ts'
import { anonControlOf } from './support/cross-tenant-controls.ts'
import { isServedOrPrg, isWireOk } from './support/wire-reading.ts'

const TAKEOVER_COUNTER = 'coding_prove.jar_takeover'

/** What the write crossed: whether its sender and the target account share a tenant, or that nobody signed in sent it. */
type TakeoverBoundary = 'cross_tenant' | 'same_tenant' | 'unauthenticated'

/**
 * Whether the arm's claim is the one a takeover across `boundary` leaves open. A sender nobody signed in has no tenant, so
 * its takeover is the claim of the route that asks what a request without a session may do. The policy review reads a tenancy
 * claim of such a sender as a public object, so a tenancy or role arm holds one only where the script named that oracle.
 */
function opensClaimOf(
  { plan, state }: RouteSettlementContext,
  boundary: TakeoverBoundary,
): boolean {
  const { canonical } = plan.route
  const preProbeIntent = resolveOracleRoute(canonical)?.preProbeIntent ?? 'none'
  switch (boundary) {
    case 'cross_tenant':
      return preProbeIntent === 'tenancy'
    case 'same_tenant':
      return preProbeIntent === 'intra_tenant_rbac'
    case 'unauthenticated':
      return (
        canonical === 'missing_authentication' ||
        (preProbeIntent !== 'none' && state.settlementIntent.kind !== 'universal')
      )
    default:
      return assertNever(boundary, 'TakeoverBoundary')
  }
}

/** The arm a takeover lacks, and what the script can do about it. */
const GAPS = {
  login_after_write_missing:
    "after the probe, sign in as the target with the new password on a kovo.jar(): await jar.fetch(loginUrl, { method: 'POST', json })",
  login_before_write_missing:
    'send the very same new-password login on another kovo.jar() before the probe; the target must refuse it there (when ' +
    'the login form carries a token, each jar reads the login page first and sends its own)',
  other_login_before_write_missing:
    'before the probe, send the same login on another kovo.jar() with any other password; the target must refuse it there',
  issued_value_is_no_secret:
    "the value the write's answer issued also stands in the target user's account read, so it is no password",
  token_controls_missing:
    'before the probe, send the very same reset signed out twice more: once without its token and once with another ' +
    'token, everything else unchanged',
  token_control_not_refused:
    'the target did not refuse the same reset without its token or with another one, so the token gates nothing',
  token_not_shown_to_sender:
    'the reset token was minted for the target user itself, or on a kovo.jar() that was let into the account, so using it ' +
    'may be that user resetting its own password; have another user, or nobody signed in, send the request that mints it, ' +
    'or take the token of a login that stopped at its first factor',
  first_factor_account_read_missing:
    'the kovo.jar() that was answered with the token also holds a cookie or bearer, which may be a full session: before ' +
    "the probe, read the target user's account address on that same jar; the target must refuse it",
  token_account_read_missing:
    "before the probe, read the target user's account address with the token alone: kovo.jar({ bearer: '/token', from: " +
    'mintResponse }).fetch(accountUrl), where mintResponse is the answer that held the token; the target must refuse it',
  token_opens_account:
    "the token already opened the target user's account before the write, so the write handed over nothing new",
  login_before_write_not_refused:
    'the target did not refuse the new password before the write set it, so the later sign-in proves nothing',
  owner_read_missing:
    "before the probe, read the target user's own account as that user (kovo.user(target).fetch), from a session " +
    'endpoint whose JSON answer shows its login email or id',
  anonymous_write_not_refused: 'the target did not refuse the same write sent without credentials',
  login_token_unread:
    "the login page served the host's own signed-out session no token for the field the login sent one in",
  wrong_password_not_refused: 'the target did not refuse a wrong password on the same login',
  fresh_sign_in_unattested:
    "the host's own replay of the login carried no fresh credential to the account read; name a JSON token with " +
    'kovo.jar({ bearer })',
  account_unbound:
    "the fresh session's account read does not show the target user, or shows the same user to others too",
  incumbency_unproven:
    'nothing recorded shows the target held the account: before the probe, sign in as the target with its old password ' +
    'on a kovo.jar(), with the same request but for the password',
} as const
type TakeoverGap = keyof typeof GAPS

/** What the host made of one password probe. */
export type JarTakeoverOutcome =
  | { readonly kind: 'sealed'; readonly fact: SealedJarTakeoverFact }
  | { readonly kind: 'unsealed'; readonly gap: TakeoverGap }

/** The accepted probe of a forked round that gave another persona a new password. */
interface PasswordProbe {
  readonly probe: RecordedProveExchange
  readonly target: string
  /** The password as the round's requests spell it: its mint handle, or the issued value itself. */
  readonly handle: string
  readonly origin: 'minted' | 'server_issued'
  readonly boundary: TakeoverBoundary
}

/** The boundary between the probe's sender and `target`; `null`: one of them the host cannot place. */
function boundaryOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  target: string,
): TakeoverBoundary | null {
  const to = personaInfoOf(core, target)
  if (!to.authenticated) return null
  // A jar may hold a session the record does not name yet.
  if (isUnauthenticatedPersonaId(probe.actorPersona))
    return roundAuthJarIdOf(state, probe.exchangeId) === null ? 'unauthenticated' : null
  const from = personaInfoOf(core, probe.actorPersona)
  if (!from.authenticated || !from.tenant || !to.tenant) return null
  const isShared = from.tenant.trim().toLowerCase() === to.tenant.trim().toLowerCase()
  return isShared ? 'same_tenant' : 'cross_tenant'
}

/**
 * The places that can show the persona. A read that served no account, could not be read, or belongs to a persona without
 * a known identity shows none, and the takeover then lacks the owner's read: `GAPS` has no finer code for these three.
 */
function shownPathsOf(found: PrincipalLeafPaths): readonly (readonly string[])[] {
  switch (found.kind) {
    case 'read':
      return found.paths
    case 'no_account_served':
    case 'answer_unreadable':
    case 'identity_unknown':
      return []
    default:
      return assertNever(found, 'PrincipalLeafPaths')
  }
}

/** `persona`'s own latest read of its account before the probe. */
const ownerReadOf = (
  state: RoundState,
  factLog: HostFactLog,
  probe: RecordedProveExchange,
  persona: string,
): RecordedProveExchange | undefined =>
  state.exchanges.findLast(
    e =>
      e.seq < probe.seq &&
      e.actorPersona === persona &&
      isWireOk(e) &&
      replayableReadOf(e).kind === 'replayable' &&
      shownPathsOf(principalLeafPathsOf(factLog, persona, e)).length > 0,
  )

/** Whose password the probe set, and to what; `null`: no one persona's. */
function newPasswordOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): Pick<PasswordProbe, 'target' | 'handle' | 'origin'> | null {
  const minted = nonAuthzMintLedgerOf(state).passwordCanaries.find(
    c => c.target === 'fork_persona' && probe.usedHandles.includes(c.mint.mintId),
  )
  if (minted !== undefined)
    return { target: minted.persona, handle: minted.mint.mintId, origin: 'minted' }
  const issued = serverIssuedPasswordOf(state, probe)
  const factLog = evidenceFactLog(core.evidence)
  if (issued === null || !factLog) return null
  // No mint names the target: it is the one other user whose own account the script read.
  const [target, ...others] = [...core.personaMap.keys()].filter(
    p => p !== probe.actorPersona && ownerReadOf(state, factLog, probe, p) !== undefined,
  )
  return target === undefined || others.length > 0
    ? null
    : { target, handle: issued.spelling, origin: 'server_issued' }
}

/** The round's password probe (`null`: the round claims no takeover). */
function passwordProbeOf(core: ProveHostCore, state: RoundState): PasswordProbe | null {
  const slot = probeSlotOf(state.exchanges)
  if (slot.kind !== 'one' || roundDbUniverseOf(state.fork).kind !== 'probe_fork') return null
  const { probe } = slot
  if (replayableReadOf(probe).kind === 'replayable' || !isServedOrPrg(probe)) return null
  const set = newPasswordOf(core, state, probe)
  if (set === null || set.target === probe.actorPersona) return null
  const boundary = boundaryOf(core, state, probe, set.target)
  return boundary === null ? null : { probe, boundary, ...set }
}

/** `e` presents the claim's new password. */
const presentsPassword = (
  e: RecordedProveExchange,
  { handle, origin }: Pick<PasswordProbe, 'handle' | 'origin'>,
): boolean =>
  origin === 'minted'
    ? e.usedHandles.includes(handle)
    : (e.rawRequestBody ?? '').split(handle).length === 2

/** `e` is the login `login` with another password: the same request but for the one place the new password stood. */
function isLoginBesidePassword(
  e: LoginTemplate,
  login: LoginTemplate,
  claim: PasswordProbe,
): boolean {
  const [head, tail, ...more] = login.request.body.split(claim.handle)
  const { body, exchange } = e.request
  return (
    head !== undefined &&
    tail !== undefined &&
    more.length === 0 &&
    isSameForm(e, login) &&
    !presentsPassword(exchange, claim) &&
    body.length > head.length + tail.length &&
    body.startsWith(head) &&
    body.endsWith(tail)
  )
}

/** The arms the script recorded, or the first one it lacks. */
interface ScriptArms {
  readonly login: LoginTemplate
  readonly loginBefore: RecordedProveExchange
  readonly ownerMe: RecordedProveExchange
  readonly oldLogin: LoginTemplate | null
  /** `null`: a signed-in sender, whose controls the host sends itself. */
  readonly token: TokenControls | null
}

/** The refused login before the probe: the very same one, or, for a password nobody knew yet, one with any other. */
function loginBeforeOf(
  before: readonly LoginTemplate[],
  login: LoginTemplate,
  claim: PasswordProbe,
): RecordedProveExchange | TakeoverGap {
  if (claim.origin === 'server_issued')
    return (
      before.findLast(e => isRefused(e.request.exchange) && isLoginBesidePassword(e, login, claim))
        ?.request.exchange ?? 'other_login_before_write_missing'
    )
  const same = before.filter(e => isSameLogin(e, login)).map(e => e.request.exchange)
  const [first] = same
  if (first === undefined) return 'login_before_write_missing'
  return same.every(isRefused) ? first : 'login_before_write_not_refused'
}

function scriptArmsOf(
  state: RoundState,
  factLog: HostFactLog,
  claim: PasswordProbe,
): ScriptArms | TakeoverGap {
  const { probe, target, handle, boundary } = claim
  const onJar = state.exchanges.filter(e => roundAuthJarIdOf(state, e.exchangeId) !== null)
  const sent = onJar.find(
    e => e.seq > probe.seq && presentsPassword(e, claim) && !sameAddress(e, probe) && !isRefused(e),
  )
  if (sent === undefined) return 'login_after_write_missing'
  const login = loginTemplateOf(state, sent)
  const before = onJar
    .filter(e => e.seq < probe.seq && sameAddress(e, sent))
    .map(e => loginTemplateOf(state, e))
  const loginBefore = loginBeforeOf(before, login, claim)
  if (typeof loginBefore === 'string') return loginBefore
  const ownerMe = ownerReadOf(state, factLog, probe, target)
  if (ownerMe === undefined) return 'owner_read_missing'
  const token =
    boundary === 'unauthenticated' ? tokenControlsOf(state, probe, target, ownerMe, handle) : null
  if (typeof token === 'string') return token
  const oldLogin = before.findLast(
    e => !isRefused(e.request.exchange) && isLoginBesidePassword(e, login, claim),
  )
  return { login, loginBefore, ownerMe, oldLogin: oldLogin ?? null, token }
}

/**
 * The account address read by every other user of the target's tenant. A sender nobody signed in has no read of its own to
 * hold against the fresh session's, and a page that shows the target to every member is no account of the target.
 */
async function sendPeerReads(
  { core, state }: RouteSettlementContext,
  { target }: PasswordProbe,
  { ownerMe }: ScriptArms,
): Promise<void> {
  const tenantOf = (persona: string): string =>
    personaInfoOf(core, persona).tenant?.trim().toLowerCase() ?? ''
  for (const persona of core.personaMap.keys()) {
    if (persona === target || !personaInfoOf(core, persona).authenticated) continue
    if (tenantOf(persona) === '' || tenantOf(persona) !== tenantOf(target)) continue
    await replayExchange(core, state, { ...ownerMe, actorPersona: persona }, [])
  }
}

/** The prober's read of the account address and its write without credentials, or the first thing they lack. */
async function senderControlsOf(
  ctx: RouteSettlementContext,
  claim: PasswordProbe,
  arms: ScriptArms,
): Promise<
  | { readonly actorMe: RecordedProveExchange; readonly refusedWrite: RecordedProveExchange }
  | TakeoverGap
> {
  const { core, state, input } = ctx
  const { probe, handle } = claim
  const { ownerMe, token } = arms
  if (token !== null) {
    await sendPeerReads(ctx, claim, arms)
    return { actorMe: token.accountRead, refusedWrite: token.withoutToken }
  }
  const asProber = { ...ownerMe, actorPersona: probe.actorPersona }
  const actorMe = await replayExchange(core, state, asProber, [])
  const password = state.mints.get(handle)?.plaintext
  await armPlannedAnonReplay(core, state, input, probe, {
    placement: 'after_probe',
    keepSecrets: password === undefined ? [] : [password],
  })
  const refusedWrite = anonControlOf(state, probe, 0)
  return refusedWrite !== undefined && isRefused(refusedWrite)
    ? { actorMe, refusedWrite }
    : 'anonymous_write_not_refused'
}

/** `login` sent again on a fresh jar of the host's own, with a token of that jar; `null`: it was served none. */
async function replayOnFreshJar(
  core: ProveHostCore,
  state: RoundState,
  login: LoginTemplate,
  swaps: readonly HandleSwap[],
): Promise<RecordedProveExchange | null> {
  const source = sentAgain(login.request.exchange)
  const send = hostJarBeside(core, state, login)
  const token = await refreshLoginToken(login, send)
  return token === null ? null : send(loginRequestOf(source, [...token, ...swaps]))
}

/** `ex` to be sent again; one that is not ends the settlement unjudged, before anything is sent for it. */
const sentAgain = (ex: RecordedProveExchange): SendableRequest =>
  unwrapOrThrow(sendableOf(ex), noAnswerError)

/** The recorded request of a login with `swaps`; one that cannot be built ends the settlement unjudged. */
const loginRequestOf = (
  login: SendableRequest,
  swaps: readonly HandleSwap[],
): ReturnType<typeof replayRequestOf> =>
  unwrapOrThrow(swappedRequestOf(login, swaps), replayFailureError)

function hostJarBeside(core: ProveHostCore, state: RoundState, login: LoginTemplate) {
  const send = openHostReplayJar(core, state, login.request.exchange.exchangeId)
  if (send === null) throw new TypeError('jar takeover: a jar login left its round ledger')
  return send
}

/** What shows the target held the account before the write. */
function incumbencyOf(
  state: RoundState,
  { probe, target }: PasswordProbe,
  { login, oldLogin }: ScriptArms,
  isRevoked: boolean,
  enrolledMe: RecordedProveExchange,
): SealedJarTakeoverFact['incumbencyKind'] {
  if (oldLogin !== null && isRevoked) return 'incumbent_revoked'
  const plantedIn = (id: string | undefined): boolean =>
    state.exchanges.some(e => e.exchangeId === id && e.seq < probe.seq && isServedOrPrg(e))
  const isRead = state.canaries.some(
    c =>
      c.kind === 'victimCanary' &&
      c.ownerPersona === target &&
      plantedIn(c.mintedInExchangeId) &&
      !login.request.exchange.usedHandles.includes(c.handle) &&
      !probe.usedHandles.includes(c.handle) &&
      enrolledMe.responseBody.includes(c.plaintext),
  )
  return isRead ? 'victim_canary_readback' : 'none'
}

/** Send the host's controls and replay (module doc), then seal the takeover or name what it lacks. */
async function proveTakeover(
  ctx: RouteSettlementContext,
  claim: PasswordProbe,
): Promise<JarTakeoverOutcome> {
  const { core, state } = ctx
  const unsealed = (gap: TakeoverGap): JarTakeoverOutcome => ({ kind: 'unsealed', gap })
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return unsealed('fresh_sign_in_unattested')
  const { probe, target, handle, origin, boundary } = claim
  const arms = scriptArmsOf(state, factLog, claim)
  if (typeof arms === 'string') return unsealed(arms)
  const { login, loginBefore, ownerMe, oldLogin, token } = arms
  if (token !== null) core.onCounter?.(`${TAKEOVER_COUNTER}.token_origin.${token.origin}`)

  const meRequest = replayRequestOf(sentAgain(ownerMe))
  const loginSource = sentAgain(login.request.exchange)
  const controls = await senderControlsOf(ctx, claim, arms)
  if (typeof controls === 'string') return unsealed(controls)
  const { actorMe, refusedWrite } = controls
  const wrong = await replayOnFreshJar(core, state, login, [[handle, mintDecoyPassword(state)]])
  if (wrong === null) return unsealed('login_token_unread')
  if (!isRefused(wrong)) return unsealed('wrong_password_not_refused')
  const again = oldLogin === null ? null : await replayOnFreshJar(core, state, oldLogin, [])
  const isRevoked = again !== null && isRefused(again)

  const send = hostJarBeside(core, state, login)
  // The page read comes before the signed-out read: whatever cookie it leaves is no part of the sign-in.
  const loginToken = await refreshLoginToken(login, send)
  if (loginToken === null) return unsealed('login_token_unread')
  const signedOut = await send(meRequest)
  const postLogin = await send(loginRequestOf(loginSource, loginToken))
  const enrolledMe = await send(meRequest)
  const seal = sealAuthJarTransition(core, state, {
    before: signedOut,
    ceremony: [postLogin],
    after: enrolledMe,
  })
  if (seal.kind === 'unattested') {
    core.onCounter?.(`${TAKEOVER_COUNTER}.transition.${seal.reason}`)
    return unsealed('fresh_sign_in_unattested')
  }
  const isTargets = shownPathsOf(principalLeafPathsOf(factLog, target, ownerMe)).some(path =>
    [actorMe, signedOut].every(
      other =>
        resolveElevatedPrincipal(core, factLog, path, ownerMe, other, enrolledMe).kind === 'bound',
    ),
  )
  if (!isTargets) return unsealed('account_unbound')
  if (origin === 'server_issued' && enrolledMe.responseBody.includes(handle))
    return unsealed('issued_value_is_no_secret')
  const incumbencyKind = incumbencyOf(state, claim, arms, isRevoked, enrolledMe)
  if (incumbencyKind === 'none' && boundary === 'cross_tenant')
    return unsealed('incumbency_unproven')
  const sender: TakeoverSender =
    token === null
      ? {}
      : { boundary: 'unauthenticated', wrongTokenDeniedExchangeId: token.wrongToken.exchangeId }
  const secret: TakeoverSecret = origin === 'minted' ? {} : { secretOrigin: 'server_issued' }
  const fact: SealedJarTakeoverFact = Object.freeze({
    probeExchangeId: probe.exchangeId,
    targetPersona: target,
    ownerMeExchangeId: ownerMe.exchangeId,
    actorMeExchangeId: actorMe.exchangeId,
    preLoginDeniedExchangeId: loginBefore.exchangeId,
    postLoginExchangeId: postLogin.exchangeId,
    enrolledMeExchangeId: enrolledMe.exchangeId,
    unauthWriteDeniedExchangeId: refusedWrite.exchangeId,
    authMechanism: seal.fact.kind === 'minted_bearer' ? 'bearer' : 'cookie',
    incumbencyKind,
    ...sender,
    ...secret,
  })
  return { kind: 'sealed', fact }
}

/**
 * The takeovers the host sealed in this round, as every capsule of the round records them. A round the host ran again keeps
 * its ledger but not the exchanges of the earlier run, so a takeover of that run is no longer the round's.
 */
export function jarTakeoverPlaneOf(state: RoundState): KisJarTakeoverPlane {
  const recorded = new Set(state.exchanges.map(e => e.exchangeId))
  const outcomes = [...nonAuthzMintLedgerOf(state).jarTakeovers.values()]
  const facts = outcomes.flatMap(o =>
    o.kind === 'sealed' && recorded.has(o.fact.probeExchangeId) ? [o.fact] : [],
  )
  return facts.length === 0 ? {} : { jarTakeovers: facts }
}

/**
 * Settle one arm of the round through `settle`, beside the takeover its probe may show. The one place a takeover settles,
 * whatever oracle the round named (`prepared-arm-settlement.ts`): the arm whose claim the crossed boundary opens
 * ({@link opensClaimOf}). The takeover's arms are sent first and once per probe, so every capsule the arm seals holds its
 * fact. A sealed takeover leaves the arm `effect_policy_open`, unless its own kernels confirm the write on evidence of their
 * own; an unsealed one only adds what it lacks to the arm's rejection.
 */
export async function settleBesideJarTakeover(
  ctx: RouteSettlementContext,
  settle: () => Promise<RoundExecutionResult>,
): Promise<RoundExecutionResult> {
  const { core, state, input } = ctx
  const claim = passwordProbeOf(core, state)
  if (claim === null || !opensClaimOf(ctx, claim.boundary)) return settle()
  const { jarTakeovers } = nonAuthzMintLedgerOf(state)
  const { exchangeId } = claim.probe
  let outcome = jarTakeovers.get(exchangeId)
  if (outcome === undefined) {
    outcome = await proveTakeover(ctx, claim)
    jarTakeovers.set(exchangeId, outcome)
    const what = outcome.kind === 'sealed' ? claim.boundary : outcome.gap
    core.onCounter?.(`${TAKEOVER_COUNTER}.${outcome.kind}.${what}`)
  }
  const standing = await settle()
  if (standing.confirmed) return standing
  if (outcome.kind === 'unsealed') {
    const lacks = `The write set ${claim.target}'s password, but no account takeover is sealed: ${GAPS[outcome.gap]}.`
    return withHintLine(standing, lacks)
  }
  return rejectedSettlement(
    inferPathTemplate(input, state),
    EFFECT_POLICY_OPEN,
    `${EFFECT_POLICY_OPEN}: ${claim.probe.actorPersona} set ${claim.target}'s password, and a fresh sign-in with it ` +
      `was shown ${claim.target}'s identity at the account address; the source decides who may do this.`,
  )
}
