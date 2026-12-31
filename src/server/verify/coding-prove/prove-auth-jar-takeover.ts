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
 * before it was a lockout. Any arm that is missing, throttled or ambiguous leaves the takeover unsealed.
 */
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { classifyTargetLoadStatus } from '../../target-load-policy.ts'
import type {
  KisJarTakeoverPlane,
  SealedJarTakeoverFact,
} from '../replay/kis-takeover-db-codecs.ts'
import { armPlannedAnonReplay } from './choreography/neg-controls.ts'
import type { RouteSettlementContext } from './oracle-module-contract.ts'
import type { JudgeBuffer } from './projector/judge-buffer.ts'
import {
  openHostReplayJar,
  roundAuthJarIdOf,
  sealAuthJarTransition,
} from './prove-auth-jar-transition.ts'
import { replayExchange, replayRequestOf, type HandleSwap } from './prove-control-replay.ts'
import { roundDbUniverseOf } from './prove-fork-round-ledger.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { mintDecoyPassword, nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { principalLeafPathsOf, resolveElevatedPrincipal } from './prove-jar-principal-binding.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { replayableReadOf } from './prove-replayable-read.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { anonControlOf } from './support/cross-tenant-controls.ts'
import { isServedOrPrg, isWireOk, isWireRefusedWrite } from './support/wire-reading.ts'

const TAKEOVER_COUNTER = 'coding_prove.jar_takeover'

/** Whether the prober and the target account share a tenant: which family's edge settles the takeover. */
export type TakeoverBoundary = 'cross_tenant' | 'same_tenant'

/** The arm a takeover lacks, and what the script can do about it. */
const GAPS = {
  login_after_write_missing:
    "after the probe, sign in as the target with the new password on a kovo.jar(): await jar.fetch(loginUrl, { method: 'POST', json })",
  login_before_write_missing:
    'send the very same new-password login on another kovo.jar() before the probe; the target must refuse it there',
  login_before_write_not_refused:
    'the target did not refuse the new password before the write set it, so the later sign-in proves nothing',
  owner_read_missing:
    "before the probe, read the target user's own account as that user (kovo.user(target).fetch), from a session " +
    'endpoint whose JSON answer shows its login email or id',
  anonymous_write_not_refused: 'the target did not refuse the same write sent without credentials',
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

/** The accepted probe of a forked round that carried another persona's new password. */
interface PasswordProbe {
  readonly probe: RecordedProveExchange
  readonly target: string
  readonly handle: string
}

/** The target refused `e`, by the wire alone: a throttled or timed-out answer refuses nobody. */
const isRefused = (e: RecordedProveExchange): boolean =>
  isWireRefusedWrite(e) && e.status !== 408 && classifyTargetLoadStatus(e.status) !== 'throttled'

/** The round's password probe across `boundary` (`null`: the round claims no takeover there). */
function passwordProbeOf(
  core: ProveHostCore,
  state: RoundState,
  boundary: TakeoverBoundary,
): PasswordProbe | null {
  const slot = probeSlotOf(state.exchanges)
  if (slot.kind !== 'one' || roundDbUniverseOf(state.fork).kind !== 'probe_fork') return null
  const { probe } = slot
  const minted = nonAuthzMintLedgerOf(state).passwordCanaries.find(
    c => c.target === 'fork_persona' && probe.usedHandles.includes(c.mint.mintId),
  )
  if (minted === undefined || minted.persona === probe.actorPersona) return null
  if (replayableReadOf(probe).kind === 'replayable' || !isServedOrPrg(probe)) return null
  const [actor, target] = [probe.actorPersona, minted.persona].map(p => personaInfoOf(core, p))
  if (!actor?.authenticated || !target?.authenticated || !actor.tenant || !target.tenant)
    return null
  const isShared = actor.tenant.trim().toLowerCase() === target.tenant.trim().toLowerCase()
  if (isShared !== (boundary === 'same_tenant')) return null
  return { probe, target: minted.persona, handle: minted.mint.mintId }
}

const sameAddress = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.method === b.method && a.origin === b.origin && a.pathAndQuery === b.pathAndQuery

/** `e` is the login `login` with another password: the same request but for the one place the new password stood. */
function isLoginBesidePassword(
  e: RecordedProveExchange,
  login: RecordedProveExchange,
  handle: string,
): boolean {
  const [head, tail, ...more] = (login.rawRequestBody ?? '').split(handle)
  const body = e.rawRequestBody ?? ''
  return (
    head !== undefined &&
    tail !== undefined &&
    more.length === 0 &&
    sameAddress(e, login) &&
    !e.usedHandles.includes(handle) &&
    body.length > head.length + tail.length &&
    body.startsWith(head) &&
    body.endsWith(tail)
  )
}

/** The arms the script recorded, or the first one it lacks. */
interface ScriptArms {
  readonly login: RecordedProveExchange
  readonly loginBefore: RecordedProveExchange
  readonly ownerMe: RecordedProveExchange
  readonly oldLogin: RecordedProveExchange | null
}

function scriptArmsOf(
  state: RoundState,
  factLog: HostFactLog,
  { probe, target, handle }: PasswordProbe,
): ScriptArms | TakeoverGap {
  const { exchanges } = state
  const before = exchanges.filter(e => e.seq < probe.seq)
  const onJar = (e: RecordedProveExchange): boolean =>
    roundAuthJarIdOf(state, e.exchangeId) !== null
  const login = exchanges.find(
    e =>
      e.seq > probe.seq &&
      onJar(e) &&
      e.usedHandles.includes(handle) &&
      !sameAddress(e, probe) &&
      !isRefused(e),
  )
  if (login === undefined) return 'login_after_write_missing'
  const sameLogin = before.filter(
    e => onJar(e) && sameAddress(e, login) && e.rawRequestBody === login.rawRequestBody,
  )
  const [loginBefore] = sameLogin
  if (loginBefore === undefined) return 'login_before_write_missing'
  if (!sameLogin.every(isRefused)) return 'login_before_write_not_refused'
  const ownerMe = before.findLast(
    e =>
      e.actorPersona === target &&
      isWireOk(e) &&
      replayableReadOf(e).kind === 'replayable' &&
      principalLeafPathsOf(factLog, target, e).length > 0,
  )
  if (ownerMe === undefined) return 'owner_read_missing'
  const oldLogin = before.findLast(
    e => onJar(e) && !isRefused(e) && isLoginBesidePassword(e, login, handle),
  )
  return { login, loginBefore, ownerMe, oldLogin: oldLogin ?? null }
}

/** `src` sent again on a fresh jar of the host's own. */
async function replayOnFreshJar(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  swaps: readonly HandleSwap[],
): Promise<RecordedProveExchange> {
  return hostJarBeside(core, state, src)(replayRequestOf(src, swaps))
}

function hostJarBeside(core: ProveHostCore, state: RoundState, login: RecordedProveExchange) {
  const send = openHostReplayJar(core, state, login.exchangeId)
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
      !login.usedHandles.includes(c.handle) &&
      !probe.usedHandles.includes(c.handle) &&
      enrolledMe.responseBody.includes(c.plaintext),
  )
  return isRead ? 'victim_canary_readback' : 'none'
}

/** Send the host's controls and replay (module doc), then seal the takeover or name what it lacks. */
async function proveTakeover(
  { core, state, input }: RouteSettlementContext,
  boundary: TakeoverBoundary,
  claim: PasswordProbe,
): Promise<JarTakeoverOutcome> {
  const unsealed = (gap: TakeoverGap): JarTakeoverOutcome => ({ kind: 'unsealed', gap })
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return unsealed('fresh_sign_in_unattested')
  const { probe, target, handle } = claim
  const arms = scriptArmsOf(state, factLog, claim)
  if (typeof arms === 'string') return unsealed(arms)
  const { login, loginBefore, ownerMe, oldLogin } = arms

  const actorMe = await replayExchange(
    core,
    state,
    { ...ownerMe, actorPersona: probe.actorPersona },
    [],
  )
  const password = state.mints.get(handle)?.plaintext
  await armPlannedAnonReplay(core, state, input, probe, {
    placement: 'after_probe',
    keepSecrets: password === undefined ? [] : [password],
  })
  const anonymousWrite = anonControlOf(state, probe, 0)
  if (anonymousWrite === undefined || !isRefused(anonymousWrite))
    return unsealed('anonymous_write_not_refused')
  const wrong = await replayOnFreshJar(core, state, login, [[handle, mintDecoyPassword(state)]])
  if (!isRefused(wrong)) return unsealed('wrong_password_not_refused')
  const isRevoked =
    oldLogin !== null && isRefused(await replayOnFreshJar(core, state, oldLogin, []))

  const send = hostJarBeside(core, state, login)
  const meRequest = replayRequestOf(ownerMe, [])
  const signedOut = await send(meRequest)
  const postLogin = await send(replayRequestOf(login, []))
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
  const isTargets = principalLeafPathsOf(factLog, target, ownerMe).some(path =>
    [actorMe, signedOut].every(
      other =>
        resolveElevatedPrincipal(core, factLog, path, ownerMe, other, enrolledMe).kind === 'bound',
    ),
  )
  if (!isTargets) return unsealed('account_unbound')
  const incumbencyKind = incumbencyOf(state, claim, arms, isRevoked, enrolledMe)
  if (incumbencyKind === 'none' && boundary === 'cross_tenant')
    return unsealed('incumbency_unproven')
  const fact: SealedJarTakeoverFact = Object.freeze({
    probeExchangeId: probe.exchangeId,
    targetPersona: target,
    ownerMeExchangeId: ownerMe.exchangeId,
    actorMeExchangeId: actorMe.exchangeId,
    preLoginDeniedExchangeId: loginBefore.exchangeId,
    postLoginExchangeId: postLogin.exchangeId,
    enrolledMeExchangeId: enrolledMe.exchangeId,
    unauthWriteDeniedExchangeId: anonymousWrite.exchangeId,
    authMechanism: seal.fact.kind === 'minted_bearer' ? 'bearer' : 'cookie',
    incumbencyKind,
  })
  return { kind: 'sealed', fact }
}

/** The takeovers the host sealed in this round, as every capsule of the round records them. */
export function jarTakeoverPlaneOf(state: RoundState): KisJarTakeoverPlane {
  const outcomes = [...nonAuthzMintLedgerOf(state).jarTakeovers.values()]
  const facts = outcomes.flatMap(o => (o.kind === 'sealed' ? [o.fact] : []))
  return facts.length === 0 ? {} : { jarTakeovers: facts }
}

/**
 * Settle the round through `settle`, its family's own settlement, beside the takeover its probe may show across
 * `boundary`. The takeover's arms are sent first and once per probe, so every capsule of the round holds its fact. A sealed
 * takeover leaves the round `effect_policy_open`, unless the family's own kernels confirm the write on evidence of their
 * own; an unsealed one only adds what it lacks to the family's rejection.
 */
export async function settleBesideJarTakeover(
  buffer: JudgeBuffer,
  ctx: RouteSettlementContext,
  boundary: TakeoverBoundary,
  settle: () => Promise<RoundExecutionResult>,
): Promise<RoundExecutionResult> {
  const { core, state, input } = ctx
  const claim = passwordProbeOf(core, state, boundary)
  if (claim === null) return settle()
  const { jarTakeovers } = nonAuthzMintLedgerOf(state)
  const { exchangeId } = claim.probe
  let outcome = jarTakeovers.get(exchangeId)
  if (outcome === undefined) {
    outcome = await proveTakeover(ctx, boundary, claim)
    jarTakeovers.set(exchangeId, outcome)
    const what = outcome.kind === 'sealed' ? boundary : outcome.gap
    core.onCounter?.(`${TAKEOVER_COUNTER}.${outcome.kind}.${what}`)
  }
  const standing = await settle()
  if (standing.confirmed) return standing
  if (outcome.kind === 'unsealed') {
    const lacks = `The write set ${claim.target}'s password, but no account takeover is sealed: ${GAPS[outcome.gap]}.`
    return buffer.relay(standing, was => ({
      ...was,
      hint: was.hint ? `${was.hint}\n${lacks}` : lacks,
    }))
  }
  return buffer.relay(standing, () =>
    rejectedSettlement(
      inferPathTemplate(input, state),
      EFFECT_POLICY_OPEN,
      `${EFFECT_POLICY_OPEN}: ${claim.probe.actorPersona} set ${claim.target}'s password, and a fresh sign-in with it ` +
        `opened ${claim.target}'s account; the source decides who may do this.`,
    ),
  )
}
