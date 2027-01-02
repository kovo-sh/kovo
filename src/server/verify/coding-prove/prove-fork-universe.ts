/**
 * Live lab fork universes in a prove round (KOVO-NEXT-P5C, `layer: verify`): `kovo.fork(fn)` and the twin forks of
 * `kovo.prove({ twins })` ({@link runTwinForks}) over the run's `ProveHostCore.forkUniverse` (`LabRunner.forkPortFor`).
 * Each checkout is a fresh copy of the booted target on a DB fork of the frozen `S_0`, behind its own host loopback
 * forwarder. Selection and custody only: the untouched kernels still judge every round.
 *
 * Canonical-origin routing: inside a fork every script URL, recorded exchange, cookie jar, `Host` / `Origin` header
 * and allowed-origin check stays on the canonical `core.targetOrigin`; only the physical socket dial of each prepared
 * hop moves to the fork (`PreparedExchange.dial` -> `RuntimeHttpRequest.forkDial` -> the broker's `preserve_logical`
 * remap). The dial is captured when the hop is prepared, so a concurrent hop never borrows another arm's universe.
 *
 *   - A proof round's one probe fork (`prove-auto-fork.ts`): its first hop, or `kovo.fork(fn)`, checks it out. The round
 *     keeps it through its host settlement ({@link enterSettlementFork}: controls and readbacks reach the universe the
 *     probe changed) and disposes it when it ends ({@link releaseRoundFork}). An explore round's `kovo.fork`, which
 *     never settles, disposes its fork with the scope. A chain's ablation control and the terminal asked again after it
 *     (`prove-wire-chain.ts`) ride that same fork: both meet every id and code the target drew at random, so only the
 *     ablated value can tell their answers apart.
 *   - `kovo.prove({ twins })` (`prove-twin-race.ts`): each twin runs on its own fresh fork of `S_0`, one after the
 *     other; a twin run wholly inside one stamps the host-attested `freshStateId = fork:<forkId>` ({@link forkFreshStateOf}).
 *
 * Every plane of the round (`kovo.http`, `kovo.ws`, pages, cross-site pages, `user.loginAs`) takes the same dial.
 *
 * Fail closed: no fork universe, a failed checkout, a nested twins scope, a hop off the canonical target origin, or a
 * page of a target no fork can carry pages of ({@link openPageDialOf}) on a forked round is a catchable script error; a chain whose hops straddle universes refuses before the kernel.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  err,
  flatMapResult,
  isErr,
  mapResult,
  ok,
  type Result,
  unwrapOrThrow,
} from '../../core/fx/result.ts'
import { CANONICAL_LOGIN, type LoginUniverse } from '../../broker-session-isolation.ts'
import { forkServableOrigin, installedLabOf } from '../../core/ports/universe-dial.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import type {
  ForkHopSession,
  HopCustody,
  RuntimeForkDial,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import {
  autoForkPending,
  copyDialError,
  type CopyDialRefusal,
  forkMisuse,
  installProveFork,
  KOVO_FORK_USAGE,
  pinCanonicalRound,
  proveAutoForkDialOf,
  runInProveFork,
} from './prove-auto-fork.ts'
import {
  checkoutFailureText,
  checkoutFailureToken,
  checkoutFork,
  disposeExploreFork,
  FORK_COUNTER,
  hasServedFork,
  type ForkCheckout,
} from './prove-fork-checkout.ts'
import { enterForkSentinels, leaveForkSentinels } from './prove-fork-sentinel.ts'
import {
  activeDialOf,
  CANONICAL_DIAL,
  forkEntryOpen,
  forkHopDialOf,
  livePlaneOf,
  roundUniverseUseOf,
  secondOriginLive,
  type ForkScopedExchange,
  type ForkScopeRole,
  type HopDial,
  type RoundForkLedger,
  type TwinForkRole,
} from './prove-fork-round-ledger.ts'
import { countPrimitiveCall } from './prove-exchange-scope.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveDbSnapshotPort, ProveForkUniverse } from './prove-host-ports.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  CANONICAL_FORK_PLAN,
  On,
  plansFork,
  type RoundForkPlan,
} from './prove-round-universe-machine.ts'
import type { ProveTwinUniverse } from './prove-sealed-round-facts.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export { KOVO_FORK_USAGE } from './prove-auto-fork.ts'
export type { ForkScopedExchange, HopDial, TwinForkRole } from './prove-fork-round-ledger.ts'

/**
 * Where a prepared hop takes its dial from. `round`: the round's current ledger (a script hop, a settlement-time send).
 * `inherit`: the dial of the hop a host arm belongs to, so the arm never re-reads a ledger another call moved meanwhile.
 */
export type HopDialSource =
  | { readonly kind: 'round' }
  | { readonly kind: 'inherit'; readonly dial: HopDial }

export const ROUND_DIAL: HopDialSource = Object.freeze({ kind: 'round' })

/**
 * DJBLH W0-B: the custody an explore (round-0) hop rides, read only off its host-prepared dial. A canonical dial reaches
 * the shared seeded `S_0` state every later proof rides (`shared_recon_readonly`: local-lab state changes stay
 * host-classified non-destructive); a fork dial reaches only a disposable universe cloned from the frozen zero-client
 * `S_0` template (`isolated_fork_explore`: destructive writes admitted, a written fork is disposed with its round).
 */
export type ExploreCustody =
  | { readonly kind: 'shared_recon_readonly' }
  | { readonly kind: 'isolated_fork_explore'; readonly forkId: string }

const SHARED_RECON_READONLY: ExploreCustody = Object.freeze({ kind: 'shared_recon_readonly' })

function exploreCustodyOf(dial: HopDial): ExploreCustody {
  switch (dial.kind) {
    case 'canonical':
      return SHARED_RECON_READONLY
    case 'fork':
      return { kind: 'isolated_fork_explore', forkId: dial.fork.forkId }
    default:
      return assertNever(dial, 'HopDial')
  }
}

/**
 * The host-stamped `HopCustody` of one prepared hop: every proof-round hop is `isolated_prove`; an explore hop's custody
 * is its dial's {@link ExploreCustody} (each fork-dialed explore hop bumps `coding_prove.fork.isolated_explore_hop`).
 */
export function hopCustodyOf(
  core: Pick<ProveHostCore, 'onCounter'>,
  explore: boolean,
  dial: HopDial,
): HopCustody {
  if (!explore) return 'isolated_prove'
  const custody = exploreCustodyOf(dial)
  switch (custody.kind) {
    case 'shared_recon_readonly':
      return 'shared_explore'
    case 'isolated_fork_explore':
      core.onCounter?.(`${FORK_COUNTER}.isolated_explore_hop`)
      return 'isolated_fork_explore'
    default:
      return assertNever(custody, 'ExploreCustody')
  }
}

/**
 * DJBLH S1: the custody ONE explore round rides, fixed when it opens from the run's fork universe. On a forkable lab
 * (`core.forkUniverse.kind === 'bound'`) every canonical-origin `kovo.http` hop dials ONE disposable `S_0` fork
 * (`isolated_fork_explore`): every seeded persona sends and destructive writes are admitted (`exploreSendableAll`).
 * An unforkable target keeps `shared_recon_readonly`: recon personas only, destructive writes refused. The union makes
 * `exploreSendableAll === true` iff the custody is `isolated_fork_explore` a compile-time fact.
 */
export type ExploreRoundCustody =
  | { readonly custody: 'shared_recon_readonly'; readonly exploreSendableAll: false }
  | { readonly custody: 'isolated_fork_explore'; readonly exploreSendableAll: true }

/** The auto-fork plan a round (explore or proof) opens with: fork on the first hop wherever a fork universe is bound. */
export function autoForkPlanOf(core: Pick<ProveHostCore, 'forkUniverse'>): RoundForkPlan {
  switch (core.forkUniverse.kind) {
    case 'bound':
      return { kind: 'fork_on_first_hop' }
    case 'no_lab':
    case 'unavailable':
      return CANONICAL_FORK_PLAN
    default:
      return assertNever(core.forkUniverse, 'ProveForkUniversePort')
  }
}

/** The {@link ExploreRoundCustody} of a round's fork plan (a released fork keeps its isolated custody). */
export function exploreRoundCustodyOf(plan: RoundForkPlan): ExploreRoundCustody {
  switch (plan.kind) {
    case 'shared_recon_readonly':
      return { custody: 'shared_recon_readonly', exploreSendableAll: false }
    case 'fork_on_first_hop':
    case 'fork_checkout':
    case 'fork_released':
      return { custody: 'isolated_fork_explore', exploreSendableAll: true }
    default:
      return assertNever(plan, 'RoundForkPlan')
  }
}

/** The custody of every explore round this run opens: the lab's own forkability, before any round exists. */
export const runExploreCustodyOf = (
  core: Pick<ProveHostCore, 'forkUniverse'>,
): ExploreRoundCustody => exploreRoundCustodyOf(autoForkPlanOf(core))

const PAGE_LEFT_BEHIND =
  'fork_scope_unsupported — the round left the copy of the target this page lives in: open a new page'

/** A dial, or what it is refused with, as a proof script's own call gets it: the refusal is thrown into the script. */
const forScript = <T>(result: Result<T, CopyDialRefusal>): T => unwrapOrThrow(result, copyDialError)

/**
 * The dial a hop to `origin` prepared now rides, off the round ledger: a live hop of a round that already used its fork
 * scope fails closed, and so does a hop inside a fork to an origin its forwarder does not serve, unless a race replay
 * reaches its second origin live (`SecondOriginHops`). A canonical dial marks
 * the round's use `live` in the same tick, so no fork entry slips in between the capture and the recorded response.
 */
export const roundHopDialOf = (state: Pick<RoundState, 'fork'>, origin: string): HopDial =>
  forScript(ledgerDialOf(state, origin))

/** What the ledger alone refuses a dial for: every other refusal comes of starting a copy. */
type LedgerDialRefusal = Extract<
  CopyDialRefusal,
  { readonly kind: 'copy_left' | 'other_address' }
>

/** {@link roundHopDialOf} for a send of the host's own, which decides itself what a refusal means. */
export function ledgerDialOf(
  state: Pick<RoundState, 'fork'>,
  origin: string,
): Result<HopDial, LedgerDialRefusal> {
  const active = activeDialOf(state.fork)
  if (active.kind === 'canonical' && roundUniverseUseOf(state.fork) === 'fork')
    return err({ kind: 'copy_left' })
  if (
    active.kind === 'fork' &&
    origin !== active.fork.canonicalOrigin &&
    secondOriginLive(state.fork)
  )
    return ok(CANONICAL_DIAL)
  return mapResult(servedDialOf(active, origin), dial => {
    if (dial.kind === 'canonical') state.fork.send(On.DialedLive())
    return dial
  })
}

/** `dial` for a hop to `origin`: a fork serves only its canonical origin (any other would be the wrong universe). */
function servedDialOf(dial: HopDial, origin: string): Result<HopDial, LedgerDialRefusal> {
  if (dial.kind === 'canonical' || origin === dial.fork.canonicalOrigin) return ok(dial)
  // An explore round's auto-fork serves only the canonical origin: another allowed origin keeps shared recon custody
  // (its persona re-check is the dispatcher's `canonical_only` plane).
  if (dial.role === 'explore') return ok(CANONICAL_DIAL)
  return err({ kind: 'other_address' })
}

/** The dial of a hop to `origin` under its {@link HopDialSource}. */
export async function hopDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  origin: string,
  source: HopDialSource,
): Promise<HopDial> {
  const dial = forScript(await sourcedDialOf(core, state, origin, source))
  if (dial.kind === 'fork' && state.fork.universe.kind === 'fork_settling')
    core.onCounter?.(`${FORK_COUNTER}.settlement_hop_dialed`)
  return dial
}

type ExploreForkCore = Pick<
  ProveHostCore,
  | 'forkUniverse'
  | 'onCounter'
  | 'targetOrigin'
  | 'allowedOrigins'
  | 'forkRoleWitnesses'
  | 'statementJournal'
  | 'oobCustody'
>
type ExploreForkRound = Pick<
  RoundState,
  | 'fork'
  | 'signal'
  | 'clock'
  | 'hostClock'
  | 'explore'
  | 'caller'
  | 'mints'
  | 'oobMints'
  | 'booleanPairs'
  | 'booleanOperands'
  | 'round'
  | 'exchanges'
  | 'earlierRounds'
>

async function sourcedDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  origin: string,
  source: HopDialSource,
): Promise<Result<HopDial, CopyDialRefusal>> {
  switch (source.kind) {
    case 'round':
      if (state.explore) return exploreHopDialOf(core, state, origin)
      return flatMapResult(
        await proveAutoForkDialOf(core, state, origin),
        (own): Result<HopDial, CopyDialRefusal> =>
          own === null ? ledgerDialOf(state, origin) : ok(own),
      )
    case 'inherit':
      // An arm of a live second-origin hop never follows it onto the live target of a forked round.
      if (
        source.dial.kind === 'canonical' &&
        origin === new URL(core.targetOrigin).origin &&
        state.fork.raceTwins.kind === 'replaying' &&
        roundUniverseUseOf(state.fork) === 'fork'
      )
        return err({ kind: 'copy_left' })
      return servedDialOf(source.dial, origin)
    default:
      return assertNever(source, 'HopDialSource')
  }
}

/**
 * Whether the round's fork can carry a whole page: a page may read every origin the run approved, while a fork's
 * forwarder serves the target's one, on a loopback host or under the name of its installed lab.
 */
function forkCarriesPages({
  targetOrigin,
  allowedOrigins,
  forkUniverse,
}: ExploreForkCore): boolean {
  const { origin } = new URL(targetOrigin)
  const servable =
    'copies' in forkUniverse ? installedLabOf(origin) !== null : forkServableOrigin(origin)
  return servable && [...allowedOrigins].every(o => o === origin)
}

/**
 * The dial one page about to open lives on until it closes: the round's, exactly as a hop to the target takes it (the
 * round's first page checks its fork out). A target whose pages no fork carries keeps them on the live target.
 */
export async function openPageDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
): Promise<Result<HopDial, CopyDialRefusal>> {
  const { origin } = new URL(core.targetOrigin)
  const live = forkCarriesPages(core) ? ok(undefined) : claimLiveTarget(state, 'a browser page')
  if (isErr(live)) return live
  return mapResult(await sourcedDialOf(core, state, origin, ROUND_DIAL), dial => {
    if (dial.kind === 'fork') core.onCounter?.(`${FORK_COUNTER}.browser_auto_forked`)
    return dial
  })
}

/** {@link openPageDialOf} for a page a proof script opens. */
export const scriptPageDialOf = async (
  ...args: Parameters<typeof openPageDialOf>
): Promise<HopDial> => forScript(await openPageDialOf(...args))

/**
 * The dial of one hop to `origin` of a page living on `page`. The page never changes universe, so its hop refuses once
 * the round is no longer in that one (a twin's page outliving its fork, a mint only the live target witnesses).
 */
export async function pageHopDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  page: HopDial,
  origin: string,
): Promise<HopDial> {
  // A passive asset host (never an approved origin) holds none of the target's state: no fork has a copy of it.
  if (page.kind === 'fork' && !core.allowedOrigins.has(origin)) return CANONICAL_DIAL
  const now = forScript(await sourcedDialOf(core, state, origin, ROUND_DIAL))
  if (hopUniverseKeyOf(now) === hopUniverseKeyOf(page)) return page
  throw forkMisuse('a browser page', PAGE_LEFT_BEHIND, KOVO_FORK_USAGE, 'fork_scope_unsupported')
}

/**
 * The dial of an explore hop to `origin` (DJBLH S1): on a `fork_on_first_hop` round, the first canonical-origin hop
 * outside a `kovo.fork` scope checks out the round's ONE explore fork (memoized) and makes it the round's active dial,
 * then every hop resolves through {@link roundHopDialOf}. A failed checkout makes the round unforkable: it turns
 * `shared_recon_readonly` (the dispatcher re-checks the hop's persona on the narrower `canonical_only` recon lane, so a
 * reserved persona still fails closed as `persona_reserved_for_prove`). A hop after the round released its fork is
 * refused (`copy_given_back`).
 */
async function exploreHopDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  origin: string,
): Promise<Result<HopDial, CopyDialRefusal>> {
  const ledger = state.fork
  const canonical = new URL(core.targetOrigin).origin
  const { plan } = ledger.universe
  const unforked = roundUniverseUseOf(ledger) !== 'fork' || plan.kind === 'fork_released'
  const pending = activeDialOf(ledger).kind === 'canonical' && unforked && !forkEntryOpen(ledger)
  if (!pending || origin !== canonical) return ledgerDialOf(state, origin)
  switch (plan.kind) {
    case 'shared_recon_readonly':
      return ledgerDialOf(state, origin)
    case 'fork_released':
      return err({ kind: 'copy_given_back', round: 'explore' })
    case 'fork_on_first_hop':
    case 'fork_checkout':
      break
    default:
      return assertNever(plan, 'RoundForkPlan')
  }
  const checkout = plan.kind === 'fork_checkout' ? plan.checkout : checkoutFork(core, state)
  if (plan.kind !== 'fork_checkout') ledger.send(On.CheckoutStarted({ checkout }))
  const out = await checkout
  const { universe } = ledger
  if (universe.plan.kind === 'fork_released')
    return err({ kind: 'copy_given_back', round: 'explore' })
  if (out.kind !== 'forked') {
    // A bound port whose lab cannot fork (no lab DB, a remote scope): the round is unforkable, so it rides
    // `shared_recon_readonly` from here on (recon personas only, destructive writes refused by the judge).
    core.onCounter?.(`${FORK_COUNTER}.explore_unavailable`)
    core.onCounter?.(`${FORK_COUNTER}.explore_unavailable.${checkoutFailureToken(out.failure)}`)
    if (universe.plan.kind === 'fork_checkout') {
      // Concurrent first hops share one checkout: the hop that turns the round names the (redacted) cause once.
      ledger.send(On.Pinned({ plan: CANONICAL_FORK_PLAN }))
      console.warn(`[coding-prove] explore fork unavailable: ${checkoutFailureText(out.failure)}`)
    }
    return ledgerDialOf(state, origin)
  }
  // The first hop to resolve the checkout installs the dial (a concurrent `kovo.fork` entry keeps its own scope).
  if (universe.kind === 'uncommitted' || universe.kind === 'live') {
    core.onCounter?.(`${FORK_COUNTER}.explore_checked_out`)
    enterForkSentinels(ledger.sentinels, out.fork, core.onCounter)
    const dial = forkHopDialOf('explore', out.fork, core.targetOrigin, out.s0Epoch)
    ledger.send(On.ExploreForkInstalled({ dial, peers: out.fork.oobPeers }))
  }
  return ledgerDialOf(state, origin)
}

/**
 * Release a round's one fork once the round fully drained (settlement and cleanups included): the plan turns
 * `fork_released` first (a straggling hop then fails closed), then the fork is disposed, also one whose checkout the
 * round's end overtook. A proof round never waits for its fork's removal: the teardown it starts here
 * ended the fork's ingress and host reads already, and the run's own teardown awaits the rest. A round that never checked one out releases nothing, and a teardown failure is
 * counted and warned, never voiding the settled verdict (`disposeExploreFork`).
 */
export async function releaseRoundFork(
  state: Pick<RoundState, 'fork'>,
  core: Pick<ProveHostCore, 'onCounter'>,
): Promise<void> {
  const { universe } = state.fork
  const { plan } = universe
  state.fork.send(On.RoundOver())
  const onProveFork = universe.kind === 'prove_auto_fork' || universe.kind === 'fork_settling'
  if (onProveFork) universe.roles.close()
  if (!plansFork(plan)) return
  if (state.fork.sentinels.universe.kind === 'fork') leaveForkSentinels(state.fork.sentinels)
  if (plan.kind !== 'fork_checkout') return
  // A checkout that threw broke a contract: it failed every hop that awaited it, and its fork is disposed already.
  const [settled] = await Promise.allSettled([plan.checkout])
  if (settled.status === 'rejected' || settled.value.kind !== 'forked') return
  const out = settled.value
  const disposed = disposeExploreFork(out.fork, core.onCounter)
  if (!onProveFork) return disposed
  core.onCounter?.(`${FORK_COUNTER}.retired_async`)
}

/** The universe a dial reaches (`canonical` / `fork:<forkId>`): host per-universe memo keys (CSRF warm-up). */
export const hopUniverseKeyOf = (dial: HopDial): string =>
  dial.kind === 'fork' ? `fork:${dial.fork.forkId}` : 'canonical'

/** The transport request field of a hop's dial (`{}`: the canonical dial). */
export const forkDialWireOf = (dial: HopDial): { readonly forkDial?: RuntimeForkDial } =>
  dial.kind === 'fork' ? { forkDial: dial.fork } : {}

/** The copy of the target a page or sign-in on `dial` reaches. */
export const hopLoginUniverseOf = (dial: HopDial): LoginUniverse =>
  dial.kind === 'fork' ? { kind: 'fork', dial: dial.fork } : CANONICAL_LOGIN

/** The fork scope of one exchange whose prepared hop dialed `dial` (none: the live target). */
export function forkScopesOf(
  exchangeId: string,
  dial: HopDial,
  session: ForkHopSession,
): readonly ForkScopedExchange[] {
  if (dial.kind === 'canonical') return []
  const { forkId, s0Epoch } = dial.fork
  return [{ exchangeId, forkId, s0Epoch, role: dial.role, session }]
}

/** Scope one recorded exchange to the fork its prepared hop dialed, with the session the broker says it rode there. */
export function recordForkScope(
  state: Pick<RoundState, 'fork'>,
  exchangeId: string,
  { dial }: { readonly dial: HopDial },
  session: ForkHopSession,
): void {
  state.fork.scopes.push(...forkScopesOf(exchangeId, dial, session))
}

/** Whether the round's auto-fork is dialed, or its checkout is still in flight (a failed one frees the round). */
const exploreForkHeld = (ledger: RoundForkLedger): boolean =>
  activeDialOf(ledger).kind === 'fork' || ledger.universe.plan.kind === 'fork_checkout'

/**
 * Pin the round to the live target for a plane its fork cannot carry (a page of a target {@link openPageDialOf} keeps
 * live, a persona login only the live target serves). Used first, it pins the round in the same tick, so a later
 * `kovo.http` hop reaches the state the page produced (an explore round's under shared recon custody). A twins scope
 * already running on the live target serves it as is. In a round that entered a fork, or whose auto-fork is active or
 * being checked out, it refuses: the round would observe two universes. A proof round the host forked notes the refusal,
 * and its runner replays it once on the live target (`prove-auto-fork.ts`).
 */
function claimLiveTarget(
  state: Pick<RoundState, 'fork'>,
  entry: string,
): Result<void, CopyDialRefusal> {
  const plane = livePlaneOf(state.fork)
  switch (plane) {
    case 'on_live':
      return ok(undefined)
    case 'pins_round':
      return ok(pinCanonicalRound(state.fork))
    case 'round_forked':
      state.fork.send(On.LiveRefused())
      return err({ kind: 'round_on_copy', entry })
    case 'scope_forked':
      return err({ kind: 'scope_on_copy', entry })
    default:
      return assertNever(plane, 'LivePlane')
  }
}

/** {@link claimLiveTarget} for a script's own call. */
export const assertCanonicalUniverse = (state: Pick<RoundState, 'fork'>, entry: string): void =>
  forScript(claimLiveTarget(state, entry))

/**
 * Run `body` on one checked-out fork as `role`, disposed with the scope. A failed teardown never replaces what the probe
 * scope answered ({@link disposeExploreFork}); a twin's surfaces, so no later twin runs beside a fork still up.
 */
async function onFork<T>(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<RoundState, 'fork' | 'signal' | 'clock' | 'explore' | 'round' | 'mints' | 'oobMints'>,
  entry: string,
  usage: string,
  role: ForkScopeRole,
  body: (fork: ProveForkUniverse) => Promise<T>,
  checkedOut: ForkCheckout | null,
): Promise<T> {
  const checkout = checkedOut ?? (await checkoutFork(core, state))
  if (checkout.kind !== 'forked') {
    core.onCounter?.(`${FORK_COUNTER}.unavailable`)
    const why = checkoutFailureText(checkout.failure)
    throw forkMisuse(entry, `fork_unavailable — ${why}`, usage, 'fork_unavailable')
  }
  const { fork, s0Epoch } = checkout
  core.onCounter?.(`${FORK_COUNTER}.checked_out`)
  const dial = forkHopDialOf(role, fork, core.targetOrigin, s0Epoch)
  try {
    enterForkSentinels(state.fork.sentinels, fork, core.onCounter)
    state.fork.send(On.ScopeDialed({ dial, peers: fork.oobPeers }))
    return await body(fork)
  } finally {
    state.fork.send(On.ScopeForkEnded())
    leaveForkSentinels(state.fork.sentinels)
    await (role === 'probe' ? disposeExploreFork(fork, core.onCounter) : fork.dispose())
  }
}

/**
 * The script phase is over and the host settles: every host control and readback keeps reaching the fork the probe ran
 * in. A round without one keeps its dial (a twin round's later hops still refuse), and no hop of a forked round ever
 * dials the live target.
 */
export function enterSettlementFork(state: Pick<RoundState, 'fork'>): void {
  state.fork.send(On.SettlementStarted())
}

/**
 * Enter the round's one twins scope, or an explore round's `kovo.fork`: a nested, concurrent or second entry fails closed as `fork_nested`, an entry after
 * the round already dialed the live target or its auto-fork (the response may still be in flight) as
 * `fork_scope_unsupported` (wrap the round's whole script instead).
 */
async function withForkEntry<T>(
  state: Pick<RoundState, 'fork' | 'exchanges' | 'explore'>,
  entry: string,
  usage: string,
  body: () => Promise<T>,
): Promise<T> {
  const used = roundUniverseUseOf(state.fork)
  if (forkEntryOpen(state.fork) || (used === 'fork' && !exploreForkHeld(state.fork)))
    throw forkMisuse(entry, 'fork_nested — the round already entered its one fork scope', usage)
  const { universe } = state.fork
  const forking = !state.explore && autoForkPending(state.fork)
  if (universe.kind !== 'uncommitted' || forking || state.exchanges.length > 0) {
    const problem =
      'fork_scope_unsupported — enter the fork before the round sends its first request'
    throw forkMisuse(entry, problem, usage, 'fork_scope_unsupported')
  }
  state.fork.send(On.ScopeOpened())
  try {
    return await body()
  } finally {
    state.fork.send(On.ScopeClosed())
  }
}

/** `kovo.fork(fn)`: run `fn` on a probe fork (a proof round's own one, {@link runInProveFork}); resolves to its result. */
export function runInFork(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin' | 'forkRoleWitnesses'>,
  state: Pick<
    RoundState,
    | 'fork'
    | 'signal'
    | 'clock'
    | 'hostClock'
    | 'exchanges'
    | 'explore'
    | 'round'
    | 'mints'
    | 'oobMints'
  >,
  rawFn: unknown,
  call: (fn: (...a: unknown[]) => unknown) => Promise<unknown>,
): Promise<unknown> {
  if (typeof rawFn !== 'function')
    throw forkMisuse('kovo.fork', 'expected a callback', KOVO_FORK_USAGE)
  const fn = rawFn as (...a: unknown[]) => unknown
  countPrimitiveCall(core, 'fork')
  if (!state.explore) return runInProveFork(core, state, () => call(fn))
  return withForkEntry(state, 'kovo.fork', KOVO_FORK_USAGE, () =>
    onFork(core, state, 'kovo.fork', KOVO_FORK_USAGE, 'probe', () => call(fn), null),
  )
}

/** The live target as a twin universe: only a target attested as never forkable has one. */
export const liveTwinUniverse = (witness: PermanentlyUnforkableWitness): ProveTwinUniverse => ({
  kind: 'live_fresh_state',
  forkUnavailable: witness.standingReason,
  attestation: 'permanently_unforkable',
})

/** Live twins share one database with every other client: no read of it shows one twin's own setup. */
export const NO_TWIN_DB: ProveDbSnapshotPort = Object.freeze({
  kind: 'unavailable',
  reason: 'twins_on_live_target',
})

/**
 * `kovo.prove({ twins })` custody: the round's one fork scope runs `twin(i, universe)` for each role in order (`roleAt(i)`
 * is asked once twin `i - 1` ended, so a finished twin may decide the ones after it; `null`: no further twin), each on
 * its own fresh fork of `S_0` (with the snapshot port over that fork's own databases) checked out after the previous twin's fork was disposed (never interleaved). When the
 * target is attested as never forkable (the FIRST checkout is `unforkable` and the lab never served one), every twin runs in order on the live target
 * instead (`live_fresh_state`): the caller then owes the proof that each twin's setup minted state no other twin shares.
 * A `failed` checkout proves nothing about the lab ({@link ForkCheckout}), so it, and any later checkout
 * failure (twins straddling universes), fails closed as `fork_unavailable`: a forkable run never writes live here.
 */
export function runTwinForks<T>(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<
    RoundState,
    'fork' | 'signal' | 'clock' | 'exchanges' | 'explore' | 'round' | 'mints' | 'oobMints'
  >,
  usage: string,
  roleAt: (i: number) => TwinForkRole | null,
  twin: (i: number, universe: ProveTwinUniverse, db: ProveDbSnapshotPort) => Promise<T>,
): Promise<T[]> {
  return withForkEntry(state, 'kovo.probe', usage, async () => {
    const out: T[] = []
    const first = await checkoutFork(core, state)
    if (first.kind === 'unforkable' && !hasServedFork(core)) {
      core.onCounter?.(`${FORK_COUNTER}.twins_live_fresh_state`)
      state.fork.send(On.TwinsOnLive())
      const live = liveTwinUniverse(first.witness)
      while (roleAt(out.length) !== null) out.push(await twin(out.length, live, NO_TWIN_DB))
      return out
    }
    for (let role = roleAt(0); role !== null; role = roleAt(out.length)) {
      const i = out.length
      const fork = ({ forkId, dbSnapshots }: ProveForkUniverse) =>
        twin(i, { kind: 'fork', forkId }, dbSnapshots)
      const checkedOut = i === 0 ? first : null
      out.push(await onFork(core, state, 'kovo.probe', usage, role, fork, checkedOut))
    }
    return out
  })
}

/** A twin run's fork identity: wholly on the canonical (or one probe) universe, one twin fork, or split. */
export type ForkFreshState =
  | { readonly kind: 'unforked' }
  | { readonly kind: 'forked'; readonly freshStateId: string }
  | { readonly kind: 'split' }

/**
 * The host-attested fork identity of one twin run (its fresh-state setup + arms): every exchange on ONE twin fork
 * -> `fork:<forkId>`; none on a twin fork -> `unforked` (the run keeps its minted / served identity); anything else
 * (a run straddling universes or twins) -> `split`, which binds no fresh state (fail closed).
 */
export function forkFreshStateOf(
  scopes: readonly ForkScopedExchange[],
  run: readonly { readonly exchangeId: string }[],
): ForkFreshState {
  const isRace = (s: ForkScopedExchange | undefined) =>
    s?.role === 'race_parallel' || s?.role === 'race_serial' || s?.role === 'twin_sibling'
  const scoped = run.map(ex => scopes.find(s => s.exchangeId === ex.exchangeId))
  if (!scoped.some(isRace)) {
    const [first] = scoped
    const oneUniverse = scoped.every(s => s?.forkId === first?.forkId)
    return oneUniverse ? { kind: 'unforked' } : { kind: 'split' }
  }
  const [first] = scoped
  if (first === undefined || scoped.some(s => s?.forkId !== first.forkId || s.role !== first.role))
    return { kind: 'split' }
  return { kind: 'forked', freshStateId: `fork:${first.forkId}` }
}

/**
 * Host refusal of a chain's universe scope (`null`: in scope): every hop and ablation decoy on the canonical dial, or
 * every one of them on ONE probe fork.
 */
export function chainForkScopeRefusalOf(
  scopes: readonly ForkScopedExchange[],
  hopIds: readonly string[],
  decoyIds: readonly string[],
): string | null {
  const scoped = [...hopIds, ...decoyIds].map(id => scopes.find(s => s.exchangeId === id))
  const [first] = scoped
  const oneUniverse = scoped.every(
    s => s?.forkId === first?.forkId && (s === undefined || s.role === 'probe'),
  )
  return oneUniverse
    ? null
    : 'the chain hops and their ablation decoys did not all run on the live target or on one probe fork'
}
