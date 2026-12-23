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
 *   - `kovo.fork(fn)`: runs `fn` on one probe fork. A proof round keeps that fork through its host settlement
 *     ({@link enterSettlementFork}: controls and readbacks reach the universe the probe changed) and disposes it when the
 *     round ends ({@link releaseRoundFork}); an explore round, which never settles, disposes it with the scope. Before a chain value consumer hop inside it, the
 *     decoy-first ablation control runs on its OWN sibling fork of `S_0` that first replays every earlier probe-fork hop
 *     verbatim ({@link sendForkIsolatedDecoy}): the decoy sees the probe's state minus the chain value and never
 *     mutates the probe's universe. A replay answering another status than its original refuses the ablation
 *     (`fork_replay_diverged`), so a sibling that never reached the probe's state cannot pass a state-gated,
 *     value-blind endpoint off as value-causal.
 *   - `kovo.prove({ twins })` (`prove-twin-race.ts`): each twin runs on its own fresh fork of `S_0`, one after the
 *     other; a twin run wholly inside one stamps the host-attested `freshStateId = fork:<forkId>` ({@link forkFreshStateOf}).
 *
 * Fail closed: no fork universe, a failed checkout, a nested fork, a hop off the canonical target origin, or a plane
 * the dial does not reroute (`kovo.ws`, `kovo.browser`, `user.loginAs`) inside a fork or an active explore auto-fork is a
 * catchable script error; a chain whose hops straddle universes refuses before the kernel.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { assertInvariant, InvariantViolationError } from '../../core/fx/assert-invariant.ts'
import type { HopCustody, RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { redact } from '../../redact.ts'
import { maskDsnUserinfo, maskSqlLiterals } from '../../runtime/lab/log-sanitizer.ts'
import { ChainAblationNotSent } from './prove-chain-ablation.ts'
import {
  enterForkSentinels,
  leaveForkSentinels,
  mirrorForkSentinels,
  newForkSentinelLedger,
} from './prove-fork-sentinel.ts'
import type { ForkSentinelLedger } from './prove-fork-sentinel.ts'
import { disposeExploreFork, forkErrorText } from './prove-explore-fork-warm.ts'
import { countPrimitiveCall } from './prove-exchange-scope.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { PreparedExchange, SentExchange } from './prove-host-dispatch.ts'
import type { ProveForkUniverse } from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveTwinUniverse } from './prove-sealed-round-facts.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** Live counter prefix (`.checked_out` / `.unavailable` / `.sibling_checked_out` / `.replay_diverged`). */
const FORK_COUNTER = 'coding_prove.fork'

export const KOVO_FORK_USAGE =
  'await kovo.fork(async () => { ... }) -> the callback result (its hops run on a fresh fork of the booted target)'

/** The fork role one `kovo.prove({ twins })` twin rides: a race burst / serial twin, or a prerequisite sibling. */
export type TwinForkRole = 'race_parallel' | 'race_serial' | 'twin_sibling'

/**
 * What a fork-dialed exchange was: an auto-forked explore round hop, a probe-fork hop, a `kovo.prove({ twins })` twin
 * hop, or a chain ablation decoy on its sibling.
 */
export type ForkScopeRole = 'explore' | 'probe' | TwinForkRole | 'ablation'

/** Where one prepared hop's socket dials: the live target, or one host-checked-out fork universe. */
export type HopDial =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'fork'; readonly role: ForkScopeRole; readonly fork: RuntimeForkDial }

const CANONICAL_DIAL: HopDial = Object.freeze({ kind: 'canonical' })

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

/**
 * The explore round's fork lifecycle (`RoundForkLedger.explore`). `shared_recon_readonly`: no fork universe (and every
 * proof round, which never reads it). `fork_on_first_hop`: the round's first canonical-origin `kovo.http` hop checks
 * one fork out, or takes its worker's idle one (memoized, so concurrent hops share it; `null` until then; a failed checkout turns the round
 * `shared_recon_readonly`); `fork_released`: the round drained and
 * gave its fork up, so a straggling hop fails closed instead of reaching the shared target as a reserved persona.
 */
export type ExploreForkState =
  | { readonly kind: 'shared_recon_readonly' }
  | { readonly kind: 'fork_on_first_hop'; readonly checkout: Promise<ForkCheckout> | null }
  | { readonly kind: 'fork_released' }

const SHARED_EXPLORE_FORK: ExploreForkState = Object.freeze({ kind: 'shared_recon_readonly' })

/** The explore fork state a round opens with: a fork-on-first-hop explore round only on a bound fork universe. */
export function exploreForkStateOf(
  core: Pick<ProveHostCore, 'forkUniverse'>,
  explore: boolean,
): ExploreForkState {
  if (!explore) return SHARED_EXPLORE_FORK
  switch (core.forkUniverse.kind) {
    case 'bound':
      return { kind: 'fork_on_first_hop', checkout: null }
    case 'unavailable':
      return SHARED_EXPLORE_FORK
    default:
      return assertNever(core.forkUniverse, 'ProveForkUniversePort')
  }
}

/** The {@link ExploreRoundCustody} of a round's explore fork state (a released fork keeps its isolated custody). */
export function exploreRoundCustodyOf(fork: Pick<RoundForkLedger, 'explore'>): ExploreRoundCustody {
  switch (fork.explore.kind) {
    case 'shared_recon_readonly':
      return { custody: 'shared_recon_readonly', exploreSendableAll: false }
    case 'fork_on_first_hop':
    case 'fork_released':
      return { custody: 'isolated_fork_explore', exploreSendableAll: true }
    default:
      return assertNever(fork.explore, 'ExploreForkState')
  }
}

/** One recorded round exchange that dialed a fork. */
export interface ForkScopedExchange {
  readonly exchangeId: string
  readonly forkId: string
  readonly role: ForkScopeRole
}

/** One answered probe-fork hop: the verbatim prepared request a sibling replays and the status it must reproduce. */
interface ForkProbeSend {
  readonly hop: PreparedExchange
  readonly status: number
}

/**
 * The one universe a round's wire is committed to, never reset. `none`: no hop dialed yet; `live`: a hop captured the
 * live dial (its response may still be in flight), so a later fork entry refuses; `fork`: the round entered its one fork
 * scope or installed its explore auto-fork (kept after {@link releaseExploreFork}), so a second entry and every live hop
 * to the canonical origin refuse.
 */
type RoundUniverseUse = 'none' | 'live' | 'fork'

/**
 * A proof round's `kovo.fork` probe fork across the round's phases. `none`: no scope entered, or one that disposes its
 * fork itself (a twin, an explore round). `held`: the script's scope closed, so no script hop dials the fork any more,
 * but the host settlement still owes its controls and readbacks there. `settling`: the settlement's hops dial it.
 * `released`: disposed with the round.
 */
export type RoundForkPhase =
  | { readonly kind: 'none' }
  | { readonly kind: 'held'; readonly fork: ProveForkUniverse; readonly dial: HopDial }
  | { readonly kind: 'settling'; readonly fork: ProveForkUniverse }
  | { readonly kind: 'released' }

/**
 * The round's fork ledger (`RoundState.fork`): where new hops dial, and which recorded exchanges dialed a fork. A round
 * that enters a fork runs its WHOLE wire on forks: the entry must precede the round's first exchange, and once used, no
 * hop of the round (a later script hop, a host settlement replay or cleanup) dials the live target again, so no host
 * arm ever pairs a fork exchange with a live one (or replays it against a universe that never held its state).
 */
export interface RoundForkLedger {
  /** `true` from a `kovo.fork` / twins entry until its callback settled (refuses a nested entry). */
  entered: boolean
  /** The round's probe fork from its script scope to the round's end ({@link RoundForkPhase}). */
  phase: RoundForkPhase
  /** The universe the round is committed to ({@link RoundUniverseUse}). */
  used: RoundUniverseUse
  active: HopDial
  readonly scopes: ForkScopedExchange[]
  /** The active probe fork's answered hops in record order (cleared when the script's fork scope closes). */
  readonly probeSends: ForkProbeSend[]
  /** An explore round's auto-fork lifecycle ({@link ExploreForkState}); `shared_recon_readonly` in a proof round. */
  explore: ExploreForkState
  /** The round's planted FS sentinels and the universe their drop listings read (`prove-fork-sentinel.ts`). */
  readonly sentinels: ForkSentinelLedger
}

/** A fresh round fork ledger on the canonical dial, opening with `explore` ({@link exploreForkStateOf}). */
export const newRoundForkLedger = (explore: ExploreForkState): RoundForkLedger => ({
  entered: false,
  phase: { kind: 'none' },
  used: 'none',
  active: CANONICAL_DIAL,
  scopes: [],
  probeSends: [],
  explore,
  sentinels: newForkSentinelLedger(),
})

/** A ledger for a round state no fork universe backs (`newRoundExecLedgers`): shared recon custody. */
export const newSharedRoundForkLedger = (): RoundForkLedger =>
  newRoundForkLedger(SHARED_EXPLORE_FORK)

const FORKED_ROUND_LIVE_HOP =
  'fork_scope_unsupported — this round ran on a fork universe: no later hop may reach the live target'
const FORK_OFF_TARGET_HOP =
  'fork_scope_unsupported — a fork universe serves only the canonical target origin: no hop to another origin inside it'

/**
 * The dial a hop to `origin` prepared now rides, off the round ledger: a live hop of a round that already used its fork
 * scope fails closed, and so does a hop inside a fork to an origin its forwarder does not serve. A canonical dial marks
 * the round's use `live` in the same tick, so no fork entry slips in between the capture and the recorded response.
 */
export function roundHopDialOf(state: Pick<RoundState, 'fork'>, origin: string): HopDial {
  const { active, used } = state.fork
  if (active.kind === 'canonical' && used === 'fork')
    throw forkMisuse('kovo.fork', FORKED_ROUND_LIVE_HOP, KOVO_FORK_USAGE, 'fork_scope_unsupported')
  const dial = servedDialOf(active, origin)
  if (dial.kind === 'canonical') commitLiveUse(state)
  return dial
}

/** Commit an uncommitted round to the live target (a round already on its fork scope stays there). */
function commitLiveUse(state: Pick<RoundState, 'fork'>): void {
  if (state.fork.used === 'none') state.fork.used = 'live'
}

/** `dial` for a hop to `origin`: a fork serves only its canonical origin (any other would be the wrong universe). */
function servedDialOf(dial: HopDial, origin: string): HopDial {
  if (dial.kind === 'canonical' || origin === dial.fork.canonicalOrigin) return dial
  // An explore round's auto-fork serves only the canonical origin: another allowed origin keeps shared recon custody
  // (its persona re-check is the dispatcher's `canonical_only` plane).
  if (dial.role === 'explore') return CANONICAL_DIAL
  throw forkMisuse('kovo.fork', FORK_OFF_TARGET_HOP, KOVO_FORK_USAGE, 'fork_scope_unsupported')
}

/** The dial of a `method` hop to `origin` under its {@link HopDialSource} (an explore-fork hop is noted on its lease). */
export async function hopDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  origin: string,
  source: HopDialSource,
  method: string,
): Promise<HopDial> {
  const dial = await sourcedDialOf(core, state, origin, source)
  if (dial.kind === 'fork' && dial.role === 'explore')
    core.warmExploreForks.noteHop(dial.fork.forkId, method)
  if (dial.kind === 'fork' && state.fork.phase.kind === 'settling')
    core.onCounter?.(`${FORK_COUNTER}.settlement_hop_dialed`)
  return dial
}

type ExploreForkCore = Pick<
  ProveHostCore,
  'forkUniverse' | 'onCounter' | 'targetOrigin' | 'warmExploreForks'
>
type ExploreForkRound = Pick<
  RoundState,
  'fork' | 'signal' | 'clock' | 'explore' | 'caller' | 'mints'
>

async function sourcedDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  origin: string,
  source: HopDialSource,
): Promise<HopDial> {
  switch (source.kind) {
    case 'round':
      return exploreHopDialOf(core, state, origin)
    case 'inherit':
      return servedDialOf(source.dial, origin)
    default:
      return assertNever(source, 'HopDialSource')
  }
}

/** The dial of a live page hop: always the live target, so it refuses in a forked round and commits the round `live`. */
export function livePageDialOf(state: Pick<RoundState, 'fork'>): HopDial {
  assertCanonicalUniverse(state, 'kovo.browser')
  commitLiveUse(state)
  return CANONICAL_DIAL
}

const EXPLORE_FORK_USAGE =
  'kovo.http(persona, req) in an explore round on a forkable lab dials one disposable fork of the booted target'

/**
 * The dial of an explore hop to `origin` (DJBLH S1): on a `fork_on_first_hop` round, the first canonical-origin hop
 * outside a `kovo.fork` scope checks out the round's ONE explore fork (memoized) and makes it the round's active dial,
 * then every hop resolves through {@link roundHopDialOf}. A failed checkout makes the round unforkable: it turns
 * `shared_recon_readonly` (the dispatcher re-checks the hop's persona on the narrower `canonical_only` recon lane, so a
 * reserved persona still fails closed as `persona_reserved_for_prove`). A hop after the round released its fork throws
 * `fork_unavailable`.
 */
async function exploreHopDialOf(
  core: ExploreForkCore,
  state: ExploreForkRound,
  origin: string,
): Promise<HopDial> {
  const ledger = state.fork
  const canonical = new URL(core.targetOrigin).origin
  const explore = ledger.explore
  const unforked = ledger.used !== 'fork' || explore.kind === 'fork_released'
  const pending = ledger.active.kind === 'canonical' && unforked && !ledger.entered
  if (!state.explore || !pending || origin !== canonical) return roundHopDialOf(state, origin)
  switch (explore.kind) {
    case 'shared_recon_readonly':
      return roundHopDialOf(state, origin)
    case 'fork_released':
      throw forkMisuse(
        'kovo.http',
        'fork_unavailable — the explore round already released its fork universe',
        EXPLORE_FORK_USAGE,
        'fork_unavailable',
      )
    case 'fork_on_first_hop':
      break
    default:
      return assertNever(explore, 'ExploreForkState')
  }
  const checkout = explore.checkout ?? checkoutExploreFork(core, state)
  if (explore.checkout === null) ledger.explore = { kind: 'fork_on_first_hop', checkout }
  const out = await checkout
  if (ledger.explore.kind === 'fork_released')
    throw forkMisuse(
      'kovo.http',
      'fork_unavailable — the explore round already released its fork universe',
      EXPLORE_FORK_USAGE,
      'fork_unavailable',
    )
  if (out.kind === 'unavailable') {
    // A bound port whose lab cannot fork (no lab DB, a remote scope): the round is unforkable, so it rides
    // `shared_recon_readonly` from here on (recon personas only, destructive writes refused by the judge).
    core.onCounter?.(`${FORK_COUNTER}.explore_unavailable`)
    core.onCounter?.(`${FORK_COUNTER}.explore_unavailable.${forkReasonToken(out.reason)}`)
    if (ledger.explore.kind === 'fork_on_first_hop') {
      // Concurrent first hops share one checkout: the hop that turns the round names the (redacted) cause once.
      ledger.explore = SHARED_EXPLORE_FORK
      console.warn(`[coding-prove] explore fork unavailable: ${out.reason}`)
    }
    return roundHopDialOf(state, origin)
  }
  // The first hop to resolve the checkout installs the dial (a concurrent `kovo.fork` entry keeps its own scope).
  if (ledger.active.kind === 'canonical' && ledger.used !== 'fork' && !ledger.entered) {
    core.onCounter?.(`${FORK_COUNTER}.explore_checked_out`)
    enterForkSentinels(ledger.sentinels, out.fork)
    ledger.active = dialOf('explore', out.fork, core.targetOrigin)
    ledger.used = 'fork'
  }
  return roundHopDialOf(state, origin)
}

/** The round's explore fork: its worker's idle one, else a fresh checkout; the round's release settles the lease. */
async function checkoutExploreFork(
  core: ExploreForkCore,
  state: ExploreForkRound,
): Promise<ForkCheckout> {
  const idle = core.warmExploreForks.take(state.caller)
  const out =
    idle === null ? await checkoutFork(core, state) : ({ kind: 'forked', fork: idle } as const)
  if (out.kind === 'unavailable') return out
  return { kind: 'forked', fork: core.warmExploreForks.leaseTo(state, out.fork) }
}

/**
 * A refusal reason as one counter-safe enum token: the typed head before any `:` detail (a failed launch's
 * `checkout failed: <message>` -> `checkout_failed`, a cancelled one's `aborted: <message>` -> `aborted`), lowercased, every char outside `[a-z0-9_]` -> `_`.
 */
function forkReasonToken(reason: string): string {
  const colon = reason.indexOf(':')
  const head = (colon === -1 ? reason : reason.slice(0, colon)).trim().toLowerCase()
  let token = ''
  for (const c of head)
    token += (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '_' ? c : '_'
  return token === '' ? 'unknown' : token
}

/**
 * Release an explore round's auto-fork once the round fully drained (cleanups included): the state turns
 * `fork_released` first (a straggling hop then fails closed), then a checked-out fork's lease settles: a read-only round
 * hands it back to its worker's slot, any other disposes it (`prove-explore-fork-warm.ts`). A round that never checked
 * one out, or rides shared recon custody, releases nothing.
 */
export async function releaseExploreFork(
  state: Pick<RoundState, 'fork'>,
  core: Pick<ProveHostCore, 'onCounter'>,
): Promise<void> {
  const explore = state.fork.explore
  if (explore.kind !== 'fork_on_first_hop') return
  state.fork.explore = { kind: 'fork_released' }
  if (state.fork.active.kind === 'fork' && state.fork.active.role === 'explore')
    state.fork.active = CANONICAL_DIAL
  if (state.fork.sentinels.universe.kind === 'fork') leaveForkSentinels(state.fork.sentinels)
  if (explore.checkout === null) return
  const out = await explore.checkout
  if (out.kind === 'forked') await disposeExploreFork(out.fork, core.onCounter)
}

/**
 * The redacted reason a thrown checkout persists as: `<head>: <every aggregated and chained cause>`. The head is
 * `aborted` when the checkout's own `signal` fired (its reason need not be an `AbortError`) or the error is an
 * `AbortError`: the round or run ended, the lab did not fail. Anything else is `checkout failed`.
 */
export const checkoutFailureReasonOf = (error: unknown, signal: AbortSignal): string => {
  const aborted = signal.aborted || (error instanceof Error && error.name === 'AbortError')
  return redactedForkReason(`${aborted ? 'aborted' : 'checkout failed'}: ${forkErrorText(error)}`)
}

/** The universe a dial reaches (`canonical` / `fork:<forkId>`): host per-universe memo keys (CSRF warm-up). */
export const hopUniverseKeyOf = (dial: HopDial): string =>
  dial.kind === 'fork' ? `fork:${dial.fork.forkId}` : 'canonical'

/** The transport request field of a hop's dial (`{}`: the canonical dial). */
export const forkDialWireOf = (dial: HopDial): { readonly forkDial?: RuntimeForkDial } =>
  dial.kind === 'fork' ? { forkDial: dial.fork } : {}

/** Scope one recorded exchange to the fork its prepared hop dialed (a probe-fork hop also becomes replayable). */
export function recordForkScope(
  state: Pick<RoundState, 'fork'>,
  exchangeId: string,
  hop: PreparedExchange,
  status: number,
): void {
  const { dial } = hop
  if (dial.kind === 'canonical') return
  state.fork.scopes.push({ exchangeId, forkId: dial.fork.forkId, role: dial.role })
  const { active } = state.fork
  if (dial.role === 'probe' && active.kind === 'fork' && active.fork.forkId === dial.fork.forkId)
    state.fork.probeSends.push({ hop, status })
}

const forkMisuse = (entry: string, problem: string, usage: string, code = 'sandbox_api_misuse') =>
  new ProveSandboxApiMisuseError(`${entry}: ${problem}`, usage, code)

const EXPLORE_FORK_SPLIT =
  "fork_scope_unsupported — this explore round's kovo.http hops run on its disposable fork, which this call never " +
  'reaches; make it in a separate round that sends no kovo.http before it'

/** Whether an explore round's auto-fork is dialed, or its checkout is still in flight (a failed one frees the round). */
const exploreForkHeld = ({ active, explore }: RoundForkLedger): boolean =>
  active.kind === 'fork' || (explore.kind === 'fork_on_first_hop' && explore.checkout !== null)

/**
 * Refuse a plane the fork dial does not reroute (`kovo.ws`, `kovo.browser`, live and cross-site pages, every page
 * subrequest, `user.loginAs` handshake hops) in a round that entered a fork, or whose auto-fork is active or being
 * checked out: the round's `kovo.http` hops and that plane would otherwise observe two different universes.
 */
export function assertCanonicalUniverse(state: Pick<RoundState, 'fork'>, entry: string): void {
  if (!state.fork.entered && exploreForkHeld(state.fork))
    throw forkMisuse(entry, EXPLORE_FORK_SPLIT, EXPLORE_FORK_USAGE, 'fork_scope_unsupported')
  if (!state.fork.entered && state.fork.used !== 'fork') return
  const problem = 'fork_scope_unsupported — only kovo.http / kovo.sync hops dial the fork universe'
  throw forkMisuse(entry, problem, KOVO_FORK_USAGE, 'fork_scope_unsupported')
}

/**
 * A checkout refusal's reason, safe for logs and script errors: lab errors quote container stderr and SQL answers, so
 * quoted SQL literals and DSN userinfo are masked before the heuristic credential redaction (ambiguity over-masks).
 */
const redactedForkReason = (reason: string): string =>
  redact(maskDsnUserinfo(maskSqlLiterals(reason)))

/** `unavailable.reason` of a checkout is already redacted ({@link redactedForkReason}). */
type ForkCheckout =
  | { readonly kind: 'forked'; readonly fork: ProveForkUniverse }
  | {
      readonly kind: 'unavailable'
      readonly reason: string
      /** `unforkable`: the lab answered that it cannot fork; `failed`: a checkout broke, which proves nothing about it. */
      readonly why: 'unforkable' | 'failed'
    }

/** The fork universes that served an isolated fork (run-scoped: an entry dies with its run's universe object). */
const forkedUniverses = new WeakSet<ProveHostCore['forkUniverse']>()

/**
 * Whether the run's target can fork: it already did, or a trial checkout (disposed at once) serves one. Only the lab's
 * own refusal says no; a failed or aborted checkout counts as forkable, so a live write it guards fails closed.
 */
export async function targetIsForkable(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<boolean> {
  if (forkedUniverses.has(core.forkUniverse)) return true
  const trial = await checkoutFork(core, state)
  if (trial.kind === 'unavailable') return trial.why === 'failed'
  await disposeExploreFork(trial.fork, core.onCounter)
  return true
}

/**
 * Check out one fresh fork of `S_0` (a failed launch is `unavailable` with its message, never a bare throw). The round
 * clock is paused while the fork boots (`holdForForkWait`): a cold freeze + container start is host wait, not script
 * time, so it never aborts the round as `sandbox_timeout`; the round's own deadline bounds everything after. A fork whose
 * dial is the live target itself isolates nothing: it is disposed and refused (`fork_dials_live_target`).
 */
async function checkoutFork(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<ForkCheckout> {
  const universe = core.forkUniverse
  if (universe.kind === 'unavailable') return { ...universe, why: 'unforkable' }
  const signal = effectiveRoundSignal(state.signal)
  const release = state.clock.holdForForkWait()
  try {
    const outcome = await universe.port.fork(signal)
    if (outcome.kind !== 'forked')
      return { kind: 'unavailable', reason: redactedForkReason(outcome.reason), why: 'unforkable' }
    const { fork } = outcome
    const isolated = new URL(fork.origin).origin !== new URL(core.targetOrigin).origin
    if (!isolated) await fork.dispose()
    assertInvariant(isolated, 'prove_fork.dial_isolated_from_live_target', { forkId: fork.forkId })
    if (!isolated)
      return { kind: 'unavailable', reason: 'fork_dials_live_target', why: 'unforkable' }
    forkedUniverses.add(universe)
    return outcome
  } catch (err) {
    if (err instanceof InvariantViolationError) throw err
    return { kind: 'unavailable', reason: checkoutFailureReasonOf(err, signal), why: 'failed' }
  } finally {
    const credit = release()
    if (credit.creditedMs > 0)
      core.onCounter?.(`${FORK_COUNTER}.checkout_wait_credited_ms`, credit.creditedMs)
    if (credit.uncreditedMs > 0)
      core.onCounter?.(`${FORK_COUNTER}.checkout_wait_credit_exhausted_ms`, credit.uncreditedMs)
  }
}

const dialOf = (role: ForkScopeRole, fork: ProveForkUniverse, targetOrigin: string): HopDial => ({
  kind: 'fork',
  role,
  fork: {
    forkId: fork.forkId,
    loopbackOrigin: fork.origin,
    canonicalOrigin: new URL(targetOrigin).origin,
  },
})

/** Who ends a scope's fork: the scope itself, or the round once its host settled (`runIsolatedRound`). */
type ForkLifetime = 'scope' | 'round'

/**
 * Run `body` on one checked-out fork as `role`. The dial always leaves the fork with the scope; the fork itself is
 * disposed there (`scope`: a teardown failure surfaces) or held for the round's settlement (`round`).
 */
async function onFork<T>(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<RoundState, 'fork' | 'signal' | 'clock'>,
  entry: string,
  usage: string,
  role: ForkScopeRole,
  body: (forkId: string) => Promise<T>,
  checkedOut: ForkCheckout | null,
  lifetime: ForkLifetime,
): Promise<T> {
  const checkout = checkedOut ?? (await checkoutFork(core, state))
  if (checkout.kind === 'unavailable') {
    core.onCounter?.(`${FORK_COUNTER}.unavailable`)
    throw forkMisuse(entry, `fork_unavailable — ${checkout.reason}`, usage, 'fork_unavailable')
  }
  const { fork } = checkout
  core.onCounter?.(`${FORK_COUNTER}.checked_out`)
  const dial = dialOf(role, fork, core.targetOrigin)
  try {
    enterForkSentinels(state.fork.sentinels, fork)
    state.fork.active = dial
    return await body(fork.forkId)
  } finally {
    state.fork.active = CANONICAL_DIAL
    leaveForkSentinels(state.fork.sentinels)
    state.fork.probeSends.length = 0
    switch (lifetime) {
      case 'scope':
        await fork.dispose()
        break
      case 'round':
        // A scope that outlived its round (a timed-out script) has no settlement left to serve.
        if (state.fork.phase.kind === 'released') await disposeExploreFork(fork, core.onCounter)
        else state.fork.phase = { kind: 'held', fork, dial }
        break
      default:
        assertNever(lifetime, 'ForkLifetime')
    }
  }
}

/**
 * The script phase is over and the host settles: a held probe fork becomes the round's dial again, so every host control
 * and readback reaches the universe the probe ran in. A round with no held fork keeps its dial (a twin round's later
 * hops still refuse), and no hop of a forked round ever dials the live target.
 */
export function enterSettlementFork(state: Pick<RoundState, 'fork'>): void {
  const { phase } = state.fork
  if (phase.kind !== 'held') return
  state.fork.active = phase.dial
  state.fork.phase = { kind: 'settling', fork: phase.fork }
}

/**
 * End the round's probe fork once the round fully drained (settlement and cleanups included). The ledger turns
 * `released` first, so a straggling hop fails closed and a scope still running disposes its own fork. A teardown failure
 * is counted and warned, never voiding the settled verdict (`disposeExploreFork`).
 */
export async function releaseRoundFork(
  state: Pick<RoundState, 'fork'>,
  core: Pick<ProveHostCore, 'onCounter'>,
): Promise<void> {
  const { phase } = state.fork
  state.fork.phase = { kind: 'released' }
  switch (phase.kind) {
    case 'none':
    case 'released':
      return
    case 'held':
    case 'settling':
      state.fork.active = CANONICAL_DIAL
      return disposeExploreFork(phase.fork, core.onCounter)
    default:
      return assertNever(phase, 'RoundForkPhase')
  }
}

/**
 * Enter the round's one fork scope: a nested, concurrent or second entry fails closed as `fork_nested`, an entry after
 * the round already dialed the live target or its explore auto-fork (the response may still be in flight) as
 * `fork_scope_unsupported` (wrap the round's whole script instead).
 */
async function withForkEntry<T>(
  state: Pick<RoundState, 'fork' | 'exchanges'>,
  entry: string,
  usage: string,
  body: () => Promise<T>,
): Promise<T> {
  const { entered, used } = state.fork
  if (entered || (used === 'fork' && !exploreForkHeld(state.fork)))
    throw forkMisuse(entry, 'fork_nested — the round already entered its one fork scope', usage)
  if (used !== 'none' || state.exchanges.length > 0) {
    const problem =
      'fork_scope_unsupported — enter the fork before the round sends its first request'
    throw forkMisuse(entry, problem, usage, 'fork_scope_unsupported')
  }
  state.fork.entered = true
  state.fork.used = 'fork'
  try {
    return await body()
  } finally {
    state.fork.entered = false
  }
}

/** `kovo.fork(fn)`: run `fn` on one fresh probe fork of the booted target; resolves to `fn`'s result. */
export function runInFork(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<RoundState, 'fork' | 'signal' | 'clock' | 'exchanges' | 'explore'>,
  rawFn: unknown,
  call: (fn: (...a: unknown[]) => unknown) => Promise<unknown>,
): Promise<unknown> {
  if (typeof rawFn !== 'function')
    throw forkMisuse('kovo.fork', 'expected a callback', KOVO_FORK_USAGE)
  const fn = rawFn as (...a: unknown[]) => unknown
  countPrimitiveCall(core, 'fork')
  const lifetime: ForkLifetime = state.explore ? 'scope' : 'round'
  return withForkEntry(state, 'kovo.fork', KOVO_FORK_USAGE, () =>
    onFork(core, state, 'kovo.fork', KOVO_FORK_USAGE, 'probe', () => call(fn), null, lifetime),
  )
}

/**
 * `kovo.prove({ twins })` custody: the round's one fork scope runs `twin(i, universe)` for each role in order, each on
 * its own fresh fork of `S_0` checked out after the previous twin's fork was disposed (never interleaved). When the
 * run cannot fork (the lab refuses the FIRST checkout and never served one), every twin runs in order on the live target
 * instead (`live_fresh_state`): the caller then owes the proof that each twin's setup minted state no other twin shares.
 * A broken or aborted checkout proves nothing about the lab ({@link targetIsForkable}), so it, and any later checkout
 * failure (twins straddling universes), fails closed as `fork_unavailable`: a forkable run never writes live here.
 */
export function runTwinForks<T>(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>,
  state: Pick<RoundState, 'fork' | 'signal' | 'clock' | 'exchanges'>,
  usage: string,
  roles: readonly TwinForkRole[],
  twin: (i: number, universe: ProveTwinUniverse) => Promise<T>,
): Promise<T[]> {
  return withForkEntry(state, 'kovo.prove', usage, async () => {
    const out: T[] = []
    const first = await checkoutFork(core, state)
    const neverForked = !forkedUniverses.has(core.forkUniverse)
    if (first.kind === 'unavailable' && first.why === 'unforkable' && neverForked) {
      core.onCounter?.(`${FORK_COUNTER}.twins_live_fresh_state`)
      state.fork.used = 'live'
      const live: ProveTwinUniverse = { kind: 'live_fresh_state', forkUnavailable: first.reason }
      for (const i of roles.keys()) out.push(await twin(i, live))
      return out
    }
    for (const [i, role] of roles.entries()) {
      const fork = (forkId: string) => twin(i, { kind: 'fork', forkId })
      const checkedOut = i === 0 ? first : null
      out.push(await onFork(core, state, 'kovo.prove', usage, role, fork, checkedOut, 'scope'))
    }
    return out
  })
}

/**
 * Send one chain ablation decoy in its hop's universe: as is on the canonical dial; inside a probe fork, on a fresh
 * sibling fork of `S_0` after every earlier probe-fork hop replayed there verbatim (each on the sibling's own copy of
 * its jar, with no custody stamp) and reproduced its original status. Returns the decoy as sent (sibling dial + jar),
 * which the caller records. A decoy inside a race twin, an unavailable sibling and a diverged replay all leave the
 * hop's ablation `not_sent` ({@link ChainAblationNotSent}); the sibling and its jars are always released.
 */
export async function sendForkIsolatedDecoy(
  core: Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'wire' | 'targetOrigin'>,
  state: Pick<RoundState, 'fork' | 'signal' | 'clock'>,
  decoy: PreparedExchange,
  send: (hop: PreparedExchange) => Promise<SentExchange>,
): Promise<{ readonly decoy: PreparedExchange; readonly sent: SentExchange }> {
  const { dial } = decoy
  if (dial.kind === 'canonical') return { decoy, sent: await send(decoy) }
  if (dial.role !== 'probe') throw new ChainAblationNotSent('fork_scope_unsupported')
  const checkout = await checkoutFork(core, state)
  if (checkout.kind === 'unavailable') throw new ChainAblationNotSent('fork_sibling_unavailable')
  const sibling = checkout.fork
  core.onCounter?.(`${FORK_COUNTER}.sibling_checked_out`)
  const onSibling = dialOf('ablation', sibling, core.targetOrigin)
  const jars = new Set<string>()
  const jarOf = (sessionKey: string): string => {
    const jar = `fork:${sibling.forkId}\0${sessionKey}`
    jars.add(jar)
    return jar
  }
  const prior = state.fork.probeSends.filter(
    s => s.hop.dial.kind === 'fork' && s.hop.dial.fork.forkId === dial.fork.forkId,
  )
  try {
    mirrorForkSentinels(state.fork.sentinels, sibling)
    for (const { hop, status } of prior) {
      const replay: PreparedExchange = {
        ...hop,
        dial: onSibling,
        sessionKey: jarOf(hop.sessionKey),
        wireArm: 'fork_replay',
      }
      if ((await send(replay)).res.status !== status) {
        core.onCounter?.(`${FORK_COUNTER}.replay_diverged`)
        throw new ChainAblationNotSent('fork_replay_diverged')
      }
    }
    const sent: PreparedExchange = {
      ...decoy,
      dial: onSibling,
      sessionKey: jarOf(decoy.sessionKey),
    }
    return { decoy: sent, sent: await send(sent) }
  } finally {
    for (const jar of jars) core.wire.endSession(jar)
    await sibling.dispose()
  }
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
 * Host refusal of a chain's universe scope (`null`: in scope): every hop and decoy on the canonical dial, or every hop
 * on ONE probe fork with each decoy on an ablation sibling distinct from it.
 */
export function chainForkScopeRefusalOf(
  scopes: readonly ForkScopedExchange[],
  hopIds: readonly string[],
  decoyIds: readonly string[],
): string | null {
  const scopeOf = (id: string) => scopes.find(s => s.exchangeId === id)
  const hops = hopIds.map(scopeOf)
  const [first] = hops
  if (hops.every(s => s === undefined))
    return decoyIds.every(id => scopeOf(id) === undefined)
      ? null
      : 'an ablation decoy ran on a fork while the chain hops ran on the live target'
  if (first === undefined || hops.some(s => s?.role !== 'probe' || s.forkId !== first.forkId))
    return 'the chain hops did not all run inside one kovo.fork() probe fork'
  const stray = decoyIds.find(id => {
    const s = scopeOf(id)
    return s?.role !== 'ablation' || s.forkId === first.forkId
  })
  return stray === undefined ? null : `ablation decoy ${stray} did not run on its own sibling fork`
}
