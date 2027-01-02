/**
 * Proof-round auto-fork (`layer: verify`): every proof round of a forkable lab runs its whole wire (`kovo.http`, `kovo.ws`,
 * pages, cross-site pages, `user.loginAs`) on ONE fresh fork of `S_0`, so concurrent proofs never see each other's writes. The round's first canonical-origin hop, or an explicit
 * `kovo.fork(fn)`, whichever comes first, checks the fork out; both reach the same one, so `kovo.fork` is idempotent.
 * The fork serves the round's DB brackets (`roundDbUniverseOf` = `probe_fork`), role denials (`roundRoleWitnessesOf`),
 * grant epochs (`roundEpochLedgerOf`) and settlement, and is disposed when the round drains (`releaseRoundFork`).
 *
 * A round stays on the live target only when the fork cannot carry it:
 *   - the run binds no fork universe, or a checkout failed on a target never proven forkable (attested unforkable, or an
 *     unsettled reading such as a server no container holds, but never an unattested topology): the live-write seal still
 *     guards such a round;
 *   - its first hop left the target origin, an FS sentinel listing already read the live drop dir, a page opened on a
 *     target no fork carries pages of (a second approved origin, no loopback host: `openPageDialOf`), or `user.loginAs`
 *     signed in a persona no fork can (by mail, provider or captured session: `personaLoginUniverseOf`);
 *   - it holds a mint only a live-bound sensor can witness ({@link liveSensorOf}): a broker callback canary (no fork is
 *     checked out yet to name its senders) or a boolean pair / operand mint while a live DB statement
 *     journal is attached. A fork brings its own journal, but may bring a weaker one: none for SQLite or an installed
 *     lab, and an incomplete one when the app connects to Postgres as a superuser, all of which a live tap or sensor
 *     reads. So the live journal wins where there is one. Minted, by the script or by host settlement, before the first
 *     hop it pins the round live; minted after the auto-fork, the next hop refuses, unless it is a callback canary that
 *     fork can answer for ({@link forkedSensorOf}).
 * Such a hop, page, login or mint used AFTER the auto-fork refuses (one round never observes two universes) and marks
 * the round {@link RoundForkLedger.canonicalDemanded}: the runner discards the fork, writes included, and replays the round once
 * pinned to the live target. A forked round of a `direct` target that heard no callback asks for the same
 * ({@link replaySilentDrainLive}). A script that called `kovo.fork` itself asked for isolation, so it is never replayed live.
 *
 * A mint the host witnesses from outside the fork (an FS sentinel, a blind exec) needs an independent boot
 * (`prove-sensor-clone-reach.ts`). Minted before the first hop it grades the checkout; minted on a template clone, the
 * runner replays the rejected round once on an independent one.
 *
 * An installed lab can lose its private copies for the rest of a run ({@link lostItsCopies}): a proof that begins then runs on
 * the lab itself. One whose earlier round was on a copy refuses: Round 2 on the lab would confirm what Round 1 saw in another
 * state, and no row, session or id of a copy says anything of the lab.
 *
 * Fail closed: a checkout that fails on a target that forked before, is attested forkable, or has a topology the host
 * could not attest (`refusalKeepsOffLive`) is `fork_unavailable`, never a live hop, and an explicit `kovo.fork` never falls back to the live target.
 */
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import { err, ok, type Err, type Result } from '../../core/fx/result.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  checkoutFailureText,
  checkoutFork,
  FORK_COUNTER,
  lostItsCopies,
  targetProvenForkable,
  refusalKeepsOffLive,
  unforkableWitnessOf,
} from './prove-fork-checkout.ts'
import type { CheckoutFailure, ForkCheckout } from './prove-fork-checkout.ts'
import { peerAttestationAdmits } from './oob/custody-snapshot.ts'
import { creditsForkCallbacks, roundTargetScopeOf } from './oob/fork-target-scope.ts'
import { carriedMints } from './oob/trigger-lineage.ts'
import { enterForkSentinels } from './prove-fork-sentinel.ts'
import { forkHopDialOf, type ForkHopDial, type RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  evidenceFactLog,
  type ProveForkRoleWitnesses,
  type ProveForkUniverse,
} from './prove-host-ports.ts'
import { OriginStateEpochLedger } from './prove-origin-state-epoch.ts'
import type { RoundState } from './prove-round-state.ts'
import { CANONICAL_FORK_PLAN, On } from './prove-round-universe-machine.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

export const KOVO_FORK_USAGE =
  'await kovo.fork(async () => { ... }) -> the callback result (its hops run on a fresh fork of the booted target)'

const PROVE_FORK_USAGE =
  'user.fetch(...) in a proof round on a forkable lab dials one disposable fork of the booted target'

const ROUND_FORK_USAGE =
  'user.fetch(url, init) in a round on a forkable lab dials one disposable fork of the booted target'

const FORK_OFF_TARGET_HOP =
  'fork_scope_unsupported — a fork universe serves only the canonical target origin: no hop to another origin inside it'
const LIVE_SENSOR_HOP =
  'fork_scope_unsupported — only the live target feeds the sensor that witnesses this round'
const FORK_AFTER_FIRST_HOP =
  'fork_scope_unsupported — enter the fork before the round sends its first request'
const FORK_RELEASED = 'fork_unavailable — the round already released its fork universe'
const EXPLORE_FORK_RELEASED =
  'fork_unavailable — the explore round already released its fork universe'
const FORKED_ROUND_LIVE_HOP =
  'fork_scope_unsupported — this round ran on a fork universe: no later hop may reach the live target'
const ROUND_FORK_SPLIT =
  "fork_scope_unsupported — this round's user.fetch hops run on its disposable fork, which this call never " +
  'reaches; make it in a separate round that sends no user.fetch before it'
const SCOPE_FORK_SPLIT =
  'fork_scope_unsupported — no fork of this target carries it (a fork serves the target origin alone)'

const RACE_ON_LIVE =
  'fork_unavailable — this round runs on the live target, but the target can be forked: race twins run only on ' +
  'their own forks there; race in a round that uses only the target origin and planes a fork serves'

export const forkMisuse = (
  entry: string,
  problem: string,
  usage: string,
  code: ProveSandboxMisuseCode = 'sandbox_api_misuse',
): ProveSandboxApiMisuseError => new ProveSandboxApiMisuseError(`${entry}: ${problem}`, usage, code)

/** Why a hop or page has no dial. It never means "use the original target": that is a dial of its own. */
export type CopyDialRefusal =
  /** No copy could be started: the lab refused, its launch broke, or the run was stopped first. */
  | { readonly kind: 'no_copy'; readonly failure: CheckoutFailure }
  /** The round is over and gave its copy back: a call it left running came too late. */
  | { readonly kind: 'copy_given_back'; readonly round: 'proof' | 'explore' }
  /** The script minted, on a copy, what only a sensor of the original target can see. */
  | { readonly kind: 'live_sensor' }
  /** A race on the original target, which can be copied: each of its twins needs a copy of its own. */
  | { readonly kind: 'race_needs_copies' }
  /** A copy serves the target's own address alone. */
  | { readonly kind: 'other_address' }
  /** The round ran on a copy it has left: nothing of it may reach the original target now. */
  | { readonly kind: 'copy_left' }
  /** `entry` needs the original target, and the round, or a fork scope of it, is on a copy. */
  | { readonly kind: 'round_on_copy' | 'scope_on_copy'; readonly entry: string }

/** A {@link CopyDialRefusal} as a proof script's own call rejects with it. */
export function copyDialError(refusal: CopyDialRefusal): ProveSandboxApiMisuseError {
  const unsupported = (entry: string, problem: string, usage: string) =>
    forkMisuse(entry, problem, usage, 'fork_scope_unsupported')
  switch (refusal.kind) {
    case 'no_copy': {
      const why = checkoutFailureText(refusal.failure)
      return unavailable('user.fetch', `fork_unavailable — ${why}`, PROVE_FORK_USAGE)
    }
    case 'copy_given_back':
      return refusal.round === 'proof'
        ? unavailable('user.fetch', FORK_RELEASED, PROVE_FORK_USAGE)
        : unavailable('user.fetch', EXPLORE_FORK_RELEASED, ROUND_FORK_USAGE)
    case 'live_sensor':
      return unsupported('user.fetch', LIVE_SENSOR_HOP, PROVE_FORK_USAGE)
    case 'race_needs_copies':
      return unavailable('kovo.probe', RACE_ON_LIVE, KOVO_FORK_USAGE)
    case 'other_address':
      return unsupported('kovo.fork', FORK_OFF_TARGET_HOP, KOVO_FORK_USAGE)
    case 'copy_left':
      return unsupported('kovo.fork', FORKED_ROUND_LIVE_HOP, KOVO_FORK_USAGE)
    case 'round_on_copy':
      return unsupported(refusal.entry, ROUND_FORK_SPLIT, ROUND_FORK_USAGE)
    case 'scope_on_copy':
      return unsupported(refusal.entry, SCOPE_FORK_SPLIT, KOVO_FORK_USAGE)
    default:
      return assertNever(refusal, 'CopyDialRefusal')
  }
}

type AutoForkCore = Pick<
  ProveHostCore,
  'forkUniverse' | 'onCounter' | 'targetOrigin' | 'forkRoleWitnesses'
>
type AutoForkRound = Pick<
  RoundState,
  'fork' | 'signal' | 'clock' | 'explore' | 'hostClock' | 'round' | 'mints' | 'oobMints'
>
type LiveSensorCore = Pick<ProveHostCore, 'statementJournal' | 'oobCustody'>
type LiveSensorRound = Pick<RoundState, 'oobMints' | 'booleanPairs' | 'booleanOperands'>

type LiveSensor = 'oob_peer' | 'statement_journal'

/** The live DB statement journal, when a boolean mint of the round needs one that is attached. */
function journalSensorOf(
  { statementJournal }: LiveSensorCore,
  { booleanPairs, booleanOperands }: LiveSensorRound,
): LiveSensor | null {
  if (booleanPairs.length === 0 && booleanOperands.length === 0) return null
  switch (statementJournal.kind) {
    case 'bound':
      return statementJournal.journals().length > 0 ? 'statement_journal' : null
    case 'unavailable':
      return null
    default:
      return assertNever(statementJournal, 'ProveStatementJournalPort')
  }
}

/** The live-bound sensor a mint of an unforked round needs (`null`: none): on a fork its witness may be foreign or absent. */
const liveSensorOf = (core: LiveSensorCore, round: LiveSensorRound): LiveSensor | null =>
  round.oobMints.length > 0 ? 'oob_peer' : journalSensorOf(core, round)

/** Whether the round's checked-out fork can answer for its own callbacks (a checkout in flight is waited for). */
async function forkHearsCallbacks(
  { oobCustody }: LiveSensorCore,
  { universe: { plan } }: RoundForkLedger,
): Promise<boolean> {
  if (oobCustody.kind !== 'bound' || plan.kind !== 'fork_checkout') return false
  const out = await plan.checkout
  return out.kind === 'forked' && creditsForkCallbacks(oobCustody.targetScope, out.fork.oobPeers)
}

/** The sensor a mint of a round the host forked needs and its fork lacks (`null`: none). */
async function forkedSensorOf(
  core: LiveSensorCore,
  state: LiveSensorRound & Pick<RoundState, 'fork'>,
): Promise<LiveSensor | null> {
  const sensor = liveSensorOf(core, state)
  if (sensor !== 'oob_peer' || !(await forkHearsCallbacks(core, state.fork))) return sensor
  return journalSensorOf(core, state)
}

/** Whether the round sent a request to an approved origin beside the target, whose state no fork copies. */
export const reachedSecondOrigin = (
  { targetOrigin, allowedOrigins }: Pick<ProveHostCore, 'targetOrigin' | 'allowedOrigins'>,
  { exchanges }: Pick<RoundState, 'exchanges'>,
): boolean => {
  const target = new URL(targetOrigin).origin
  return exchanges.some(e => e.origin !== target && allowedOrigins.has(e.origin))
}

/** Whether the round's auto-fork checkout started and no universe was installed from it yet. */
export const autoForkPending = ({ universe }: RoundForkLedger): boolean =>
  universe.kind === 'uncommitted' && universe.plan.kind === 'fork_checkout'

/**
 * Pin a round that has not forked to the live target: none of its later hops checks a fork out. `unforkable`: the
 * attestation its own checkout was refused with (`null`: another plane pinned it, so the target may well fork).
 */
export function pinCanonicalRound(
  ledger: RoundForkLedger,
  unforkable: PermanentlyUnforkableWitness | null = null,
): void {
  ledger.send(On.Pinned({ plan: { ...CANONICAL_FORK_PLAN, unforkable } }))
}

/** Read the standing attestation of a target no lab serves before the round's first live hop, once per round. */
async function attestUnforkable(core: AutoForkCore, state: AutoForkRound): Promise<void> {
  const { fork: ledger } = state
  const { universe } = ledger
  const { plan } = universe
  if (plan.kind !== 'shared_recon_readonly' || plan.unforkable !== null) return
  if (universe.kind !== 'uncommitted' || core.forkUniverse.kind !== 'no_lab') return
  let unforkable: PermanentlyUnforkableWitness | null
  try {
    unforkable = await unforkableWitnessOf(core.forkUniverse, effectiveRoundSignal(state.signal))
  } catch {
    // The round still runs live as planned: it only carries no attestation for the cores to read.
    core.onCounter?.(`${FORK_COUNTER}.forkability_unread`)
    return
  }
  ledger.send(On.Attested({ was: plan, plan: { ...plan, unforkable } }))
}

/** Whether the host (not the script) forked the round, or its auto-fork checkout is on its way. */
function hostForked(ledger: RoundForkLedger): boolean {
  const { universe } = ledger
  return (
    autoForkPending(ledger) ||
    ((universe.kind === 'prove_auto_fork' || universe.kind === 'fork_settling') &&
      universe.entry === 'auto')
  )
}

function refuseOffTarget(ledger: RoundForkLedger): Err<CopyDialRefusal> {
  ledger.send(On.LiveRefused())
  return err({ kind: 'other_address' })
}

/** Refuse a hop whose witness an auto-forked round cannot read; the runner replays the round on the live target. */
function refuseLiveSensor(
  core: Pick<ProveHostCore, 'onCounter'>,
  ledger: RoundForkLedger,
  sensor: LiveSensor,
): Err<CopyDialRefusal> {
  ledger.send(On.LiveRefused())
  core.onCounter?.(`${FORK_COUNTER}.prove_auto_live_sensor_refused.${sensor}`)
  return err({ kind: 'live_sensor' })
}

/**
 * Asks for the round's one live replay when its drain on a fork of a `direct` target heard no admitted callback on any
 * live canary it sent: no host sink attests that such a fork reaches the broker, so its silence is no answer.
 */
export function replaySilentDrainLive(
  core: Pick<ProveHostCore, 'oobCustody' | 'evidence' | 'onCounter'>,
  state: Pick<RoundState, 'fork' | 'oobMints' | 'exchanges'>,
): void {
  const { oobCustody } = core
  const factLog = evidenceFactLog(core.evidence)
  if (oobCustody.kind !== 'bound' || oobCustody.targetScope.kind !== 'direct') return
  if (!factLog || !hostForked(state.fork)) return
  const facts = factLog.orderedExchanges(state.exchanges.map(e => e.exchangeId))
  const live = state.oobMints.filter(m => m.carrier !== 'inert')
  const sent = new Set(facts.flatMap(f => carriedMints(live, f)).map(m => m.token))
  if (sent.size === 0) return
  const { runId, callbacksOn } = oobCustody.snapshot([...sent], facts)
  const scope = roundTargetScopeOf(oobCustody.targetScope, state.fork.universe)
  if (callbacksOn([...sent]).some(c => peerAttestationAdmits(c.peerAttestation, runId, scope)))
    return
  state.fork.send(On.LiveRefused())
  core.onCounter?.(`${FORK_COUNTER}.prove_auto_silent_drain`)
}

const unavailable = (entry: string, problem: string, usage: string) =>
  forkMisuse(entry, problem, usage, 'fork_unavailable')

/** The round's one checkout, started at most once: concurrent first hops and `kovo.fork` entries share it. */
async function roundCheckout(core: AutoForkCore, state: AutoForkRound): Promise<ForkCheckout> {
  const { plan } = state.fork.universe
  if (plan.kind === 'fork_checkout') return plan.checkout
  const checkout = checkoutFork(core, state)
  state.fork.send(On.CheckoutStarted({ checkout }))
  return checkout
}

/** The fork's own role-denial ledger, opened before a hop dials it. */
function openForkRoles(
  { forkRoleWitnesses: port }: Pick<ProveHostCore, 'forkRoleWitnesses'>,
  forkId: string,
): ProveForkRoleWitnesses {
  switch (port.kind) {
    case 'bound':
      return port.open(forkId)
    case 'unavailable':
      return { witnesses: port, close: () => undefined }
    default:
      return assertNever(port, 'ProveForkRoleWitnessPort')
  }
}

/** Commit the uncommitted round to `fork`, which no round dialed before. */
export function installProveFork(
  core: Pick<AutoForkCore, 'onCounter' | 'targetOrigin' | 'forkRoleWitnesses'>,
  { fork: ledger, hostClock }: Pick<AutoForkRound, 'fork' | 'hostClock'>,
  { fork, s0Epoch }: Extract<ForkCheckout, { kind: 'forked' }>,
  entry: 'auto' | 'explicit',
): ForkHopDial {
  const dial = forkHopDialOf('probe', fork, core.targetOrigin, s0Epoch)
  enterForkSentinels(ledger.sentinels, fork, core.onCounter)
  ledger.send(
    On.ProofForkInstalled({
      ...{ entry, fork, dial, installedAt: hostClock.tick, peers: fork.oobPeers },
      roles: openForkRoles(core, fork.forkId),
      epochs: new OriginStateEpochLedger(n => core.onCounter?.(n)),
    }),
  )
  core.onCounter?.(`${FORK_COUNTER}.checked_out`)
  if (entry === 'auto') core.onCounter?.(`${FORK_COUNTER}.prove_auto_checked_out`)
  return dial
}

/** The fork dial the round is already committed to, if any (`null`: `roundHopDialOf` decides). */
function committedDialOf(
  ledger: RoundForkLedger,
  onTarget: boolean,
): Result<ForkHopDial | null, CopyDialRefusal> {
  const { universe } = ledger
  switch (universe.kind) {
    case 'prove_auto_fork':
    case 'fork_settling':
      return onTarget ? ok(universe.dial) : refuseOffTarget(ledger)
    case 'uncommitted':
    case 'live':
    case 'fork_scope':
    case 'twins_live':
    case 'explore_fork':
    case 'fork_spent':
      return ok(null)
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/**
 * The fork dial of a proof-round hop to `origin`, checking the round's fork out on its first canonical-origin hop
 * (module doc). `null`: the round has no auto-fork for this hop, so `roundHopDialOf` resolves it off the ledger.
 * A round that should have a copy and gets none is a {@link CopyDialRefusal}, never `null`.
 */
export async function proveAutoForkDialOf(
  core: AutoForkCore & LiveSensorCore & Pick<ProveHostCore, 'allowedOrigins'>,
  state: AutoForkRound & LiveSensorRound & Pick<RoundState, 'exchanges' | 'earlierRounds'>,
  origin: string,
): Promise<Result<ForkHopDial | null, CopyDialRefusal>> {
  const ledger = state.fork
  const onTarget = origin === new URL(core.targetOrigin).origin
  if (hostForked(ledger)) {
    const sensor = await forkedSensorOf(core, state)
    if (sensor !== null) return refuseLiveSensor(core, ledger, sensor)
  }
  if (onTarget && ledger.raceTwins.kind === 'off_target') {
    core.onCounter?.(`${FORK_COUNTER}.race_twin_live_refused`)
    // Only the second origin kept this round live: twins on forks can race the target, unless a live sensor must see it.
    if (liveSensorOf(core, state) === null && reachedSecondOrigin(core, state))
      ledger.raceTwins.replayable = true
    return err({ kind: 'race_needs_copies' })
  }
  if (ledger.universe.kind !== 'uncommitted') return committedDialOf(ledger, onTarget)
  const { plan } = ledger.universe
  switch (plan.kind) {
    case 'shared_recon_readonly':
      await attestUnforkable(core, state)
      return ok(null)
    case 'fork_released':
      return err({ kind: 'copy_given_back', round: 'proof' })
    case 'fork_on_first_hop':
    case 'fork_checkout':
      break
    default:
      return assertNever(plan, 'RoundForkPlan')
  }
  if (!autoForkPending(ledger)) {
    // The round already observed the live universe, or its first hop goes where no fork is served.
    const listedLive = ledger.sentinels.planted.some(tree => tree.snapshots.length > 0)
    const sensor = liveSensorOf(core, state)
    if (sensor !== null) core.onCounter?.(`${FORK_COUNTER}.prove_auto_live_sensor.${sensor}`)
    if (!onTarget || listedLive || sensor !== null) {
      pinCanonicalRound(ledger)
      return ok(null)
    }
  } else if (!onTarget) return refuseOffTarget(ledger)
  const out = await roundCheckout(core, state)
  const failsClosed =
    out.kind !== 'forked' &&
    (refusalKeepsOffLive(out) ||
      effectiveRoundSignal(state.signal).aborted ||
      (lostItsCopies(out)
        ? state.earlierRounds.some(round => round.onFork)
        : await targetProvenForkable(core, state)))
  // Re-read: a concurrent hop or `kovo.fork` entry may have committed the round, or its end released it, meanwhile.
  const now: RoundForkLedger = state.fork
  if (now.universe.plan.kind === 'fork_released')
    return err({ kind: 'copy_given_back', round: 'proof' })
  if (now.universe.kind !== 'uncommitted') return committedDialOf(now, onTarget)
  if (out.kind === 'forked') return ok(installProveFork(core, state, out, 'auto'))
  core.onCounter?.(`${FORK_COUNTER}.unavailable`)
  if (failsClosed) return err({ kind: 'no_copy', failure: out.failure })
  if (now.universe.plan.kind === 'fork_checkout') {
    // Concurrent first hops share one checkout: the hop that pins the round names the (redacted) cause once.
    core.onCounter?.(`${FORK_COUNTER}.prove_auto_live_fallback`)
    if (out.kind === 'failed')
      console.warn(
        `[coding-prove] proof round runs live, no fork was ever proven: ${checkoutFailureText(out.failure)}`,
      )
    pinCanonicalRound(now, out.kind === 'unforkable' ? out.witness : null)
  }
  return ok(null)
}

/**
 * An explicit `kovo.fork(fn)` of a proof round: `run` on the round's one fork, checking it out when no hop has yet.
 * Nested and repeated calls reach the same fork, and hops after the callback stay on it.
 */
export async function runInProveFork(
  core: AutoForkCore,
  state: AutoForkRound & Pick<RoundState, 'exchanges'>,
  run: () => Promise<unknown>,
): Promise<unknown> {
  const ledger = state.fork
  if (ledger.universe.kind === 'uncommitted' && state.exchanges.length === 0) {
    if (ledger.universe.plan.kind === 'fork_released')
      throw unavailable('kovo.fork', FORK_RELEASED, KOVO_FORK_USAGE)
    const out = await roundCheckout(core, state)
    const now: RoundForkLedger = state.fork
    if (now.universe.plan.kind === 'fork_released')
      throw unavailable('kovo.fork', FORK_RELEASED, KOVO_FORK_USAGE)
    if (out.kind !== 'forked') {
      // The script asked for isolation: no later hop of a round that caught this refusal reaches the live target.
      if (now.universe.kind === 'uncommitted') now.send(On.ForkLost())
      core.onCounter?.(`${FORK_COUNTER}.unavailable`)
      const why = checkoutFailureText(out.failure)
      throw unavailable('kovo.fork', `fork_unavailable — ${why}`, KOVO_FORK_USAGE)
    }
    if (now.universe.kind === 'uncommitted') installProveFork(core, state, out, 'explicit')
  }
  const { universe, raceTwins, sibling } = state.fork
  // A race replay pass, or a harmless sibling's, runs the whole script on its twin's own fork: `kovo.fork` joins it.
  const wholeScript = raceTwins.kind === 'replaying' || sibling.kind === 'harmless_sibling'
  if (wholeScript && universe.kind === 'fork_scope') return run()
  switch (universe.kind) {
    case 'prove_auto_fork':
    case 'fork_settling':
      state.fork.send(On.JoinedByScript())
      return run()
    case 'fork_scope':
    case 'twins_live':
    case 'fork_spent':
      throw forkMisuse(
        'kovo.fork',
        'fork_nested — the round already entered its one fork scope',
        KOVO_FORK_USAGE,
      )
    case 'uncommitted':
    case 'live':
    case 'explore_fork':
      throw forkMisuse('kovo.fork', FORK_AFTER_FIRST_HOP, KOVO_FORK_USAGE, 'fork_scope_unsupported')
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}
