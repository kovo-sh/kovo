/**
 * The round fork ledger (`RoundState.fork`, `layer: verify`): the one owner of the universe a round's wire is committed to
 * ({@link RoundUniverseState}, whose transitions are in `prove-round-universe-machine.ts`), beside the round's recorded
 * fork scopes. Every reader switches on `kind` with `assertNever`; only {@link RoundForkLedger.send} changes the state.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { templateIdOf, type CheckedOutForkEntropy } from '../../core/ports/fork-entropy.ts'
import type { ForkHopSession, RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { isErr } from '../../core/fx/result.ts'
import { take } from '../../interlock/machine.ts'
import type { ColdRestartAttestation } from '../../kernel/index.ts'
import type { RoundPrewriteTwins } from './prove-browser-exec-twin-controls.ts'
import type { ForkRows } from './prove-fork-rows.ts'
import {
  copySiteOf,
  newForkSentinelLedger,
  type ForkSentinelLedger,
  type RoundMarkerSite,
} from './prove-fork-sentinel.ts'
import type {
  ProveDbSnapshotPort,
  ProveForkUniverse,
  ProveRoleWitnessPort,
} from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  asksForLive,
  CANONICAL_FORK_PLAN,
  openUniverse,
  roundUniverse,
  type On,
  type RoundForkPlan,
  type RoundUniverseState,
} from './prove-round-universe-machine.ts'
import type { ProveTwinRun, ProveTwinUniverse } from './prove-sealed-round-facts.ts'
import type { ProveStatementJournalPort } from './prove-statement-probe.ts'

/** The fork role one `kovo.prove({ twins })` twin rides: a race burst / serial twin, or a prerequisite sibling. */
export type TwinForkRole = 'race_parallel' | 'race_serial' | 'twin_sibling'

/**
 * What a fork-dialed exchange was: an auto-forked explore round hop, a probe-fork hop (its chain ablation decoys
 * included), or a `kovo.prove({ twins })` twin hop.
 */
export type ForkScopeRole = 'explore' | 'probe' | TwinForkRole

/** A hop dial that reaches one host-checked-out fork universe. */
export interface ForkHopDial {
  readonly kind: 'fork'
  readonly role: ForkScopeRole
  readonly fork: RuntimeForkDial
}

/** The dial of a copy the round's state knows by its dial alone, so the dial says where that copy keeps its markers. */
export interface CopyDial extends ForkHopDial {
  readonly fsSentinel: ProveForkUniverse['fsSentinel']
}

/** Where one prepared hop's socket dials: the live target, or one host-checked-out fork universe. */
export type HopDial = { readonly kind: 'canonical' } | ForkHopDial

export const CANONICAL_DIAL: HopDial = Object.freeze({ kind: 'canonical' })

/** The dial of `fork` as `role`: its loopback forwarder, serving the canonical target origin. */
export const forkHopDialOf = (
  role: ForkScopeRole,
  fork: Pick<ProveForkUniverse, 'forkId' | 'origin' | 'entropy'>,
  targetOrigin: string,
  s0Epoch: RuntimeForkDial['s0Epoch'],
): ForkHopDial => ({
  kind: 'fork',
  role,
  fork: {
    forkId: fork.forkId,
    loopbackOrigin: fork.origin,
    canonicalOrigin: new URL(targetOrigin).origin,
    s0Epoch,
    templateId: templateIdOf(fork.entropy),
  },
})

/** {@link forkHopDialOf}, with where the copy keeps its markers. */
export const copyDialOf = (
  role: ForkScopeRole,
  fork: Pick<ProveForkUniverse, 'forkId' | 'origin' | 'entropy' | 'fsSentinel'>,
  targetOrigin: string,
  s0Epoch: RuntimeForkDial['s0Epoch'],
): CopyDial => ({
  ...forkHopDialOf(role, fork, targetOrigin, s0Epoch),
  fsSentinel: fork.fsSentinel,
})

/** One recorded round exchange that dialed a fork. */
export interface ForkScopedExchange {
  readonly exchangeId: string
  readonly forkId: string
  readonly s0Epoch: RuntimeForkDial['s0Epoch']
  readonly role: ForkScopeRole
  /** The session the broker says it rode. */
  readonly session: ForkHopSession
}

/** The session of a fork exchange whose channel reports none (a WebSocket upgrade, a browser's own wire). */
export const UNREAD_FORK_SESSION: ForkHopSession = Object.freeze({
  kind: 'unattested',
  reason: 'channel_unread',
})

/** One run of a twin's setup: what it returned, what it sent, and the fork's rows right before it. */
export interface TwinSetupRun {
  readonly value: unknown
  readonly recorded: readonly RecordedProveExchange[]
  readonly before: ForkRows
}

/**
 * The twins a met race runs as, derived from its burst pass: `race_2` = the burst and one serial twin, `race_mutual_3` =
 * the burst and both serial orders (two distinct operations that may exclude each other).
 */
export type RaceTwinPlan = 'race_2' | 'race_mutual_3'

/** One running pass of a race replay, wholly on its own fork. */
export interface RaceTwinPass {
  readonly index: number
  readonly universe: ProveTwinUniverse
  /** The snapshot port over the pass's own fork (`runTwinForks`). */
  readonly db: ProveDbSnapshotPort
  /** The fork's rows at its checkout, before the script started. */
  readonly checkout: ForkRows
  /** The pass reached its race: from here on every hop stays on its fork ({@link SecondOriginHops}). */
  racing: boolean
  /** The last setup the pass's script ran (`null`: none completed yet); the pass's twin starts from it. */
  setup: TwinSetupRun | null
}

/**
 * Where a race replay's hops to a second approved origin go. `refused`: every hop of the replay stays on forks, so the twins
 * share nothing. `live`: no fork holds a copy of that origin, so a pass reaches the live one until its race starts (a
 * single-use ticket the target then redeems). The twins share that origin's state, so the serial ones run first.
 */
export type SecondOriginHops = 'refused' | 'live'

/**
 * The round's whole-round race replay. `demanded`: a race was met that only twins on their own forks can run, so
 * the runner replays the round. `replaying`: this round is that replay; its script runs once per race twin
 * (`prove-twin-race.ts` `runRaceTwinPasses`), `pass` is the running one (`null`: between passes), `runs` the twins so far
 * and `plan` the twins the burst pass called for (`null` until that pass ended).
 * `off_target`: live twins of a forkable target are running, so no hop of theirs may reach that target's own origin;
 * `replayable` once one was refused that a replay with live second-origin hops can carry.
 */
export type RaceTwinReplay =
  | { readonly kind: 'none' }
  | { readonly kind: 'demanded'; readonly secondOrigin: SecondOriginHops }
  | { readonly kind: 'off_target'; replayable: boolean }
  | {
      readonly kind: 'replaying'
      readonly secondOrigin: SecondOriginHops
      pass: RaceTwinPass | null
      readonly runs: ProveTwinRun[]
      plan: RaceTwinPlan | null
    }

/** Why the harmless pass of a sibling replay left no clean twin (each ends the replay: its round's rejection stands). */
export type SiblingReplayFailure =
  | 'sibling_script_failed'
  | 'sibling_write_missing'
  | 'sibling_page_unrendered'
  | 'sibling_fired'
  | 's0_epoch_unread'

/** The clean twins a harmless pass rendered, and the fork of `S_0` it rendered them on. */
export interface SiblingTwins {
  readonly prewrite: RoundPrewriteTwins
  readonly forkId: string
  readonly s0Epoch: NonNullable<RuntimeForkDial['s0Epoch']>
}

/**
 * The round's place in a harmless-sibling replay (`prove-browser-exec-sibling-pass.ts`). `demanded`: a stored execution
 * lacked only its clean twin, so the runner replays the round. `harmless_sibling`: this round stores a harmless record and
 * renders it; `nonces` are the ones its pages were armed with, in mint order. `nonce_probe`: this round runs the script
 * unchanged under those nonces, judged against `twins`.
 */
export type SiblingReplayPass =
  | { readonly kind: 'none' }
  | { readonly kind: 'demanded' }
  | {
      readonly kind: 'harmless_sibling'
      readonly nonces: string[]
      outcome:
        | { readonly kind: 'captured'; readonly twins: SiblingTwins }
        | { readonly kind: 'failed'; readonly reason: SiblingReplayFailure }
    }
  | { readonly kind: 'nonce_probe'; readonly nonces: string[]; readonly twins: SiblingTwins }

/**
 * What `kovo.coldRestart()` did to the round's fork (`prove-cold-restart.ts`). `unfinished`: the host asked for a restart
 * and cannot attest that it completed, so nothing the fork answers after it may settle.
 */
export type RoundColdRestart =
  | { readonly kind: 'none' }
  | { readonly kind: 'unfinished'; readonly detail: string }
  | { readonly kind: 'restarted'; readonly attestation: ColdRestartAttestation }

/**
 * The round's fork ledger (`RoundState.fork`): the universe its wire is committed to, and which recorded exchanges
 * dialed a fork. A round that enters a fork runs its WHOLE wire on forks: the entry must precede the round's first
 * exchange, and once used, no hop of the round (a later script hop, a host settlement replay or cleanup) dials the live
 * target again, so no host arm ever pairs a fork exchange with a live one.
 */
export interface RoundForkLedger {
  /** The universe the round is committed to, and its fork plan. */
  readonly universe: RoundUniverseState
  /** The only way to change {@link universe}; an event the state refuses is a bug of ours, so it throws. */
  readonly send: (event: On) => void
  readonly scopes: ForkScopedExchange[]
  /** A plane only the live target serves was refused because the host auto-forked this proof round. */
  readonly canonicalDemanded: boolean
  /**
   * `independent_only`: the round read a host-bound sensor, or replays one whose sensor could not reach its clone.
   * `restartable_container`: the round restarts its fork, or replays one whose fork had no container to restart.
   */
  boot: 'by_need' | 'independent_only' | 'restartable_container'
  /** The one cold restart of the round's fork ({@link RoundColdRestart}). */
  coldRestart: RoundColdRestart
  /** The entropy of every fork the lab served this round, in checkout order. */
  readonly served: CheckedOutForkEntropy[]
  /** The round's whole-round race replay ({@link RaceTwinReplay}). */
  raceTwins: RaceTwinReplay
  /** The round's place in a harmless-sibling replay ({@link SiblingReplayPass}). */
  sibling: SiblingReplayPass
  /** The FS sentinels the round planted (`prove-fork-sentinel.ts`); {@link roundMarkerSiteOf} says where they are. */
  readonly sentinels: ForkSentinelLedger
  /** Run `reach` on the VM clone the round dials now, and on each one it dials later, as it is dialed. */
  readonly onEachClone: (reach: (cloneId: string) => void) => void
}

/** The VM clone a new hop of the round dials now (`null`: the live target, or a fork the host engine booted). */
export function dialedCloneOf(fork: Pick<RoundForkLedger, 'universe'>): string | null {
  const dial = activeDialOf(fork)
  return dial.kind === 'fork' && dial.fork.templateId !== null ? dial.fork.forkId : null
}

/** A fresh round fork ledger on the canonical dial, opening with `plan`. */
export const newRoundForkLedger = (plan: RoundForkPlan): RoundForkLedger => {
  let now = openUniverse(plan)
  const reaches: ((cloneId: string) => void)[] = []
  return {
    get universe() {
      return now
    },
    send: event => {
      const left = dialedCloneOf({ universe: now })
      const end = take(now, roundUniverse.decide(now, event), to => void (now = to))
      if (isErr(end)) throw new Error(`round universe ${now.kind}: ${event.kind} ${end.error}`)
      const clone = dialedCloneOf({ universe: now })
      if (clone !== null && clone !== left) for (const reach of reaches) reach(clone)
    },
    get canonicalDemanded() {
      return asksForLive(now)
    },
    scopes: [],
    boot: 'by_need',
    coldRestart: { kind: 'none' },
    served: [],
    raceTwins: { kind: 'none' },
    sibling: { kind: 'none' },
    sentinels: newForkSentinelLedger(),
    onEachClone: reach => {
      reaches.push(reach)
      const clone = dialedCloneOf({ universe: now })
      if (clone !== null) reach(clone)
    },
  }
}

/** A ledger for a round state no fork universe backs (`newRoundExecLedgers`): shared recon custody. */
export const newSharedRoundForkLedger = (): RoundForkLedger =>
  newRoundForkLedger(CANONICAL_FORK_PLAN)

/** Where a new hop of the round dials now (the canonical dial unless a fork dial is active). */
export function activeDialOf({ universe }: Pick<RoundForkLedger, 'universe'>): HopDial {
  switch (universe.kind) {
    case 'fork_scope':
    case 'explore_fork':
    case 'prove_auto_fork':
    case 'fork_settling':
      return universe.dial
    case 'uncommitted':
    case 'live':
    case 'twins_live':
    case 'fork_spent':
      return CANONICAL_DIAL
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/** Whether a hop of the running replay pass to a second approved origin reaches that live origin. */
export const secondOriginLive = ({ raceTwins }: Pick<RoundForkLedger, 'raceTwins'>): boolean =>
  raceTwins.kind === 'replaying' &&
  raceTwins.secondOrigin === 'live' &&
  raceTwins.pass?.racing === false

/** Which universe the round committed its wire to: none yet, the live target, or a fork. */
export type RoundUniverseUse = 'none' | 'live' | 'fork'

export function roundUniverseUseOf({
  universe,
}: Pick<RoundForkLedger, 'universe'>): RoundUniverseUse {
  switch (universe.kind) {
    case 'uncommitted':
      return 'none'
    case 'live':
    case 'twins_live':
      return 'live'
    case 'fork_scope':
    case 'explore_fork':
    case 'prove_auto_fork':
    case 'fork_settling':
    case 'fork_spent':
      return 'fork'
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/** Whether every hop of the round dialed a lab copy: it was served one, and no race pass reached a second origin live. */
export const ranOnCopiesOnly = (fork: RoundForkLedger): boolean =>
  roundUniverseUseOf(fork) === 'fork' &&
  fork.served.length > 0 &&
  !(fork.raceTwins.kind === 'replaying' && fork.raceTwins.secondOrigin === 'live')

/**
 * Whether a twins scope, or an explore round's `kovo.fork`, is open (a nested entry refuses). It never says which
 * universe the scope runs on: a `twins_live` scope is on the live target ({@link livePlaneOf}).
 */
export function forkEntryOpen({ universe }: Pick<RoundForkLedger, 'universe'>): boolean {
  return universe.kind === 'fork_scope' || universe.kind === 'twins_live'
}

/**
 * What a plane only the live target serves meets in the round now. `on_live`: the open twins scope already runs there.
 * `pins_round`: the round has not forked, so the plane keeps it live. `round_forked`: the round's auto-fork is dialed, or
 * its checkout is in flight (a failed one frees the round). `scope_forked`: a fork scope is open or spent.
 */
export type LivePlane = 'on_live' | 'pins_round' | 'round_forked' | 'scope_forked'

export function livePlaneOf({ universe }: Pick<RoundForkLedger, 'universe'>): LivePlane {
  switch (universe.kind) {
    case 'twins_live':
      return 'on_live'
    case 'uncommitted':
    case 'live':
      return universe.plan.kind === 'fork_checkout' ? 'round_forked' : 'pins_round'
    case 'prove_auto_fork':
    case 'fork_settling':
    case 'explore_fork':
      return 'round_forked'
    case 'fork_scope':
    case 'fork_spent':
      return 'scope_forked'
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/**
 * The DB snapshot port of the universe the round's wire is committed to (CF-01: a fork round never reads the live lab
 * DB). `canonical`: the run's live port serves the round. `probe_fork`: the proof round's ONE fork (from its first
 * hop or `kovo.fork` entry through its settlement) serves it through the fork's own port. `none`: every other fork
 * universe (explore, twins, a released fork), whose rows no bracket may pair with its wire.
 */
export type RoundDbUniverse =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'probe_fork'; readonly forkId: string; readonly port: ProveDbSnapshotPort }
  | { readonly kind: 'none' }

const NO_DB_UNIVERSE: RoundDbUniverse = Object.freeze({ kind: 'none' })

export function roundDbUniverseOf({
  universe,
}: Pick<RoundForkLedger, 'universe'>): RoundDbUniverse {
  switch (universe.kind) {
    case 'uncommitted':
    case 'live':
    case 'twins_live':
      return { kind: 'canonical' }
    case 'prove_auto_fork':
    case 'fork_settling':
      return { kind: 'probe_fork', forkId: universe.fork.forkId, port: universe.fork.dbSnapshots }
    case 'fork_scope':
    case 'explore_fork':
    case 'fork_spent':
      return NO_DB_UNIVERSE
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

const NO_ROUND_JOURNAL: ProveStatementJournalPort = Object.freeze({
  kind: 'unavailable',
  reason: 'round_fork_serves_no_journal',
})

/**
 * The statement journal of the universe the round's wire is committed to, split as {@link roundDbUniverseOf}: a live round
 * reads `live`, a proof round on a fork reads that fork's own, and neither ever stands in for the other.
 */
export function roundStatementJournalOf(
  { universe }: Pick<RoundForkLedger, 'universe'>,
  live: ProveStatementJournalPort,
): ProveStatementJournalPort {
  switch (universe.kind) {
    case 'uncommitted':
    case 'live':
    case 'twins_live':
      return live
    case 'prove_auto_fork':
    case 'fork_settling':
      return universe.fork.statementJournal
    case 'fork_scope':
    case 'explore_fork':
    case 'fork_spent':
      return NO_ROUND_JOURNAL
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

const siteOfDial = ({ fork: { forkId }, fsSentinel }: CopyDial): RoundMarkerSite =>
  copySiteOf({ forkId, fsSentinel })

/** Which world holds the round's file markers now: the lab, the copy the round is on, or none. */
export function roundMarkerSiteOf({
  universe,
}: Pick<RoundForkLedger, 'universe'>): RoundMarkerSite {
  switch (universe.kind) {
    case 'uncommitted':
    case 'live':
    case 'twins_live':
      return { kind: 'lab' }
    case 'prove_auto_fork':
    case 'fork_settling':
      return copySiteOf(universe.fork)
    case 'explore_fork':
      return siteOfDial(universe.dial)
    case 'fork_scope':
      return universe.dial.kind === 'canonical' ? { kind: 'left' } : siteOfDial(universe.dial)
    case 'fork_spent':
      return { kind: 'left' }
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/**
 * The role witnesses of the universe the round's wire is committed to: a forked proof round reads its own fork's, never
 * the live target's; every other round reads `canonical`, the run's live ledger.
 */
export function roundRoleWitnessesOf(
  { universe }: Pick<RoundForkLedger, 'universe'>,
  canonical: ProveRoleWitnessPort,
): ProveRoleWitnessPort {
  switch (universe.kind) {
    case 'prove_auto_fork':
    case 'fork_settling':
      return universe.roles.witnesses
    case 'uncommitted':
    case 'live':
    case 'twins_live':
    case 'fork_scope':
    case 'explore_fork':
    case 'fork_spent':
      return canonical
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}
