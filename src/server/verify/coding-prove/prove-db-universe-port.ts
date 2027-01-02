/**
 * Which lab DB snapshot port a round's DB brackets read (`layer: verify`; Seam Edge `E12` consumer side). CF-01 fork
 * isolation: a round's brackets read ONLY the universe its wire is committed to (`roundDbUniverseOf`): the run's live
 * lab DB for a canonical round, the probe fork's OWN databases (`ProveForkUniverse.dbSnapshots`, bound over the fork's
 * connections) for a forked proof round from its first hop through its settlement, and nothing for any other fork
 * (explore, twins, ablation siblings, a released fork): no read ever pairs a fork's wire with the live DB, or one
 * fork's wire with another fork's rows. A fork bracket opening with no fork port is counted and opens nothing.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbBracketQuiesce } from './prove-db-bracket-scope.ts'
import { heldSnapshotPort, type BoundDbSnapshotPort } from './prove-db-snapshot-hold.ts'
import {
  changedTablesOf,
  type DbMutationDeltaInput,
} from '../../runtime/lab/lab-db-mutation-delta.ts'
import { roundDbUniverseOf, roundUniverseUseOf, type HopDial } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { DbBracketPhase } from './prove-db-bracket-ledger.ts'
import type { RoundState } from './prove-round-state.ts'

type BracketPortCore = Pick<ProveHostCore, 'dbSnapshots' | 'onCounter'>
const boundOf = (port: ProveHostCore['dbSnapshots']) => (port.kind === 'bound' ? port : null)

/**
 * The bound snapshot port of the universe the round's wire is committed to (`null`: none, nothing is bracketed): the
 * run's live lab DB for a canonical round, the probe fork's OWN databases for a `kovo.fork` proof round (CF-01: a fork
 * round never reads the live DB), none for any other fork. Every bracket read resolves its port here, and every read
 * of the returned port pauses the round clock (`heldSnapshotPort`).
 */
export function boundSnapshotPort(
  core: BracketPortCore,
  state: Pick<RoundState, 'fork' | 'clock'>,
): BoundDbSnapshotPort | null {
  const port = universePortOf(core, state)
  return port === null ? null : heldSnapshotPort(core, state.clock, port)
}

function universePortOf(core: BracketPortCore, state: Pick<RoundState, 'fork'>) {
  const db = roundDbUniverseOf(state.fork)
  switch (db.kind) {
    case 'canonical':
      return boundOf(core.dbSnapshots)
    case 'probe_fork':
      return boundOf(db.port)
    case 'none':
      return null
    default:
      return assertNever(db, 'RoundDbUniverse')
  }
}

/**
 * Why a fork's bracket opening found no fork DB port to read: the round's own probe fork has no readable databases
 * (`port_unavailable`), or the hop or round is on a fork no bracket reads (`not_probe_fork`).
 */
type ForkUnbracketedCause = 'port_unavailable' | 'not_probe_fork'

/** Counts a fork opening that reads nothing, by cause (it never falls back to the live DB). */
function forkUnbracketed(core: BracketPortCore, cause: ForkUnbracketedCause): null {
  core.onCounter?.(`coding_prove.db_bracket.fork_unbracketed.${cause}`)
  return null
}

/**
 * The snapshot port a bracket opened on a hop dialing `dial` reads (`null`: open no bracket): a canonical hop of a live
 * round reads the live DB; a probe-fork hop reads that fork's own port (only while it is the round's probe fork);
 * every other fork hop (explore, twins, ablation siblings) opens none. Every bracket opening reads its port here.
 */
export function snapshotPortOn(
  core: BracketPortCore,
  state: Pick<RoundState, 'fork'>,
  dial: HopDial,
) {
  const db = roundDbUniverseOf(state.fork)
  switch (dial.kind) {
    case 'canonical':
      return db.kind === 'canonical' ? boundOf(core.dbSnapshots) : null
    case 'fork': {
      const own =
        db.kind === 'probe_fork' && dial.role === 'probe' && db.forkId === dial.fork.forkId
      if (!own) return forkUnbracketed(core, 'not_probe_fork')
      return boundOf(db.port) ?? forkUnbracketed(core, 'port_unavailable')
    }
    default:
      return assertNever(dial, 'HopDial')
  }
}

/** {@link snapshotPortOn} for a bracket a round opens at settlement, whose hops ride the round's own universe. */
export function snapshotPortOfRound(
  core: BracketPortCore,
  state: Pick<RoundState, 'fork' | 'clock'>,
) {
  const port = boundSnapshotPort(core, state)
  if (port !== null || roundUniverseUseOf(state.fork) !== 'fork') return port
  const onProbeFork = roundDbUniverseOf(state.fork).kind === 'probe_fork'
  return forkUnbracketed(core, onProbeFork ? 'port_unavailable' : 'not_probe_fork')
}

/** The probe a witness is sealed for, and whether a control write sent in `(s0PreControl, s1PreProbe)` may have landed. */
interface WitnessedProbe {
  readonly exchangeId: string
  readonly controlWrites: 'all_refused' | 'may_have_landed'
}

/**
 * Council 2 M6 (Seam Edge `E12`): seal the probe's `(s1PreProbe, s2PostProbe)` row delta as the run's
 * `HostDbMutationWitness` (`core.dbMutationWitnesses`), in the universe the bracket read. A
 * probe fork is always a fresh zero-traffic checkout and its sole client (`clean_s0_heap`, `sole_client_fork`); the
 * canonical lab's app heap served the whole run, so its delta is never `clean_s0_heap`, and it is sealed only when
 * the broker attests the origin quiesced over the bracket so far (`quiesce`, read only for a canonical round). A window
 * whose reads are not whole seals nothing. Nor does an empty delta after a control's write of the same bytes moved a
 * row (`masked_by_control`): the probe had nothing left to change, which is no evidence it was a no-op. Any other
 * movement in the control window stays in `ambientTables`, whoever caused it.
 */
export function sealRoundMutationWitness(
  core: Pick<ProveHostCore, 'dbMutationWitnesses' | 'onCounter'>,
  state: Pick<RoundState, 'fork' | 'dbRowSnapshots'>,
  probe: WitnessedProbe,
  quiesce: () => Pick<DbBracketQuiesce, 'originQuiesce'>,
): void {
  const fact = (phase: DbBracketPhase) =>
    state.dbRowSnapshots.snapshots.find(s => s.phase === phase)?.fact
  const [s0, pre, post] = (['s0PreControl', 's1PreProbe', 's2PostProbe'] as const).map(fact)
  const ambientTables = s0 === undefined || pre === undefined ? null : changedTablesOf(s0, pre)
  const db = roundDbUniverseOf(state.fork)
  const count = (outcome: string) => core.onCounter?.(`coding_prove.db_mutation_witness.${outcome}`)
  if (pre === undefined || post === undefined || ambientTables === null) return count('unsealed')
  const moved = ambientTables.length > 0 && probe.controlWrites === 'may_have_landed'
  if (moved && changedTablesOf(pre, post)?.length === 0) return count('masked_by_control')
  const sealed = sealedUniverseOf(db, quiesce)
  if (typeof sealed === 'string') return count(sealed)
  const witness = core.dbMutationWitnesses.seal({
    probeExchangeId: probe.exchangeId,
    ...sealed,
    pre,
    post,
    ambientTables,
  })
  state.dbRowSnapshots.mutationWitness = witness
  count(`sealed.${witness.capture.kind}`)
}

/** Which universe a witness is sealed in, and its isolation and attribution (a string: why none is sealed). */
function sealedUniverseOf(
  db: ReturnType<typeof roundDbUniverseOf>,
  quiesce: () => Pick<DbBracketQuiesce, 'originQuiesce'>,
): Pick<DbMutationDeltaInput, 'universe' | 'stateIsolation' | 'attribution'> | string {
  switch (db.kind) {
    case 'canonical':
      if (quiesce().originQuiesce.kind !== 'broker_origin_quiesced') return 'unquiesced'
      return {
        universe: { kind: 'canonical' },
        stateIsolation: 'db_reset_dirty_heap',
        attribution: 'quiesced_canonical',
      }
    case 'probe_fork':
      return {
        universe: { kind: 'fork', forkId: db.forkId },
        stateIsolation: 'clean_s0_heap',
        attribution: 'sole_client_fork',
      }
    case 'none':
      return 'unsealed'
    default:
      return assertNever(db, 'RoundDbUniverse')
  }
}
