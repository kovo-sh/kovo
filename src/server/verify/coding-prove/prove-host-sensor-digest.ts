/**
 * What the host's four physical sensors saw in one round (`layer: verify`): out-of-band callbacks, browser script
 * execution, the planted file sentinel, and the probe's database row changes. These are the only outcomes the HTTP
 * transcript cannot show, so nothing the transcript already answers belongs here. A digest is an observation: it reads
 * sealed host records, sends nothing and never confirms.
 *
 * Each sensor names what it saw. An effect the host cannot tie to one exchange, or to another principal's row, has its own
 * arm (`landed_unattributed`, `mutated_unattributed`): it is never reported as silence, nor credited.
 */
import type {
  ExploreOobCredit,
  ExploreSensorFacts,
  HostSensorDigest,
  NonEmpty,
  OobSensorHit,
} from '../../core/ports/host-sensor-digest.ts'
import type { HostDbMutationWitness, RowOwnerCustody } from '../../host-db-snapshot-log.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import {
  type OobCustodySnapshot,
  type OobTargetScope,
  peerAttestationAdmits,
} from './oob/custody-snapshot.ts'
import { roundTargetScopeOf } from './oob/fork-target-scope.ts'
import { carriedMints } from './oob/trigger-lineage.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { roundDbUniverseOf, type RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { type FsSentinelRecord, nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, type ProveOobCallback, type ProveOobMint } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundState,
} from './prove-round-state.ts'
import {
  countDegradedSensor,
  dbPlaneNameOf,
  degradedProvisionedSensorsOf,
  type DbPlaneReading,
  type OobPlaneReading,
} from './prove-sensor-readiness.ts'

/** One recorded exchange, with the host mints its request carried in plaintext. */
export type SensedExchange = Pick<
  RecordedProveExchange,
  'exchangeId' | 'actorPersona' | 'responseBody'
> & {
  readonly sentPlaintexts: ReadonlySet<string>
}

/** The sealed host records one digest reads. */
export interface HostSensorReadings {
  readonly exchanges: readonly SensedExchange[]
  readonly oob: {
    readonly mints: readonly ProveOobMint[]
    /** The broker's custody of those mints; `null`: no broker backs the round. */
    readonly custody: Pick<
      OobCustodySnapshot,
      'runId' | 'targetScope' | 'callbacksOn' | 'custodyOf'
    > | null
    /** The round's exchanges as the run's fact log holds them: which request carried which mint. */
    readonly facts: readonly Readonly<HostExchangeFact>[]
  }
  readonly browser: {
    readonly nonces: readonly Pick<BrowserExecNonceMintRecord, 'nonce'>[]
    readonly navigations: readonly Pick<
      BrowserAttestationRecord,
      'navigationId' | 'attestationNonce' | 'callbackCount'
    >[]
  }
  readonly fsSentinels: readonly Pick<FsSentinelRecord, 'secret' | 'snapshots'>[]
  /** The probe's sealed row delta; `null`: the round sealed none. */
  readonly dbMutation: Pick<
    HostDbMutationWitness,
    'probeExchangeId' | 'ambientTables' | 'capture'
  > | null
}

const nonEmpty = <T>([first, ...rest]: readonly T[]): NonEmpty<T> | null =>
  first === undefined ? null : [first, ...rest]

/** The round's live mints: an inert one is the control, so its callback is no effect of the probe. */
const liveMintsOf = ({ oob }: HostSensorReadings): readonly ProveOobMint[] =>
  oob.mints.filter(m => m.carrier !== 'inert')

/** Whose callbacks count as the target's on one live mint, given the run's own (live) scope. */
type MintScopeOf = (live: OobTargetScope, mint: ProveOobMint) => OobTargetScope

const carriersOf = (mint: ProveOobMint, facts: HostSensorReadings['oob']['facts']) =>
  facts.filter(f => carriedMints([mint], f).length > 0)

/** The callbacks on `mint`, split by whether their peer is the target the mint's scope names. */
function callbacksBySender(
  custody: NonNullable<HostSensorReadings['oob']['custody']>,
  mint: ProveOobMint,
  scopeOf: MintScopeOf,
): { readonly admitted: number; readonly unadmitted: number } {
  const scope = scopeOf(custody.targetScope, mint)
  const isTarget = ({ peerAttestation }: ProveOobCallback): boolean =>
    peerAttestationAdmits(peerAttestation, custody.runId, scope)
  const callbacks = custody.callbacksOn([mint.token])
  const admitted = callbacks.filter(isTarget).length
  return { admitted, unadmitted: callbacks.length - admitted }
}

function oobOf(readings: HostSensorReadings, scopeOf: MintScopeOf): HostSensorDigest['oob'] {
  const { oob } = readings
  const { custody } = oob
  const live = liveMintsOf(readings)
  if (live.length === 0 || custody === null) return { kind: 'none' }
  const landed = live.filter(m => callbacksBySender(custody, m, scopeOf).admitted > 0)
  if (landed.length === 0) return { kind: 'minted_silent', liveCount: live.length }
  const hits = nonEmpty(
    landed.flatMap((mint): OobSensorHit[] => {
      const [carrier, ...others] = carriersOf(mint, oob.facts)
      if (carrier === undefined || others.length > 0) return []
      const read = custody.custodyOf(mint.token)
      const receipts =
        read.kind === 'held'
          ? [...(read.custody.receipts ?? []), ...(read.custody.redirectSentinel?.receipts ?? [])]
          : []
      const tier = receipts.length > 0 ? 'broker_custody' : 'external_blind'
      return [{ exchangeId: carrier.exchangeId, tier }]
    }),
  )
  return hits === null ? { kind: 'landed_unattributed' } : { kind: 'landed', hits }
}

function browserExecOf({ browser }: HostSensorReadings): HostSensorDigest['browserExec'] {
  if (browser.nonces.length === 0) return { kind: 'none' }
  const minted = new Set(browser.nonces.map(n => n.nonce))
  const fired = browser.navigations.filter(
    n => n.callbackCount > 0 && minted.has(n.attestationNonce),
  )
  const navigationIds = nonEmpty(fired.map(n => n.navigationId))
  return navigationIds === null ? { kind: 'minted_silent' } : { kind: 'fired', navigationIds }
}

function fsSentinelOf({
  exchanges,
  fsSentinels,
}: HostSensorReadings): HostSensorDigest['fsSentinel'] {
  if (fsSentinels.length === 0) return { kind: 'none' }
  // A response to a request that carried the secret may only echo it.
  const disclosing = exchanges.filter(e =>
    fsSentinels.some(s => e.responseBody.includes(s.secret) && !e.sentPlaintexts.has(s.secret)),
  )
  const exchangeIds = nonEmpty(disclosing.map(e => e.exchangeId))
  return exchangeIds === null
    ? { kind: 'planted', hasSnapshots: fsSentinels.some(s => s.snapshots.length > 0) }
    : { kind: 'disclosed', exchangeIds }
}

function dbDiffOf({ exchanges, dbMutation }: HostSensorReadings): HostSensorDigest['dbDiff'] {
  if (dbMutation === null) return { kind: 'unavailable' }
  const { probeExchangeId, ambientTables, capture } = dbMutation
  if (capture.kind !== 'complete') return { kind: 'unavailable' }
  // A table that also changed before the probe says nothing about the probe.
  const caused = capture.rows.filter(r => !ambientTables.includes(r.table))
  if (caused.length === 0) {
    const isWhole = capture.omittedTables.length === 0 && capture.rows.length === 0
    return { kind: isWhole ? 'no_mutation' : 'unavailable' }
  }
  const probe = exchanges.find(e => e.exchangeId === probeExchangeId)
  if (probe === undefined) return { kind: 'mutated_unattributed' }
  const actor = canonicalPersonaId(probe.actorPersona)
  const isForeign = (owner: RowOwnerCustody): boolean =>
    owner.kind === 'owned' && canonicalPersonaId(owner.principal) !== actor
  return caused.some(r => isForeign(r.mutation === 'inserted' ? r.afterOwner : r.beforeOwner))
    ? { kind: 'mutated', foreignActorExchangeIds: [probeExchangeId] }
    : { kind: 'mutated_unattributed' }
}

/** The digest of one round's sealed sensor records (pure). */
export const buildHostSensorDigest = (
  readings: HostSensorReadings,
  scopeOf: MintScopeOf,
): HostSensorDigest => ({
  oob: oobOf(readings, scopeOf),
  browserExec: browserExecOf(readings),
  fsSentinel: fsSentinelOf(readings),
  dbDiff: dbDiffOf(readings),
})

/** The round's sensor records as they stand now. Reads the broker's custody once; sends nothing. */
function sensorReadingsOf(core: ProveHostCore, state: RoundState): HostSensorReadings {
  const { oobCustody, evidence } = core
  const facts = evidenceFactLog(evidence)?.orderedExchanges() ?? []
  const tokens = state.oobMints.map(m => m.token)
  const own = new Set(state.exchanges.map(e => e.exchangeId))
  const isOobRead = tokens.length > 0 && oobCustody.kind === 'bound'
  return {
    exchanges: state.exchanges.map(e => ({
      exchangeId: e.exchangeId,
      actorPersona: e.actorPersona,
      responseBody: e.responseBody,
      sentPlaintexts: new Set(e.usedHandles.flatMap(h => state.mints.get(h)?.plaintext ?? [])),
    })),
    oob: {
      mints: state.oobMints,
      custody: isOobRead ? oobCustody.snapshot(tokens, facts) : null,
      facts: facts.filter(f => own.has(f.exchangeId)),
    },
    browser: { nonces: state.browserExecNonces, navigations: state.browserAttestations },
    fsSentinels: nonAuthzMintLedgerOf(state).fsSentinels,
    dbMutation: state.dbRowSnapshots.mutationWitness,
  }
}

/** The digest of a round about to settle: its sealed facts carry it to every candidate. */
export const roundSensorDigestOf = (core: ProveHostCore, state: RoundState): HostSensorDigest =>
  buildHostSensorDigest(sensorReadingsOf(core, state), live =>
    roundTargetScopeOf(live, state.fork.universe),
  )

/** Count what each sensor of a settled round saw (`coding_prove.sensors.<sensor>.<outcome>`). Never reads the verdict. */
export function countHostSensors(core: ProveHostCore, state: RoundState): void {
  const digest = roundSensorDigestOf(core, state)
  core.onCounter?.('coding_prove.sensors.digest_sealed')
  core.onCounter?.(`coding_prove.sensors.oob.${digest.oob.kind}`)
  core.onCounter?.(`coding_prove.sensors.browser_exec.${digest.browserExec.kind}`)
  core.onCounter?.(`coding_prove.sensors.fs_sentinel.${digest.fsSentinel.kind}`)
  core.onCounter?.(`coding_prove.sensors.db_diff.${digest.dbDiff.kind}`)
}

/** The databases the round's wire was committed to, and what its write bracket read of them. */
function dbPlaneOf(core: ProveHostCore, state: RoundState): DbPlaneReading {
  const db = roundDbUniverseOf(state.fork)
  if (db.kind === 'none') return { kind: 'unprovisioned' }
  const port = db.kind === 'canonical' ? core.dbSnapshots : db.port
  if (port.kind === 'unavailable') return { kind: 'unprovisioned' }
  return {
    kind: 'provisioned',
    plane: dbPlaneNameOf(db),
    reads: state.dbRowSnapshots.snapshots.map(({ phase, fact }) => ({
      phase,
      capture: fact.capture,
    })),
  }
}

function oobPlaneOf(readings: HostSensorReadings): OobPlaneReading {
  const { custody } = readings.oob
  if (custody === null) return { kind: 'unprovisioned' }
  const liveMints = liveMintsOf(readings).map(m => custody.custodyOf(m.token))
  return { kind: 'provisioned', targetScope: custody.targetScope, liveMints }
}

/**
 * Count every provisioned plane a proof round asked that could not answer, however the round ended. Runs while the round
 * still holds its fork. Statement journals and fork sentinel mounts are counted where the host reads them.
 */
export function countDegradedSensors(core: ProveHostCore, state: RoundState): void {
  const db = dbPlaneOf(core, state)
  const oob = oobPlaneOf(sensorReadingsOf(core, state))
  for (const d of degradedProvisionedSensorsOf({ db, oob })) countDegradedSensor(core.onCounter, d)
}

type ForkDialed = Pick<RoundForkLedger, 'scopes' | 'universe'>

/**
 * The universes whose containers may answer for `mint`: those its carrier exchanges dialed. A mint no recorded exchange
 * carried may have left with any hop of the round, so it takes every universe the round dialed.
 */
function dialedFor(
  mint: ProveOobMint,
  facts: HostSensorReadings['oob']['facts'],
  { scopes, universe: { peers } }: ForkDialed,
): { readonly live: boolean; readonly fork: boolean } {
  const carriers = carriersOf(mint, facts)
  const hops = carriers.length > 0 ? carriers : facts
  if (hops.length === 0) return { live: peers.kind === 'none', fork: peers.kind !== 'none' }
  const forked = hops.filter(f => scopes.some(s => s.exchangeId === f.exchangeId))
  return { live: forked.length < hops.length, fork: forked.length > 0 }
}

/**
 * The explore round's scope of each mint: on a lab, the live target's containers for a live carrier and the containers of
 * the round's OWN fork for a forked one, so neither the live stack nor another fork ever answers for a forked exchange.
 */
const exploreScopeOf =
  (facts: HostSensorReadings['oob']['facts'], fork: ForkDialed): MintScopeOf =>
  (live, mint) => {
    if (live.kind === 'direct') return live
    const dialed = dialedFor(mint, facts, fork)
    const { peers } = fork.universe
    const containers = new Set([
      ...(dialed.live ? live.targetContainers() : []),
      ...(dialed.fork && peers.kind === 'attested' ? peers.containerIds : []),
    ])
    return { ...live, targetContainers: () => (live.relay === 'bound' ? containers : new Set()) }
  }

/** Whether a callback on every live mint could have been credited: over a bound relay, from a fork that names its senders. */
function oobCreditOf(readings: HostSensorReadings, fork: ForkDialed): ExploreOobCredit {
  const { custody, facts } = readings.oob
  if (custody?.targetScope.kind === 'lab' && custody.targetScope.relay === 'absent')
    return { kind: 'uncredited', reason: 'lab_relay_absent' }
  const isForkUnnamed = fork.universe.peers.kind !== 'attested'
  return isForkUnnamed && liveMintsOf(readings).some(m => dialedFor(m, facts, fork).fork)
    ? { kind: 'uncredited', reason: 'fork_no_egress_sink' }
    : { kind: 'credited' }
}

/**
 * What the sensors of an explore round saw so far. An observation for the script's author: an explore round never settles,
 * so nothing reads it as a proof.
 */
export function exploreSensorsOf(core: ProveHostCore, state: RoundState): ExploreSensorFacts {
  const readings = sensorReadingsOf(core, state)
  const { custody, facts } = readings.oob
  const scopeOf = exploreScopeOf(facts, state.fork)
  const unadmitted = liveMintsOf(readings).map(m =>
    custody === null ? 0 : callbacksBySender(custody, m, scopeOf).unadmitted,
  )
  core.onCounter?.('coding_prove.explore.sensor_digest_emitted')
  return {
    digest: buildHostSensorDigest(readings, scopeOf),
    universe: state.fork.served.length > 0 ? 'fork' : 'canonical',
    oobCredit: oobCreditOf(readings, state.fork),
    unadmittedOobCallbacks: unadmitted.reduce((sum, n) => sum + n, 0),
  }
}
