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
  DbDiffUnavailableReason,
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
import { liveExecutionReadingsOf } from './prove-browser-exec-live-witness.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { isWholeScopeUnchanged } from './prove-db-whole-scope.ts'
import { entryCarriesNonce, readFsDrop } from './prove-fs-snapshot-poll.ts'
import { roundDbUniverseOf, type RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  type FsDropListing,
  type FsSentinelRecord,
  nonAuthzMintLedgerOf,
  snapshotFsSentinel,
} from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, type ProveOobCallback, type ProveOobMint } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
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
  readonly fsSentinels: readonly Pick<FsSentinelRecord, 'secret' | 'nonce' | 'snapshots'>[]
  readonly dbWrite: DbWriteReading
}

/** What the round's write bracket holds of its probe. */
export type DbWriteReading =
  | { readonly kind: 'unbracketed' }
  | { readonly kind: 'unsealed' }
  | {
      readonly kind: 'sealed'
      /** The probe's sealed delta of the rows the bracket read. */
      readonly mutation: Pick<
        HostDbMutationWitness,
        'probeExchangeId' | 'ambientTables' | 'capture'
      >
      /** Whether every table of every lab database read the same before and after the probe. */
      readonly wholeScopeUnchanged: boolean
    }

const nonEmpty = <T>([first, ...rest]: readonly T[]): NonEmpty<T> | null =>
  first === undefined ? null : [first, ...rest]

/** The round's live mints: an inert one is the control, so its callback is no effect of the probe. */
const liveMintsOf = ({ oob }: Pick<HostSensorReadings, 'oob'>): readonly ProveOobMint[] =>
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

/** Callbacks on the live mints whose peer the host does not admit as the target. */
function unadmittedCallbacksOf(
  readings: Pick<HostSensorReadings, 'oob'>,
  scopeOf: MintScopeOf,
): number {
  const { custody } = readings.oob
  if (custody === null) return 0
  return liveMintsOf(readings).reduce(
    (sum, m) => sum + callbacksBySender(custody, m, scopeOf).unadmitted,
    0,
  )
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
  const read = browser.navigations.filter(n => minted.has(n.attestationNonce))
  if (read.length === 0) return { kind: 'unobserved' }
  const fired = read.filter(n => n.callbackCount > 0)
  const navigationIds = nonEmpty([...new Set(fired.map(n => n.navigationId))])
  return navigationIds === null ? { kind: 'minted_silent' } : { kind: 'fired', navigationIds }
}

/** What the listings of the drop directories show; the latest listing that shows it counts its entries. */
function fsDropOf(fsSentinels: HostSensorReadings['fsSentinels']): HostSensorDigest['fsSentinel'] {
  const listed = (reading: 'sentinel' | 'unexpected') =>
    fsSentinels.flatMap(({ nonce, snapshots }): readonly FsDropListing[] => {
      const last = snapshots.findLast(s => readFsDrop(s, nonce) === reading)
      return last === undefined ? [] : [last]
    })
  const landed = listed('sentinel').flatMap(l => l.entries.filter(entryCarriesNonce))
  if (landed.length > 0) return { kind: 'landed', entries: landed.length }
  const unexpected = listed('unexpected').flatMap(l => l.entries)
  return unexpected.length > 0
    ? { kind: 'unexpected_entry', entries: unexpected.length }
    : { kind: 'planted' }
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
  return exchangeIds === null ? fsDropOf(fsSentinels) : { kind: 'disclosed', exchangeIds }
}

const dbUnavailable = (reason: DbDiffUnavailableReason) =>
  ({ kind: 'unavailable', reason }) as const

function dbDiffOf({ exchanges, dbWrite }: HostSensorReadings): HostSensorDigest['dbDiff'] {
  if (dbWrite.kind === 'unbracketed') return { kind: 'none' }
  if (dbWrite.kind === 'unsealed') return dbUnavailable('unsealed')
  const { probeExchangeId, ambientTables, capture } = dbWrite.mutation
  if (capture.kind !== 'complete') return dbUnavailable('capture_incomplete')
  // A table that also changed before the probe says nothing about the probe.
  const caused = capture.rows.filter(r => !ambientTables.includes(r.table))
  if (caused.length === 0) {
    if (capture.rows.length > 0) return dbUnavailable('ambient_only')
    // The whole-scope digest reads every table, so it also answers for one the bracket had to omit.
    if (dbWrite.wholeScopeUnchanged) return { kind: 'no_mutation' }
    return capture.omittedTables.length > 0
      ? dbUnavailable('tables_omitted')
      : { kind: 'bracket_unchanged' }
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

/** The round's callbacks as the broker holds them now (read once; sends nothing). */
function oobReadingsOf(
  { oobCustody, evidence }: ProveHostCore,
  state: RoundState,
): HostSensorReadings['oob'] {
  const facts = evidenceFactLog(evidence)?.orderedExchanges() ?? []
  const tokens = state.oobMints.map(m => m.token)
  const own = new Set(state.exchanges.map(e => e.exchangeId))
  const isOobRead = tokens.length > 0 && oobCustody.kind === 'bound'
  return {
    mints: state.oobMints,
    custody: isOobRead ? oobCustody.snapshot(tokens, facts) : null,
    facts: facts.filter(f => own.has(f.exchangeId)),
  }
}

function dbWriteReadingOf({ dbRowSnapshots }: RoundState): DbWriteReading {
  const { scope, mutationWitness: mutation, wholeScope } = dbRowSnapshots
  if (scope === null) return { kind: 'unbracketed' }
  if (mutation === null) return { kind: 'unsealed' }
  return { kind: 'sealed', mutation, wholeScopeUnchanged: isWholeScopeUnchanged(wholeScope) }
}

/** The round's sensor records as they stand now. Sends nothing. */
async function sensorReadingsOf(
  core: ProveHostCore,
  state: RoundState,
): Promise<HostSensorReadings> {
  const live = await liveExecutionReadingsOf(state, name => core.onCounter?.(name))
  return {
    exchanges: state.exchanges.map(e => ({
      exchangeId: e.exchangeId,
      actorPersona: e.actorPersona,
      responseBody: e.responseBody,
      sentPlaintexts: new Set(e.usedHandles.flatMap(h => state.mints.get(h)?.plaintext ?? [])),
    })),
    oob: oobReadingsOf(core, state),
    browser: {
      nonces: state.browserExecNonces,
      navigations: [...state.browserAttestations, ...live],
    },
    fsSentinels: nonAuthzMintLedgerOf(state).fsSentinels,
    dbWrite: dbWriteReadingOf(state),
  }
}

/** A proof round's scope of every mint: on a fork, that fork's own attested peers (`fork.universe.peers`) alone. */
const proofScopeOf =
  ({ fork }: RoundState): MintScopeOf =>
  live =>
    roundTargetScopeOf(live, fork.universe)

/** The digest of a round about to settle: its sealed facts carry it to every candidate. */
export const roundSensorDigestOf = async (
  core: ProveHostCore,
  state: RoundState,
): Promise<HostSensorDigest> =>
  buildHostSensorDigest(await sensorReadingsOf(core, state), proofScopeOf(state))

/** What a settled round counts of its callback sensor: `minted_no_broker` had a canary that no broker could hear. */
export type OobSensorOutcome = HostSensorDigest['oob']['kind'] | 'minted_no_broker'

/** With no broker bound a mint is an inert string, kept among the round's mints alone. */
const oobOutcomeOf = ({ oob }: HostSensorDigest, state: RoundState): OobSensorOutcome =>
  oob.kind === 'none' &&
  state.oobMints.length === 0 &&
  [...state.mints.values()].some(m => m.kind === 'oobCanary')
    ? 'minted_no_broker'
    : oob.kind

/** Count what each sensor of a settled round saw (`coding_prove.sensors.<sensor>.<outcome>`). Never reads the verdict. */
export async function countHostSensors(core: ProveHostCore, state: RoundState): Promise<void> {
  const readings = await sensorReadingsOf(core, state)
  const scopeOf = proofScopeOf(state)
  const digest = buildHostSensorDigest(readings, scopeOf)
  core.onCounter?.('coding_prove.sensors.digest_sealed')
  core.onCounter?.(`coding_prove.sensors.oob.${oobOutcomeOf(digest, state)}`)
  const unadmitted = unadmittedCallbacksOf(readings, scopeOf)
  if (unadmitted > 0) core.onCounter?.('coding_prove.sensors.oob_unadmitted', unadmitted)
  core.onCounter?.(`coding_prove.sensors.browser_exec.${digest.browserExec.kind}`)
  core.onCounter?.(`coding_prove.sensors.fs_sentinel.${digest.fsSentinel.kind}`)
  const { dbDiff } = digest
  const dbOutcome = dbDiff.kind === 'unavailable' ? `unavailable.${dbDiff.reason}` : dbDiff.kind
  core.onCounter?.(`coding_prove.sensors.db_diff.${dbOutcome}`)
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

function oobPlaneOf(readings: Pick<HostSensorReadings, 'oob'>): OobPlaneReading {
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
  const oob = oobPlaneOf({ oob: oobReadingsOf(core, state) })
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
 * List every drop directory the round planted, so a file the target dropped shows even where the script took no listing.
 * One the host cannot read whole is counted and adds no listing.
 */
function listFsDrops(core: ProveHostCore, state: RoundState): void {
  for (const rec of nonAuthzMintLedgerOf(state).fsSentinels) {
    if (rec.access === 'pre_planted_read_only') continue
    try {
      snapshotFsSentinel(state, rec)
    } catch (err) {
      if (!(err instanceof ProveSandboxApiMisuseError)) throw err
      core.onCounter?.('coding_prove.explore.fs_sentinel_unlisted')
      console.warn(`explore fs_sentinel listing failed: ${err.message}`)
    }
  }
}

/**
 * What the sensors of an explore round saw so far. An observation for the script's author: an explore round never settles,
 * so nothing reads it as a proof.
 */
export async function exploreSensorsOf(
  core: ProveHostCore,
  state: RoundState,
): Promise<ExploreSensorFacts> {
  listFsDrops(core, state)
  const readings = await sensorReadingsOf(core, state)
  const scopeOf = exploreScopeOf(readings.oob.facts, state.fork)
  core.onCounter?.('coding_prove.explore.sensor_digest_emitted')
  return {
    digest: buildHostSensorDigest(readings, scopeOf),
    universe: state.fork.served.length > 0 ? 'fork' : 'canonical',
    oobCredit: oobCreditOf(readings, state.fork),
    unadmittedOobCallbacks: unadmittedCallbacksOf(readings, scopeOf),
  }
}
