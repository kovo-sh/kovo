/**
 * What the host's four physical sensors saw in one round (`layer: verify`): out-of-band callbacks, browser script
 * execution, the planted file sentinel, and the probe's database row changes. These are the only outcomes the HTTP
 * transcript cannot show, so nothing the transcript already answers belongs here. A digest is an observation: it reads
 * sealed host records, sends nothing and never confirms.
 *
 * Each sensor names what it saw. An effect the host cannot tie to one exchange, or to another principal's row, has its own
 * arm (`landed_unattributed`, `mutated_unattributed`): it is never reported as silence, nor credited.
 */
import type { HostDbMutationWitness, RowOwnerCustody } from '../../host-db-snapshot-log.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { type OobCustodySnapshot, peerAttestationAdmits } from './oob/custody-snapshot.ts'
import { carriedMints } from './oob/trigger-lineage.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { type FsSentinelRecord, nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, type ProveOobMint } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundState,
} from './prove-round-state.ts'

type NonEmpty<T> = readonly [T, ...T[]]

interface OobSensorHit {
  readonly exchangeId: string
  /** `broker_custody`: the broker also holds a receipt of its own on the token; `external_blind`: the callback alone. */
  readonly tier: 'external_blind' | 'broker_custody'
}

export interface HostSensorDigest {
  readonly oob:
    | { readonly kind: 'none' }
    | { readonly kind: 'minted_silent'; readonly liveCount: number }
    | { readonly kind: 'landed'; readonly hits: NonEmpty<OobSensorHit> }
    /** Callbacks landed, and none of their tokens rode exactly one recorded exchange. */
    | { readonly kind: 'landed_unattributed' }
  readonly browserExec:
    | { readonly kind: 'none' }
    | { readonly kind: 'minted_silent' }
    | { readonly kind: 'fired'; readonly navigationIds: NonEmpty<string> }
  readonly fsSentinel:
    | { readonly kind: 'none' }
    | { readonly kind: 'planted'; readonly hasSnapshots: boolean }
    | { readonly kind: 'disclosed'; readonly exchangeIds: NonEmpty<string> }
  readonly dbDiff:
    | { readonly kind: 'unavailable' | 'no_mutation' }
    | { readonly kind: 'mutated'; readonly foreignActorExchangeIds: NonEmpty<string> }
    /** Rows changed, and the host attests none of them as another principal's. */
    | { readonly kind: 'mutated_unattributed' }
}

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

function oobOf({ oob }: HostSensorReadings): HostSensorDigest['oob'] {
  const { custody } = oob
  // An inert mint is the control: its callback is no effect of the probe.
  const live = oob.mints.filter(m => m.carrier !== 'inert')
  if (live.length === 0 || custody === null) return { kind: 'none' }
  const landed = live.filter(m =>
    custody
      .callbacksOn([m.token])
      .some(c => peerAttestationAdmits(c.peerAttestation, custody.runId, custody.targetScope)),
  )
  if (landed.length === 0) return { kind: 'minted_silent', liveCount: live.length }
  const hits = nonEmpty(
    landed.flatMap((mint): OobSensorHit[] => {
      const [carrier, ...others] = oob.facts.filter(f => carriedMints([mint], f).length > 0)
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
export const buildHostSensorDigest = (readings: HostSensorReadings): HostSensorDigest => ({
  oob: oobOf(readings),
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

/** Count what each sensor of a settled round saw (`coding_prove.sensors.<sensor>.<outcome>`). Never reads the verdict. */
export function countHostSensors(core: ProveHostCore, state: RoundState): void {
  const digest = buildHostSensorDigest(sensorReadingsOf(core, state))
  core.onCounter?.('coding_prove.sensors.digest_sealed')
  core.onCounter?.(`coding_prove.sensors.oob.${digest.oob.kind}`)
  core.onCounter?.(`coding_prove.sensors.browser_exec.${digest.browserExec.kind}`)
  core.onCounter?.(`coding_prove.sensors.fs_sentinel.${digest.fsSentinel.kind}`)
  core.onCounter?.(`coding_prove.sensors.db_diff.${digest.dbDiff.kind}`)
}
