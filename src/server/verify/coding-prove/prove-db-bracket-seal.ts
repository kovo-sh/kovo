/**
 * How a round DB read becomes a host-signed fact (`layer: verify`): `sealedCapture` turns the reader's rows and catalog
 * facts into the kernel's capture, and `signRoundDbFact` signs it for one bracket slot under the round's epoch key.
 */
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbSnapshotCapture,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { DbRowRead, DbSnapshotReadOutcome } from '../../runtime/lab/db-row-snapshot.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * Seal one read as the kernel's capture: a `complete` read gains its row count and its rows + frontier digest, and its
 * uncovered tables (`omittedTables`, AUDIT20 PR3) and declared FK edges (`fkEdges`, the kernel's scope rebase) ride
 * host-signed whenever it names one.
 */
export function sealedCapture(read: DbRowRead): DbSnapshotCapture {
  if (read.kind !== 'complete') return read
  const { rows, links, omittedTables, fkEdges } = read
  const digest = computeDbSnapshotDigest(rows, links)
  const omitted = omittedTables.length === 0 ? {} : { omittedTables }
  const edges = fkEdges.length === 0 ? {} : { fkEdges }
  return { kind: 'complete', rows, links, ...edges, ...omitted, rowCount: rows.length, digest }
}

/**
 * Which slot one round DB read is signed for: a bracket `phase` (`snapshotId` `<epochId>:<phase>`, its live ownership
 * digest pinned), or an unphased whole-scope read under its own `snapshotId` (no ownership plane is read).
 */
export type RoundDbReadSlot =
  | { readonly kind: 'phase'; readonly phase: DbSnapshotPhase }
  | { readonly kind: 'scope'; readonly snapshotId: string }

/** What a signed fact carries of one read: its scope, its live ownership digest and its rows as read. */
type RoundDbReadBody = Pick<
  DbSnapshotReadOutcome,
  'catalogDigest' | 'tables' | 'ownershipDigest' | 'capture'
>

/** Seal `body`'s capture and sign it for `slot` on `span` under the round's epoch key. */
export function signRoundDbFact(
  core: Pick<ProveHostCore, 'onCounter'>,
  state: { readonly dbRowSnapshots: Pick<RoundState['dbRowSnapshots'], 'epochId' | 'signingKey'> },
  slot: RoundDbReadSlot,
  span: HostDbRowSnapshotFact['span'],
  body: RoundDbReadBody,
): HostDbRowSnapshotFact {
  const ledger = state.dbRowSnapshots
  const phased = slot.kind === 'phase'
  const capture = sealedCapture(body.capture)
  if (capture.kind === 'complete' && capture.fkEdges !== undefined)
    core.onCounter?.('coding_prove.db_snapshot.fk_edges_sealed')
  return signHostDbRowSnapshotFact(
    {
      snapshotId: phased ? `${ledger.epochId}:${slot.phase}` : slot.snapshotId,
      epochId: ledger.epochId,
      ...(phased ? { phase: slot.phase, ownershipDigest: body.ownershipDigest } : {}),
      span,
      catalogDigest: body.catalogDigest,
      tables: body.tables,
      capture,
    },
    ledger.signingKey,
  )
}
