/**
 * Whether a write probe left every table of every lab database as it was (`layer: verify`). The write bracket reads only the
 * probed row and the rows its foreign keys link to it, so its empty delta says nothing of a write to any other table. Here
 * the host digests the whole databases (`digestScope`): right before the probe leaves, as it lands, and once more when its
 * row delta is sealed.
 *
 * The digest at landing keeps a later restore of the script from hiding a write. The one at the seal catches a worker that
 * writes after the answer. Any digest that differs or cannot be read ends it `unproven`, and so does a control write that
 * may have landed first: the probe may then have had nothing left to change.
 */
import { boundSnapshotPort } from './prove-db-universe-port.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'

export type DbWholeScope =
  | { readonly kind: 'unproven' }
  | { readonly kind: 'opened'; readonly preDigest: string }
  | { readonly kind: 'unchanged_on_arrival'; readonly preDigest: string }
  | { readonly kind: 'unchanged' }

const UNPROVEN: DbWholeScope = Object.freeze({ kind: 'unproven' })
const COUNTER = 'coding_prove.db_whole_scope'

export const isWholeScopeUnchanged = ({ kind }: DbWholeScope): boolean => kind === 'unchanged'

/** The digest of every database of the round's own universe (`null`: it could not be read whole). */
async function digestOf(
  core: ProveHostCore,
  state: RoundState,
  signal: AbortSignal,
): Promise<string | null> {
  const port = boundSnapshotPort(core, state)
  if (port === null) return null
  const read = await port.digestScope(signal)
  if (read.kind === 'attested') return read.digest
  core.onCounter?.(`${COUNTER}.unattested.${read.reason}`)
  return null
}

/** Digest the databases right before the probe leaves. */
export async function openWholeScope(
  core: ProveHostCore,
  state: RoundState,
  signal: AbortSignal,
): Promise<void> {
  const preDigest = await digestOf(core, state, signal)
  state.dbRowSnapshots.wholeScope =
    preDigest === null ? UNPROVEN : { kind: 'opened', preDigest }
}

/** Digest them again as the probe lands. */
export async function readWholeScopeOnArrival(
  core: ProveHostCore,
  state: RoundState,
  signal: AbortSignal,
): Promise<void> {
  const ledger = state.dbRowSnapshots
  if (ledger.wholeScope.kind !== 'opened') return
  const { preDigest } = ledger.wholeScope
  const isSame = (await digestOf(core, state, signal)) === preDigest
  ledger.wholeScope = isSame ? { kind: 'unchanged_on_arrival', preDigest } : UNPROVEN
}

/** Digest them a last time as the probe's row delta is sealed. Settles once: later host sends may write. */
export async function settleWholeScope(
  core: ProveHostCore,
  state: RoundState,
  controlWrites: 'all_refused' | 'may_have_landed',
  signal: AbortSignal,
): Promise<void> {
  const ledger = state.dbRowSnapshots
  if (ledger.wholeScope.kind === 'unchanged') return
  const open = ledger.wholeScope
  ledger.wholeScope = UNPROVEN
  if (open.kind !== 'unchanged_on_arrival' || controlWrites === 'may_have_landed') return
  if ((await digestOf(core, state, signal)) !== open.preDigest) return
  ledger.wholeScope = { kind: 'unchanged' }
  core.onCounter?.(`${COUNTER}.unchanged`)
}
