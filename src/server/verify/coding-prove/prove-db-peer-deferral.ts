/**
 * When the DB write bracket leaves its third-tenant peer replay unsent (`layer: verify`; a send decision, never a verdict
 * input). A peer replay sent before a canary write may land that very canary, so the probe would change nothing; but the
 * kernel's DB row diff never confirms without the peer. The replay is therefore left out only when the round settles on
 * the HTTP canary plane, by the settlement's own owner binding rules. Any doubt keeps the peer.
 *
 * That plane never confirms a write: it leaves an open policy for the Tier 2 review, whose readback delta a peer write of
 * the same bytes would erase on an app that serves everyone. So a judged round that did not confirm, but whose bracket
 * lacked only its peer ({@link isReplayCreditable}), is replayed once with the peer, whatever its HTTP reason
 * ({@link replaysWithBracketPeer}). Only a confirmed replay supersedes the first attempt.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbRowObservation, DbRowValueClass } from '../../host-db-snapshot-log.ts'
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import type { DbRowTarget } from '../../runtime/lab/db-row-snapshot.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import { plantedPersonasOf, type LocatedTarget } from './prove-db-bracket-scope.ts'
import { grantSeedOwnerMintAhead } from './prove-grant-seed-binding.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { bindOwnerCanary } from './support/owner-canary-binding.ts'
import { ownerReadAnchorOf } from './support/prove-armer-helpers.ts'
import {
  carriesMutationCanary,
  type ProveCanaryMint,
} from './support/prove-exchange-custody-leaves.ts'
import { isWireOk } from './support/wire-reading.ts'
import { isUnjudged } from './unjudged-reason.ts'

/** The bracketed row, and the round canaries located in the lab DB. */
interface ProbedRow {
  readonly target: DbRowTarget
  readonly located: readonly LocatedTarget[]
}

/**
 * Whether the HTTP canary plane, not the DB row diff, settles this probe. All of:
 *  - it carries the round's own mutation canary (a flag write or a delete confirms only on the DB row diff);
 *  - the settlement will bind an owner canary of another tenant (`ownerMintAhead`); an unbound round settles canary-less,
 *    where the DB row diff is the plane that confirms;
 *  - that canary is the probed row's own, and the owner's served baseline reads that row: it shows the canary, or names
 *    the row's key in its request target or body (a view that hides the planted column is still the row's readback).
 */
export function httpCanaryPlaneSettles(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  { target, located }: ProbedRow,
): boolean {
  if (!carriesMutationCanary(state.canaries, hop.usedHandles)) return false
  const anchor = ownerReadAnchorOf(state.exchanges, hop.persona)
  if (anchor.kind !== 'held' || !isWireOk(anchor.baseline)) return false
  const mint = ownerMintAhead(core, state, hop.persona)
  if (mint === undefined || mint.ownerTenant === personaInfoOf(core, hop.persona).tenant)
    return false
  const isProbedRow = (r: { readonly table: string; readonly pk: string }): boolean =>
    r.table === target.table && r.pk === target.pk
  const planted = plantedPersonasOf(core).flatMap(p => p.rows.filter(isProbedRow))
  const held = [...located.filter(l => isProbedRow(l.target)), ...planted].map(r => r.plaintext)
  const { responseBody, pathAndQuery } = anchor.baseline
  const readsProbedRow =
    responseBody.includes(mint.plaintext) ||
    pathAndQuery.includes(target.pk) ||
    responseBody.includes(target.pk)
  return held.includes(mint.plaintext) && readsProbedRow
}

/** The owner mint the settlement binds on the exchanges recorded so far: the round's own seed, else a grant seed. */
function ownerMintAhead(
  core: ProveHostCore,
  state: RoundState,
  prober: string,
): ProveCanaryMint | undefined {
  // Copies: binding stamps the mint, and only the settlement may do that.
  const own = bindOwnerCanary(
    state.canaries.map(c => ({ ...c })),
    state.exchanges,
  )
  if (own !== undefined) return own
  const { tenant, role } = personaInfoOf(core, prober)
  const seed = grantSeedOwnerMintAhead(
    core.personaMap.values(),
    {
      actorPersona: prober,
      actorTenant: tenant,
      actorRole: role,
      credentialFingerprint: credentialFingerprintOf(core, prober),
      seq: Number.POSITIVE_INFINITY,
    },
    state.exchanges,
    evidenceFactLog(core.evidence)?.orderedExchanges() ?? [],
  )
  return seed.kind === 'bound' ? seed.mint : undefined
}

/** Whether a changed cell of this class may credit under a high-entropy row key (free text never does). */
function isSmallDomainOrId(valueClass: DbRowValueClass): boolean {
  switch (valueClass) {
    case 'boolean':
    case 'enum':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
      return true
    case 'text':
    case 'temporal':
    case 'json':
    case 'other':
      return false
    default:
      return assertNever(valueClass, 'DbRowValueClass')
  }
}

/** The cells of the bracketed row that differ right before and right after the probe (empty: no complete bracket). */
export function probeMovedCells({
  dbRowSnapshots: { scope, snapshots },
}: Pick<RoundState, 'dbRowSnapshots'>): DbRowObservation['cells'] {
  if (scope === null) return []
  const { target } = scope
  const rowAt = (phase: 's1PreProbe' | 's2PostProbe'): DbRowObservation | undefined => {
    const capture = snapshots.find(s => s.phase === phase)?.fact.capture
    if (capture?.kind !== 'complete') return undefined
    return capture.rows.find(r => r.table === target.table && r.pk === target.pk)
  }
  const [before, after] = [rowAt('s1PreProbe'), rowAt('s2PostProbe')]
  if (before?.presence !== 'present' || after?.presence !== 'present') return []
  const spelled = new Map(before.cells.map(c => [c.column, JSON.stringify(c.value)]))
  return after.cells.filter(c => spelled.get(c.column) !== JSON.stringify(c.value))
}

/**
 * The probe moved a cell of the bracketed row the kernel's DB row diff may credit: any cell where the mutation canary
 * itself credits (a small integer key, a body value address), else a small-domain or id cell. It only decides what the
 * host sends and judges first; the kernel alone credits.
 */
export function probeMovedCreditableCell(state: Pick<RoundState, 'dbRowSnapshots'>): boolean {
  const { scope } = state.dbRowSnapshots
  if (scope === null) return false
  const isCanaryCredited = scope.slot === 'body_value' || !isValidBaselineObjectId(scope.target.pk)
  return probeMovedCells(state).some(c => isCanaryCredited || isSmallDomainOrId(c.valueClass))
}

/**
 * Whether the bracket could have confirmed with the peer it left out: the probe moved a creditable cell, and the script
 * sent nothing after the probe that the target served (such an owner `afterRead` lands before the bracket closes, which
 * the kernel vetoes with or without the peer).
 */
export function isReplayCreditable(
  state: Pick<RoundState, 'dbRowSnapshots' | 'exchanges'>,
  probe: RecordedProveExchange,
): boolean {
  const isServedAfter = (e: RecordedProveExchange): boolean =>
    e.seq > probe.seq && !(e.status >= 400 && e.status < 500)
  return !state.exchanges.some(isServedAfter) && probeMovedCreditableCell(state)
}

/** Live counter: a round was replayed with the peer replay its first attempt left out. */
const PEER_REPLAY_COUNTER = 'coding_prove.db_row_bracket.deferred_peer_replay'

/**
 * Whether a settled round is replayed with its bracket peer (module doc): any judged miss of a creditable deferral. An
 * unjudged one is re-run by its own path, and a `required` round never defers again.
 */
export function replaysWithBracketPeer(
  core: ProveHostCore,
  settled: {
    readonly result: RoundExecutionResult
    readonly out: Pick<RoundState, 'bracketPeer'>
  },
): boolean {
  if (settled.result.confirmed || isUnjudged(settled.result)) return false
  if (settled.out.bracketPeer !== 'deferred_creditable') return false
  core.onCounter?.(PEER_REPLAY_COUNTER)
  return true
}
