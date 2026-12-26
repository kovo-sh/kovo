/**
 * T1C planted credit: the sealed `planted_row_custody` of a host `DbPlant` row (binding ledger) in CREDIT polarity for
 * the tenancy canary. An HTML owner readback names no JSON record id, so a host-planted row binds no start node on any
 * wire leg; this module hands the row's primary key to the canary as its last fallback start node. It credits ONLY when
 * every leg holds:
 *   - claim shape: never a baseline id, a credential-free probe or a same-tenant peer probe (an owner page may be a
 *     team-visible view, as on the creation-bracket credit);
 *   - ONE sealed `planted_row_custody` names the victim canary. Its owner-FK walk is `owned`, the claim's owner holds it
 *     and the prober does not, and its readback is the claim's own anchor AND mint exchange, a replay-safe read (a
 *     wire-created object binds on the create legs, whose refused PRG stays final);
 *   - no FK parent of the row carries the row's own key (`foldedId`): `/orgs/7` and `/notes/7` are then distinct ids;
 *   - the owner readback holds pk and marker in ONE record (`ownerRecordHolds` over the row's column custody);
 *   - the probe addresses the pk directly, in exactly one slot (`resolveScopedAddress`; a body reference never does);
 *   - the pk is run-unique by its own spelling (`isRunUniqueKey`). No sealed fact says which table a route resolves, so
 *     an integer (`/projects/2`, `?page=2`) or a natural text key (`?period=2026-2027`) may name another object or a
 *     shared view, and a refused never-issued value proves neither (a container route and a paginator refuse it too).
 * Every later tenancy gate (target, controls, share vetoes, graph refutation) still runs on the credited id.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { foldedId } from '../causal/db-row-diff-parties.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph } from '../fact-graph/types.ts'
import { dbPlantedObjectHandle, foldIdentityText, objectBindingKey } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { ownerRecordHolds } from './object-binding-id-plane.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import type { ColumnName } from './object-binding-types.ts'
import type { VictimClaimShape, VictimNodeCase } from './tenancy-graph-binding.ts'
import { factIdsByHostId, sealedRun, type TranscriptSealPort } from './tenancy-sealed-run.ts'
import type { TenancyCanaryInput } from './tenancy-types.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'

/**
 * A random or time-based UUID (RFC 9562 versions 1, 4, 6, 7), hyphenated or not. A name-based one (3, 5) or a bare digest
 * spells the same key for the same name in every table (a period, a slug), so it is a natural key, never a run-unique one.
 */
// @syntactic-regex: wire-grammar RFC 9562 sections 4.1 / 4.2 UUID variant and version digits, or the same undashed
const UUID_RE = /^[\da-f]{8}(-?)[\da-f]{4}\1[1467][\da-f]{3}\1[89ab][\da-f]{3}\1[\da-f]{12}$/
/** The key the host mints for a text-keyed table without a published key grammar (`db-plant-text-key.ts`). */
// @syntactic-regex: wire-grammar `mintTextKey` `prefixed` key: `kovo_pk_` + 16 hex digits
const HOST_MINTED_KEY_RE = /^kovo_pk_[0-9a-f]{16}$/

/**
 * The case-folded key names one row of the whole run by value alone: a host-minted key, or a random / time-based UUID
 * that also passes the canary entropy floor (a hand-numbered fixture UUID such as `00000000-…-000000000001` repeats
 * across tables).
 */
const isRunUniqueKey = (key: string): boolean =>
  HOST_MINTED_KEY_RE.test(key) ||
  (UUID_RE.test(key) && isHighEntropyTenancyCanary(`kovo_tc_${key.replaceAll('-', '')}`))

/**
 * The kernel principal (`factPrincipalKey`: the folded persona handle) a sealed holder names. The host seals a holder as
 * its persona key, `<persona id> NUL <folded tenant>`; persona ids are unique in a run, so the id alone names it.
 */
const holderPrincipal = (holder: PrincipalCustodyKey): PrincipalCustodyKey | null =>
  foldIdentityText(holder.split('\u0000', 1)[0])

/**
 * The host-planted row's primary key the claim's sealed custody credits, exactly as the probe spells it (`null`: any
 * leg in the module header fails).
 */
export function dbPlantedCreditedId(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  c: Pick<VictimNodeCase, 'anchor' | 'mintedFactKey' | 'pending'>,
  shape: VictimClaimShape,
  seal: TranscriptSealPort,
): string | null {
  const sealedLedger = input.bindingLedger
  if (shape.isBaseline || shape.unauth || shape.peer || sealedLedger === undefined) return null
  const custodies = sealedLedger.entries.flatMap(({ observation: o }) =>
    o.kind === 'planted_row_custody' && o.row.plaintext === input.victimCanary ? [o] : [],
  )
  const [custody] = custodies
  if (custody === undefined || custodies.length !== 1) return null
  const { row } = custody
  const holders = custody.holders.map(holderPrincipal)
  const folded = foldedId(row.pk)
  if (row.ownerFkWalk !== 'owned' || folded === '') return null
  if (row.fkParents.some(e => foldedId(e.parentPk) === folded)) return null
  const anchorKey = oracleFactId(c.anchor)
  if (c.mintedFactKey !== anchorKey) return null
  if (factIdsByHostId(c.pending).get(custody.readback) !== anchorKey) return null
  const key = objectBindingKey(dbPlantedObjectHandle(row.pk))
  if (key === null || !isRunUniqueKey(key)) return null
  const run = sealedRun(graph, input, c.mintedFactKey, c.pending, seal)
  if (run === null) return null
  const { view, owner, probeRow: probe, mintRow: readback } = run
  if (!holders.includes(owner) || probe.principal === null || holders.includes(probe.principal))
    return null
  if (!isReplaySafeReadMethod(readback.request.method)) return null
  const columns = { pkCol: row.pkCol as ColumnName, markerCol: row.markerCol as ColumnName }
  if (ownerRecordHolds(view, readback, key, input.victimCanary, columns) !== 'held') return null
  const at = resolveScopedAddress(probe.request, key, [])
  if (at.kind !== 'scoped' || at.shape !== 'direct' || at.identity.kind !== 'run_unique')
    return null
  const [slot, ...more] = at.slots.filter(s => s.folded === key)
  return slot !== undefined && more.length === 0 ? slot.exact : null
}
