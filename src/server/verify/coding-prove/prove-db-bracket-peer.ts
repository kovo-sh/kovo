/**
 * A DB bracket's third-tenant peer (`layer: verify`): the ONE persona the write bracket (`prove-db-row-bracket.ts`) and
 * the read bracket (`prove-db-read-bracket.ts`) replay the probe as, and the row of the judged table its own-row run addresses. The peer row is judged exactly as the kernel judges it
 * (`ownedKeys`, `db-row-diff-controls.ts`): any row the bracket's signed reads show present and LIVE-owned by the peer
 * (principal and tenant), addressable through the probe's own slot. Who inserted the row never matters: a host-planted,
 * an in-round created and a pre-existing seeded row all qualify. When no claimed row of the live scope gives any peer a
 * row, `discoverPeerRow` finds a seeded one before `s0`, so every bracket read covers it (a write on a target created
 * in-round never asks: the peer's replay could overwrite the canary its create span re-reads).
 * Never branches on a route, table or column name; every refused or truncated read yields no peer row (fail closed).
 */
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import {
  bodyValueAddressSlot,
  probeAddressSlot,
  type ProbeRequestValues,
  type WriteAddressSlot,
} from '../../kernel/causal/db-row-diff-request-values.ts'
import { comparePrivilege, normalizeRole } from '../../kernel/invariants/oracle-invariants-1.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import type {
  DbBracketReadContext,
  DbPlantChoice,
  DbReadContext,
  DbRowTarget,
  DbSnapshotOwnershipContext,
  DbSnapshotReadOutcome,
} from '../../runtime/lab/db-row-snapshot.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { norm, type ReadPlane } from './prove-db-bracket-scope.ts'
import type { RoundState } from './prove-round-state.ts'
import { boundSnapshotPort } from './prove-db-universe-port.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'

/** The row a probe addresses and the request slot it addresses it through (`body_value`, Rule E: a write only). */
export interface BracketAddress {
  readonly target: DbRowTarget
  readonly slot: WriteAddressSlot['kind']
}

/**
 * What a read of the bracket on `at`, probed by `actor`, is read under: the bracket's `first` read (`undefined`: this is
 * it) and its rows as last seen present.
 */
export const bracketReadOf = (
  at: Pick<BracketAddress, 'target'> & {
    readonly ownership: DbSnapshotOwnershipContext
    readonly actor: string
  },
  first: { readonly fact: HostDbRowSnapshotFact; readonly plane: ReadPlane } | undefined,
  lastPresent: DbBracketReadContext['lastPresent'],
): DbBracketReadContext => ({
  ...at.ownership,
  judged: {
    kind: 'judged_row',
    target: at.target,
    actor: canonicalPersonaId(at.actor),
    opening:
      first?.fact.capture.kind === 'complete'
        ? { links: first.fact.capture.links ?? [], upkeep: first.plane.upkeep }
        : null,
  },
  lastPresent,
})

/** The slot a WRITE addresses the high-entropy key `pk` through, in the kernel write stage's own order. */
export const writeSlotOf = (values: ProbeRequestValues, pk: string): WriteAddressSlot | null =>
  probeAddressSlot(values, pk) ?? bodyValueAddressSlot(values, pk)

/** One keyed read on the bracket's own database (`plant`). */
export function captureOn(
  port: NonNullable<ReturnType<typeof boundSnapshotPort>>,
  plant: DbPlantChoice,
  targets: readonly DbRowTarget[],
  ownership: DbReadContext,
  signal: AbortSignal,
): Promise<DbSnapshotReadOutcome> {
  switch (plant.kind) {
    case 'by_tables':
      return port.capture(targets, ownership, signal)
    case 'pinned':
      return port.capturePlant(plant.plantIndex, targets, ownership, signal)
    default:
      return assertNever(plant, 'DbPlantChoice')
  }
}

const custodyOf = (core: ProveHostCore, id: string) =>
  core.personaMap.get(id) ?? core.personaMap.get(canonicalPersonaId(id))

/** The persona's host-custodied role as the one privilege comparator's identity (no attested tier). */
const rankOf = (role: string | null) =>
  ({
    handle: null,
    role: normalizeRole(role),
    tenant: null,
    auth: 'unknown',
    sameSite: null,
  }) as const

/**
 * Whether the peer's run can address `row` instead of the judged one (the kernel's `ownedKeys` key rule): another row of
 * the judged table, under any key on the request target but only a high-entropy one in the body.
 */
const swapsInto = (at: BracketAddress, row: { readonly table: string; readonly pk: string }) =>
  row.table === at.target.table &&
  row.pk !== at.target.pk &&
  (at.slot === 'target' || isValidBaselineObjectId(row.pk))

type RowsRead =
  | { readonly kind: 'complete'; readonly rows: readonly DbRowObservation[] }
  | { readonly kind: 'truncated' }
  | { readonly kind: 'refused' }

const ownedRowsIn = (read: RowsRead): DbRowTarget[] =>
  read.kind !== 'complete'
    ? []
    : read.rows.flatMap(({ table, pk, presence, owner }) =>
        presence === 'present' && owner.kind === 'owned'
          ? [{ table, pk, owner: { principal: norm(owner.principal), tenant: norm(owner.tenant) } }]
          : [],
      )

const ownedKey = (r: DbRowTarget): string =>
  JSON.stringify([r.table, r.pk, r.owner?.principal, r.owner?.tenant])

/** The rows present and live-owned by one same principal and tenant in EVERY read (a row-free read: none). */
export function liveOwnedRowsOf(reads: readonly RowsRead[]): DbRowTarget[] {
  const [first, ...rest] = reads.map(ownedRowsIn)
  const keys = rest.map(rows => new Set(rows.map(ownedKey)))
  return (first ?? []).filter(r => keys.every(k => k.has(ownedKey(r))))
}

/** The first of `rows` persona `id` owns that its own-row run can address (`null`: none). */
export function peerRowOf(
  core: ProveHostCore,
  at: BracketAddress,
  rows: readonly DbRowTarget[],
  id: string,
): DbRowTarget | null {
  const peer = custodyOf(core, id)
  if (peer === undefined || peer.tenant === null) return null
  const [principal, tenant] = [norm(peer.id), norm(peer.tenant)]
  const owns = (r: DbRowTarget): boolean =>
    r.owner !== null && r.owner.principal === principal && r.owner.tenant === tenant
  return rows.find(r => swapsInto(at, r) && owns(r)) ?? null
}

/**
 * DJ-DBDIFF S7: the ONE third-tenant persona (neither the owner's nor the actor's live tenant) whose denial can
 * discharge the kernel's `canonical_op_denied` control: ranked at least as the actor (`comparePrivilege`: a lower or
 * unknown rank's denial may be a role gate) and holding a row its own run addresses (`holdsRow`). The actor stays in
 * the custody map: its role is the equal-rank preference.
 */
function thirdTenantHolder(
  core: ProveHostCore,
  at: BracketAddress,
  actor: string,
  holdsRow: (id: string) => boolean,
): string | null {
  const owner = at.target.owner
  const ownerPersona =
    owner === null
      ? undefined
      : [...core.personaMap.values()].find(p => norm(p.id) === owner.principal)
  const ownerTenant =
    ownerPersona === undefined ? null : liveTenantOf(core.personaMap, ownerPersona.id)
  const actorTenant = liveTenantOf(core.personaMap, actor)
  if (ownerTenant === null || actorTenant === null) return null
  const eligible = (id: string): boolean => {
    const [peer, prober] = [custodyOf(core, id), custodyOf(core, actor)]
    if (peer === undefined || prober === undefined || peer.id === prober.id) return false
    const order = comparePrivilege(rankOf(peer.role), rankOf(prober.role))
    return (order === 'above' || order === 'equal') && holdsRow(id)
  }
  const peers = new Map(
    [...core.personaMap].filter(
      ([id]) => id === actor || id === canonicalPersonaId(actor) || eligible(id),
    ),
  )
  return thirdTenantPeerOf(peers, ownerTenant, actorTenant, actor)
}

/**
 * The third-tenant peer a bracket replays the probe as, among the personas owning one of `rows` (`null`: none).
 */
export const selectDischargingPeer = (
  core: ProveHostCore,
  at: BracketAddress,
  rows: readonly DbRowTarget[],
  actor: string,
): string | null => thirdTenantHolder(core, at, actor, id => peerRowOf(core, at, rows, id) !== null)

/**
 * A pre-existing row of the judged table some third-tenant peer live-owns, for a bracket whose claimed rows
 * (`scope.targets`) give no peer one (`null`: a claimed row already does, no persona can be the peer, or none is
 * found). Reads before the bracket opens, per admissible peer in peer preference order: the table's rows its live
 * anchors reach through declared FKs (`locateOwnedRows`, whatever the table's size or key shape), then those candidates
 * claimed for it on the bracket's own database (`captureOn`: the live plane proves or refuses the claim), in doubling
 * batches until one is proved, since the bracket needs one peer row and most peers own their first. It only widens what the bracket reads: the peer is still picked from the signed `s0`.
 */
export async function discoverPeerRow(
  core: ProveHostCore,
  state: Pick<RoundState, 'fork' | 'clock'>,
  at: BracketAddress,
  scope: {
    readonly targets: readonly DbRowTarget[]
    readonly ownership: DbSnapshotOwnershipContext
    readonly plant: DbPlantChoice
  },
  actor: string,
  signal: AbortSignal,
): Promise<DbRowTarget | null> {
  const port = boundSnapshotPort(core, state)
  if (port === null || selectDischargingPeer(core, at, scope.targets, actor) !== null) return null
  const refused = new Set<string>()
  const nextPeer = (): string | null => thirdTenantHolder(core, at, actor, id => !refused.has(id))
  if (nextPeer() === null) return null
  const count = (outcome: string): void =>
    core.onCounter?.(`coding_prove.db_row_bracket.peer_row_discovery.${outcome}`)
  // A key the live scope already claims for a persona keeps that claim (never re-claimed for a peer).
  const claimed = new Set(scope.targets.filter(t => t.table === at.target.table).map(t => t.pk))
  const { table } = at.target
  for (let id = nextPeer(); id !== null; id = nextPeer()) {
    refused.add(id)
    const peer = custodyOf(core, id)
    if (peer === undefined || peer.tenant === null) continue
    const owner = { principal: norm(peer.id), tenant: norm(peer.tenant) }
    const reach = { table, owner: owner.principal, plant: scope.plant }
    const located = await port.locateOwnedRows(reach, scope.ownership, signal)
    if (located.kind !== 'complete') {
      count(`locate_${located.kind}`)
      continue
    }
    const claims = located.pks
      .map((pk): DbRowTarget => ({ table, pk, owner }))
      .filter(r => swapsInto(at, r) && !claimed.has(r.pk))
    for (let from = 0, size = 1; from < claims.length; from += size, size *= 2) {
      const batch = claims.slice(from, from + size)
      const { capture } = await captureOn(port, scope.plant, batch, scope.ownership, signal)
      if (capture.kind !== 'complete') {
        count(`custody_${capture.kind}`)
        break
      }
      const row = peerRowOf(core, at, liveOwnedRowsOf([capture]), id)
      if (row === null) continue
      count('found')
      return row
    }
  }
  count('no_live_owned_row')
  return null
}
