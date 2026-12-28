/**
 * Track D3: the pre-seeded row a write probe addresses, as the DB write bracket's target (`layer: verify`; the bracket
 * itself: `prove-db-row-bracket.ts`), and the kernel's row-address judges read on a hop before it is sent.
 * Never branches on a route, table or column name.
 */
import { evaluateActorLink } from '../../kernel/causal/db-row-actor-link.ts'
import { keyPlaneNames } from '../../kernel/causal/db-row-diff-request-values.ts'
import { foldedId, type PartyIdentities } from '../../kernel/causal/db-row-diff-parties.ts'
import { indexSnapshot } from '../../kernel/causal/db-row-ownership.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { extractMailboxes } from '../../kernel/support/wire-identity-floor.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import type {
  DbPlantChoice,
  DbRowTarget,
  DbSnapshotReadOutcome,
} from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { captureOn, liveOwnedRowsOf, writeSlotOf } from './prove-db-bracket-peer.ts'
import {
  actorUnresolved,
  hopRequestValues,
  hopSmallIntAddresses,
  norm,
  plantedPersonasOf,
  requestCarriesCanary,
  signRoundDbRead,
} from './prove-db-bracket-scope.ts'
import { boundSnapshotPort } from './prove-db-universe-port.ts'
import { labSnapshotOf } from './prove-db-grant-closure.ts'
import { readRowsOf, steerUnlinkedTarget } from './prove-db-link-steer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import type { DbBracketScope } from './prove-db-bracket-ledger.ts'
import type { RoundState } from './prove-round-state.ts'

export type AddressingHop = Pick<
  PreProbeHop,
  'persona' | 'method' | 'resolvedUrl' | 'resolvedHeaders' | 'resolvedBody'
>

/** Whether a write hop addresses a row key, by the kernel's own row-address judges (`bracketTargetOf`). */
export function hopAddressesOf(
  hop: AddressingHop,
  values: NonNullable<ReturnType<typeof hopRequestValues>>,
): (pk: string) => boolean {
  return pk =>
    isValidBaselineObjectId(pk)
      ? writeSlotOf(values, pk) !== null
      : // A small integer key is one decoded request-target leaf: any other key never seals a view of the hop.
        values.target.has(pk) && hopSmallIntAddresses(hop, pk)
}

/** Every key the hop addresses a row by, verbatim: a decoded target leaf, a map key or (Rule E) a body value leaf. */
function addressedKeysOf(
  hop: AddressingHop,
  values: NonNullable<ReturnType<typeof hopRequestValues>>,
): string[] {
  const spelled = [...values.target, ...keyPlaneNames(values), ...values.carried]
  return [...new Set(spelled)].filter(hopAddressesOf(hop, values))
}

type LiveScope = Pick<DbBracketScope, 'ownership'>

/** What the host attests of one round persona, as the kernel's actor-link judge reads a party (never a wire value). */
function hostPartyIdentities(
  ownership: LiveScope['ownership'],
  who: { readonly id: string; readonly principal: string; readonly tenant: string },
): PartyIdentities {
  const attested = ownership.personas.find(p => p.handle === who.id)?.identities ?? []
  // A round persona's identities are exact host-attested spellings (`roundLabPersonasOf`).
  const spelled = attested.filter(v => typeof v === 'string')
  const names = new Set([who.principal, who.tenant, ...spelled])
  const mailboxes = new Set([...names].flatMap(extractMailboxes))
  return {
    ids: [...names].filter(v => isValidBaselineObjectId(v)).map(foldedId),
    names,
    mailboxes,
    ownMailboxes: mailboxes,
  }
}

/** A pre-seeded bracket target and the lab database it was located in. */
type PreSeededTarget =
  | {
      readonly kind: 'row'
      readonly target: DbRowTarget
      readonly plant: Extract<DbPlantChoice, { readonly kind: 'pinned' }>
    }
  | { readonly kind: 'none' }
  | { readonly kind: 'key_shared' }

const NONE: PreSeededTarget = { kind: 'none' }

const rowsShareKey = (a: DbRowObservation, b: DbRowObservation): boolean =>
  foldedId(a.pk) === foldedId(b.pk)

/**
 * D3: the ONE pre-seeded row the hop addresses, claimed for its live owner (`none`: none, or any guard below misses).
 * Asked only when the hop addresses no claimed row of the live scope (`resolveTargetBinding`). A planted row carries no
 * grant older than the run;
 * a pre-seeded one may (a share, a board membership, a parent organization), so the host proves its absence first:
 *   - address: exactly one row, over every table of every lab database, has a key the hop addresses, whole or as one
 *     component of a composite key (`locateAddressedRows`: a key-scoped read, so neither the lab's size nor a second
 *     database hides it). No canary says which of several rows under one key the route means: `key_shared`;
 *   - owner: the live FK walk proves the row owned by exactly one persona, of another tenant than the actor's, through
 *     walked FK links (a row with no owner FK is never `owned`; a persona's own identity row is refused);
 *   - no actor link: the kernel's own typed judge over the row's grant frontier and every other row of the lab
 *     (`evaluateActorLink` over `labSnapshotOf`), whichever database holds it. A link names its colliding cells to the prover. An uncovered
 *     table, a truncated or refused read, or an actor with no live identity row proves nothing and refuses.
 * It only names what the bracket reads: `s0`..`s3`, the controls and the kernel re-judge the row from signed reads.
 */
export async function preSeededTargetOf(
  core: ProveHostCore,
  state: RoundState,
  hop: AddressingHop,
  scope: LiveScope,
  signal: AbortSignal,
): Promise<PreSeededTarget> {
  const port = boundSnapshotPort(core, state)
  const values = hopRequestValues(hop)
  if (port === null || values === null) return NONE
  const parties = plantedPersonasOf(core)
  const actor = parties.find(p => p.principal === norm(canonicalPersonaId(hop.persona)))
  if (actor === undefined || parties.every(p => p.tenant === actor.tenant)) return NONE
  const miss = (outcome: string): PreSeededTarget => {
    core.onCounter?.(`coding_prove.db_row_bracket.preseeded_target.${outcome}`)
    return NONE
  }
  const keyShared = (): PreSeededTarget => {
    miss('address_ambiguous')
    return { kind: 'key_shared' }
  }
  const keys = addressedKeysOf(hop, values)
  if (keys.length === 0) return miss('unaddressed')
  const at = await port.locateAddressedRows(keys, signal)
  if (at.kind !== 'complete') return miss(`locate_${at.kind}`)
  const [named, ...more] = at.rows.filter(r => r.match === 'primary_key')
  if (named === undefined) return miss('unaddressed')
  const { row } = named
  if (more.length > 0)
    return more.some(m => rowsShareKey(m.row, row)) ? keyShared() : miss('address_ambiguous')
  const plant = { kind: 'pinned', plantIndex: named.plantIndex } as const
  // A row holding a canary drawn this round was written in-round, never pre-seeded: its owner is the canary locate's to
  // judge (an echoed canary has no one owner, CE-6), never this path's.
  const cells = row.cells.flatMap(c => (c.value.kind === 'text' ? [c.value.spelling] : []))
  if (state.canaries.some(c => cells.some(v => requestCarriesCanary(c.plaintext, v, undefined))))
    return miss('written_in_round')
  const owned: {
    who: (typeof parties)[number]
    target: DbRowTarget
    plane: DbSnapshotReadOutcome
  }[] = []
  for (const who of parties) {
    const owner = { principal: who.principal, tenant: who.tenant }
    const target: DbRowTarget = { table: row.table, pk: row.pk, owner }
    const plane = await captureOn(port, plant, [target], scope.ownership, signal)
    if (plane.capture.kind !== 'complete') return miss(`custody_${plane.capture.kind}`)
    if (liveOwnedRowsOf([plane.capture]).length === 1) owned.push({ who, target, plane })
  }
  const [only, ...others] = owned
  if (only === undefined) return miss('unowned')
  if (others.length > 0) return miss('owner_not_unique')
  const { who, target, plane } = only
  if (who.tenant === actor.tenant) return miss('owned_by_actor_tenant')
  const proof = plane.ownerProofs.get(rowKey(target))
  if (proof === undefined || proof.kind === 'identity_row') return miss('no_owner_fk_walk')
  if (actorUnresolved(plane, hop.persona)) return miss('actor_unresolved')
  const { capture } = plane
  if (capture.kind !== 'complete') return miss(`custody_${capture.kind}`)
  const scan = await port.scanGrantRows(named.plantIndex, signal)
  if (scan.kind !== 'complete') return miss(`grant_scan_${scan.kind}`)
  const covered = {
    ...capture,
    omittedTables: [...capture.omittedTables, ...scan.omittedTables],
  }
  // Signed only to be read back through the kernel's one snapshot integrity judge; never pushed on the round's ledger.
  const slot = {
    kind: 'scope',
    snapshotId: `${state.dbRowSnapshots.epochId}:preseeded`,
  } as const
  const signed = await signRoundDbRead(core, state, slot, 'round_tick', async () => ({
    ...plane,
    capture: covered,
  }))
  if (signed === null) return miss('frontier_unread')
  const s0 = indexSnapshot(signed.fact, state.dbRowSnapshots.signingKey)
  if (typeof s0 === 'string') return miss(`frontier.${s0}`)
  const r0 = s0.rows.get(rowKey(target))
  if (r0 === undefined) return miss('frontier_unread')
  const parted = {
    actor: { principal: actor.principal, tenant: actor.tenant },
    owner: { principal: who.principal, tenant: who.tenant },
    actorIds: hostPartyIdentities(scope.ownership, actor),
    ownerIds: hostPartyIdentities(scope.ownership, who),
  }
  const link = evaluateActorLink(labSnapshotOf(s0, scan), [r0], parted)
  if (link.kind === 'linked') {
    steerUnlinkedTarget(core, state, link.witness, [...readRowsOf(signed.fact), ...scan.rows])
    return miss('actor_linked')
  }
  // A composite key holding this one may be what the route means instead (a join row): judged after the link, whose
  // witness says more.
  if (at.rows.length > 1) return keyShared()
  core.onCounter?.('coding_prove.db_row_bracket.preseeded_target.found')
  return { kind: 'row', target, plant }
}
