/**
 * KIS planted-row reader (`layer: verify/replay`): the ONE reading of the host planted rows a sealed
 * `kernel_input_snapshots` capsule attests. A live capsule holds them only as the `planted_row_custody` observations of
 * its sealed binding ledger. Capsules recorded before that hold them on the canary (`KisCanary`); that frozen shape is
 * decode-only (nothing stamps it any more) and never reaches the kernel's mint ledger:
 *   - `custody`        <- `plantedRow: { table, pk }` + `plantedRowSlot: 'custody'` + `plantedRowOwnerFk: 'owned'` (the
 *                         host-sealed owner-FK walk outcome; a `custody` tag without it is unattested and refused), plus
 *                         `plantedRowCarrier` (DJ-WIRE-ANCHOR F3: the host-observed wire address carrier of the pk on the
 *                         mint request) when the recorded row carried one
 *   - `legacy_pk_only` <- `plantedRow: { table, pk }` (no slot tag: the exact pre-C106 SWEEP2 shape)
 *   - `none`           <- neither field
 *
 * Decoding fails closed: a malformed row handle, an unknown slot tag, a slot tag without a row, a `custody` tag
 * without the sealed `owned` owner-FK walk (or an owner-FK walk without the `custody` tag), or a carrier that is
 * malformed or rides a non-`custody` row is a decode error
 * (the capsule is refused), never a silently dropped row; custody is never re-attested from an untagged row.
 */
import type { PlantedRowOwnerFkWalk } from '../../../domain.ts'
import type { AddressCarrier } from '../../kernel/support/object-address-planes.ts'
import type { PlantedRowRef, PlantedRowSlot } from '../coding-prove/prove-db-plant-binding.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'
import { ADDRESS_PLANES, closedTagOf } from './kis-closed-tags.ts'

/** The capsule canary's slot tag of a host-custody planted row (absent on legacy and row-less canaries). */
export const KIS_PLANTED_ROW_CUSTODY_TAG = 'custody' as const

/** The capsule canary's sealed owner-FK walk of a custody row: only an `owned` walk is ever custody. */
const KIS_PLANTED_ROW_OWNED: Extract<PlantedRowOwnerFkWalk, 'owned'> = 'owned'

/** The planted-row fields of one capsule canary (`KisCanary`). */
export interface KisPlantedRowFields {
  readonly plantedRow?: PlantedRowRef
  readonly plantedRowSlot?: typeof KIS_PLANTED_ROW_CUSTODY_TAG
  /** Host-sealed owner-FK walk outcome; present exactly on `custody` slots. */
  readonly plantedRowOwnerFk?: typeof KIS_PLANTED_ROW_OWNED
  /** DJ-WIRE-ANCHOR F3: the custody row's host-observed pk address carrier; only ever beside a `custody` tag. */
  readonly plantedRowCarrier?: AddressCarrier
}

/** DJ-WIRE-ANCHOR F3: a recorded custody row with the wire address carrier its pk rode on the mint request. */
export interface CarriedPlantedRowRef extends PlantedRowRef {
  readonly carrier: AddressCarrier
}

/** A capsule canary's decoded slot, or the structural reason it is refused. */
export type KisPlantedRowDecode =
  | {
      readonly ok: true
      readonly slot:
        | PlantedRowSlot
        | { readonly kind: 'custody'; readonly row: CarriedPlantedRowRef }
    }
  | {
      readonly ok: false
      readonly reason:
        | 'malformed_planted_row'
        | 'unknown_slot_tag'
        | 'slot_tag_without_row'
        | 'custody_unattested'
        | 'owner_fk_without_custody'
        | 'malformed_carrier'
        | 'carrier_without_custody'
    }

const isObj = (v: unknown): v is object => typeof v === 'object' && v !== null && !Array.isArray(v)

/** `v` is exactly one {@link AddressCarrier} arm: its own keys and value types, nothing else (lossless, fail closed). */
function isAddressCarrier(v: unknown): v is AddressCarrier {
  if (!isObj(v)) return false
  const at = (k: string): unknown => Reflect.get(v, k),
    keys = Object.keys(v).sort().join(',')
  const text = (k: string): boolean => typeof at(k) === 'string'
  const tag = closedTagOf(ADDRESS_PLANES, at('plane'))
  switch (tag) {
    case 'path': {
      const i = at('index')
      return (
        keys === 'index,plane,terminal' &&
        Number.isSafeInteger(i) &&
        (i as number) >= 0 &&
        typeof at('terminal') === 'boolean'
      )
    }
    case 'form':
      return keys === 'foldedKey,plane' && text('foldedKey')
    case 'query':
      return (
        text('foldedKey') &&
        (keys === 'foldedKey,plane' || (keys === 'filterKey,foldedKey,plane' && text('filterKey')))
      )
    case 'body_json':
      return (
        keys === 'listed,plane,slotPath' && text('slotPath') && typeof at('listed') === 'boolean'
      )
    case 'header':
      return keys === 'name,plane' && text('name')
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'AddressCarrier')
  }
}

/**
 * Decode one untrusted capsule canary's planted-row fields. An untagged `{ table, pk }` row is `legacy_pk_only` (read
 * compat for SWEEP2 cassettes sealed before the slot tag existed); a `custody` tag decodes as custody only beside the
 * sealed `owned` owner-FK walk (never inferred from the tag alone); anything else malformed is refused.
 */
export function decodeKisPlantedRow(canary: unknown): KisPlantedRowDecode {
  const raw = isObj(canary) ? Reflect.get(canary, 'plantedRow') : undefined
  const tag = isObj(canary) ? Reflect.get(canary, 'plantedRowSlot') : undefined
  const ownerFk = isObj(canary) ? Reflect.get(canary, 'plantedRowOwnerFk') : undefined
  const carrier = isObj(canary) ? Reflect.get(canary, 'plantedRowCarrier') : undefined
  if (tag !== undefined && tag !== KIS_PLANTED_ROW_CUSTODY_TAG)
    return { ok: false, reason: 'unknown_slot_tag' }
  if (tag === undefined && ownerFk !== undefined)
    return { ok: false, reason: 'owner_fk_without_custody' }
  if (carrier !== undefined && !isAddressCarrier(carrier))
    return { ok: false, reason: 'malformed_carrier' }
  if (tag === undefined && carrier !== undefined)
    return { ok: false, reason: 'carrier_without_custody' }
  if (raw === undefined)
    return tag === undefined
      ? { ok: true, slot: { kind: 'none' } }
      : { ok: false, reason: 'slot_tag_without_row' }
  const table = isObj(raw) ? Reflect.get(raw, 'table') : undefined
  const pk = isObj(raw) ? Reflect.get(raw, 'pk') : undefined
  if (typeof table !== 'string' || typeof pk !== 'string')
    return { ok: false, reason: 'malformed_planted_row' }
  const row = { table, pk }
  if (tag === undefined) return { ok: true, slot: { kind: 'legacy_pk_only', row } }
  if (ownerFk !== KIS_PLANTED_ROW_OWNED) return { ok: false, reason: 'custody_unattested' }
  if (carrier === undefined) return { ok: true, slot: { kind: 'custody', row } }
  return { ok: true, slot: { kind: 'custody', row: { ...row, carrier } } }
}

/** A host-custody planted row of a capsule: the marker the host planted and the primary key of its row. */
export interface KisPlantedCustodyRow {
  readonly plaintext: string
  readonly pk: string
}

/**
 * Every planted row `capsule` attests under host custody: the sealed ledger's `planted_row_custody` observations, and
 * the `custody` canaries of a capsule recorded before the ledger held them. A `legacy_pk_only` row is never custody.
 */
export function kisPlantedCustodyRowsOf(
  capsule: Pick<KernelInputSnapshotV1, 'canaries' | 'bindingLedger'>,
): readonly KisPlantedCustodyRow[] {
  const sealed = (capsule.bindingLedger?.entries ?? []).flatMap(({ observation: o }) =>
    o.kind === 'planted_row_custody' ? [{ plaintext: o.row.plaintext, pk: o.row.pk }] : [],
  )
  const frozen = capsule.canaries.flatMap(canary => {
    const d = decodeKisPlantedRow(canary)
    return d.ok && d.slot.kind === 'custody' ? [{ plaintext: canary.value, pk: d.slot.row.pk }] : []
  })
  return [...sealed, ...frozen]
}
