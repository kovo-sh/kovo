/**
 * KIS planted-row codec (`layer: verify/replay`): the ONE lossless encoding of a mint-ledger record's
 * {@link PlantedRowSlot} inside a sealed `kernel_input_snapshots` capsule canary (`KisCanary`).
 *
 * Wire shape (additive, so pre-C106 SWEEP2 cassettes replay unmodified):
 *   - `custody`        -> `plantedRow: { table, pk }` + `plantedRowSlot: 'custody'` + `plantedRowOwnerFk: 'owned'` (the
 *                         host-sealed owner-FK walk outcome; a `custody` tag without it is unattested and refused), plus
 *                         `plantedRowCarrier` (DJ-WIRE-ANCHOR F3: the host-observed wire address carrier of the pk on the
 *                         mint request, `carriedPlantedRowOf`) when the live row carried one
 *   - `legacy_pk_only` -> `plantedRow: { table, pk }` (no slot tag: the exact pre-C106 SWEEP2 shape)
 *   - `none`           -> neither field
 *
 * Decoding fails closed: a malformed row handle, an unknown slot tag, a slot tag without a row, a `custody` tag
 * without the sealed `owned` owner-FK walk (or an owner-FK walk without the `custody` tag), or a carrier that is
 * malformed or rides a non-`custody` row is a decode error
 * (the capsule is refused), never a silently dropped row. Replay parity: both row-bearing slots hydrate the kernel's
 * `HostCanaryMintRecord.plantedRow` exactly as the live kernel saw it; custody is never re-attested from an untagged row.
 */
import type { PlantedRowOwnerFkWalk } from '../../../domain.ts'
import type { AddressCarrier } from '../../kernel/support/object-address-planes.ts'
import type { PlantedRowRef, PlantedRowSlot } from '../coding-prove/prove-db-plant-binding.ts'
import { assertNever } from '../../../shared/run-status.ts'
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

/** A capsule canary's decoded slot, or the structural reason it is refused. */
export type KisPlantedRowDecode =
  | { readonly ok: true; readonly slot: PlantedRowSlot }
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

/** The carrier a live / decoded custody row rides with (`null`: none recorded). */
const rowCarrierOf = (row: PlantedRowRef): AddressCarrier | null => {
  const c: unknown = Reflect.get(row, 'carrier')
  return isAddressCarrier(c) ? c : null
}

/** Encode one slot as capsule canary fields ({@link KisPlantedRowFields}). */
export function encodeKisPlantedRow(slot: PlantedRowSlot): KisPlantedRowFields {
  switch (slot.kind) {
    case 'custody': {
      const carrier = rowCarrierOf(slot.row)
      return {
        plantedRow: { table: slot.row.table, pk: slot.row.pk },
        plantedRowSlot: KIS_PLANTED_ROW_CUSTODY_TAG,
        plantedRowOwnerFk: KIS_PLANTED_ROW_OWNED,
        ...(carrier ? { plantedRowCarrier: carrier } : {}),
      }
    }
    case 'legacy_pk_only':
      return { plantedRow: { ...slot.row } }
    case 'none':
      return {}
    default:
      return assertNever(slot, 'PlantedRowSlot')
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
  return {
    ok: true,
    slot: { kind: 'custody', row: carrier === undefined ? row : { ...row, carrier } },
  }
}

/**
 * The live capture slot of a kernel mint-ledger record: the host stamps `plantedRow` only from a `custody` slot
 * (`plantedRowSlotOf` / a bound `db_plant_custody` seed), so a row-bearing live record encodes as custody, keeping the
 * F3 wire address carrier the host attached to it (`carriedPlantedRowOf`).
 */
export function liveMintPlantedRowSlot(record: {
  readonly plantedRow?: PlantedRowRef
}): PlantedRowSlot {
  const r = record.plantedRow
  if (r === undefined) return { kind: 'none' }
  const carrier = rowCarrierOf(r)
  return {
    kind: 'custody',
    row: carrier ? { table: r.table, pk: r.pk, carrier } : { table: r.table, pk: r.pk },
  }
}

/** The kernel's `HostCanaryMintRecord.plantedRow` of a decoded slot (replay parity: both row slots hand the row). */
export function kernelPlantedRowOf(slot: PlantedRowSlot): { readonly plantedRow?: PlantedRowRef } {
  switch (slot.kind) {
    case 'custody': {
      const carrier = rowCarrierOf(slot.row) // F3: the kernel `plantedRowSlot` reads a carried row as `custody`
      return {
        plantedRow: { table: slot.row.table, pk: slot.row.pk, ...(carrier ? { carrier } : {}) },
      }
    }
    case 'legacy_pk_only':
      return { plantedRow: { table: slot.row.table, pk: slot.row.pk } }
    case 'none':
      return {}
    default:
      return assertNever(slot, 'PlantedRowSlot')
  }
}
