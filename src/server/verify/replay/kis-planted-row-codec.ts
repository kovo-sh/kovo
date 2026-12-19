/**
 * KIS planted-row codec (`layer: verify/replay`): the ONE lossless encoding of a mint-ledger record's
 * {@link PlantedRowSlot} inside a sealed `kernel_input_snapshots` capsule canary (`KisCanary`).
 *
 * Wire shape (additive, so pre-C106 SWEEP2 cassettes replay unmodified):
 *   - `custody`        -> `plantedRow: { table, pk }` + `plantedRowSlot: 'custody'`
 *   - `legacy_pk_only` -> `plantedRow: { table, pk }` (no slot tag: the exact pre-C106 SWEEP2 shape)
 *   - `none`           -> neither field
 *
 * Decoding fails closed: a malformed row handle, an unknown slot tag, or a slot tag without a row is a decode error
 * (the capsule is refused), never a silently dropped row. Replay parity: both row-bearing slots hydrate the kernel's
 * `HostCanaryMintRecord.plantedRow` exactly as the live kernel saw it; custody is never re-attested from an untagged row.
 */
import type { PlantedRowRef, PlantedRowSlot } from '../coding-prove/prove-db-plant-binding.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** The capsule canary's slot tag of a host-custody planted row (absent on legacy and row-less canaries). */
export const KIS_PLANTED_ROW_CUSTODY_TAG = 'custody' as const

/** The planted-row fields of one capsule canary (`KisCanary`). */
export interface KisPlantedRowFields {
  readonly plantedRow?: PlantedRowRef
  readonly plantedRowSlot?: typeof KIS_PLANTED_ROW_CUSTODY_TAG
}

/** A capsule canary's decoded slot, or the structural reason it is refused. */
export type KisPlantedRowDecode =
  | { readonly ok: true; readonly slot: PlantedRowSlot }
  | {
      readonly ok: false
      readonly reason: 'malformed_planted_row' | 'unknown_slot_tag' | 'slot_tag_without_row'
    }

const isObj = (v: unknown): v is object => typeof v === 'object' && v !== null && !Array.isArray(v)

/** Encode one slot as capsule canary fields ({@link KisPlantedRowFields}). */
export function encodeKisPlantedRow(slot: PlantedRowSlot): KisPlantedRowFields {
  switch (slot.kind) {
    case 'custody':
      return { plantedRow: { ...slot.row }, plantedRowSlot: KIS_PLANTED_ROW_CUSTODY_TAG }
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
 * compat for SWEEP2 cassettes sealed before the slot tag existed); anything else malformed is refused.
 */
export function decodeKisPlantedRow(canary: unknown): KisPlantedRowDecode {
  const raw = isObj(canary) ? Reflect.get(canary, 'plantedRow') : undefined
  const tag = isObj(canary) ? Reflect.get(canary, 'plantedRowSlot') : undefined
  if (tag !== undefined && tag !== KIS_PLANTED_ROW_CUSTODY_TAG)
    return { ok: false, reason: 'unknown_slot_tag' }
  if (raw === undefined)
    return tag === undefined
      ? { ok: true, slot: { kind: 'none' } }
      : { ok: false, reason: 'slot_tag_without_row' }
  const table = isObj(raw) ? Reflect.get(raw, 'table') : undefined
  const pk = isObj(raw) ? Reflect.get(raw, 'pk') : undefined
  if (typeof table !== 'string' || typeof pk !== 'string')
    return { ok: false, reason: 'malformed_planted_row' }
  const row = { table, pk }
  return {
    ok: true,
    slot: tag === undefined ? { kind: 'legacy_pk_only', row } : { kind: 'custody', row },
  }
}

/**
 * The live capture slot of a kernel mint-ledger record: the host stamps `plantedRow` only from a `custody` slot
 * (`plantedRowSlotOf` / a bound `db_plant_custody` seed), so a row-bearing live record encodes as custody.
 */
export const liveMintPlantedRowSlot = (record: {
  readonly plantedRow?: PlantedRowRef
}): PlantedRowSlot =>
  record.plantedRow !== undefined
    ? { kind: 'custody', row: { table: record.plantedRow.table, pk: record.plantedRow.pk } }
    : { kind: 'none' }

/** The kernel's `HostCanaryMintRecord.plantedRow` of a decoded slot (replay parity: both row slots hand the row). */
export function kernelPlantedRowOf(slot: PlantedRowSlot): { readonly plantedRow?: PlantedRowRef } {
  switch (slot.kind) {
    case 'custody':
    case 'legacy_pk_only':
      return { plantedRow: { ...slot.row } }
    case 'none':
      return {}
    default:
      return assertNever(slot, 'PlantedRowSlot')
  }
}
