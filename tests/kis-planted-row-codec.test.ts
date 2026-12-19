/**
 * KIS planted-row codec (`kis-planted-row-codec.ts`): the lossless `PlantedRowSlot` encoding of a sealed capsule
 * canary. `custody` round-trips with its slot tag; an untagged SWEEP2-era row decodes as `legacy_pk_only` (read compat,
 * never re-attested as custody); a malformed row, an unknown tag or a tag without a row is refused, and
 * `parseKernelInputSnapshot` refuses the whole capsule (fail closed, never a silently dropped row). OB-W1B: a `custody`
 * tag decodes only beside the host-sealed `plantedRowOwnerFk: 'owned'` walk; a bare or foreign-walk custody tag is
 * `custody_unattested` (never silently custody, never downgraded to legacy).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { PlantedRowSlot } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import {
  decodeKisPlantedRow,
  encodeKisPlantedRow,
  kernelPlantedRowOf,
  liveMintPlantedRowSlot,
} from '../src/server/verify/replay/kis-planted-row-codec.ts'

const ROW = { table: 'items', pk: 'pk-7' }

const capsuleWith = (canary: object) =>
  JSON.stringify({
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    facts: [],
    claims: { probe: 'p' },
    canaries: [
      { value: 'v', purpose: 'victim_seed', ownerPersona: 'a', ownerTenant: 't', ...canary },
    ],
    verdict: { confirmed: false },
  })

describe('planted-row slot codec', () => {
  it('round-trips every slot losslessly', () => {
    const slots: PlantedRowSlot[] = [
      { kind: 'custody', row: ROW },
      { kind: 'legacy_pk_only', row: ROW },
      { kind: 'none' },
    ]
    for (const slot of slots)
      assert.deepEqual(
        decodeKisPlantedRow(encodeKisPlantedRow(slot)),
        { ok: true, slot },
        slot.kind,
      )
  })

  it('an untagged SWEEP2 row is legacy_pk_only: the kernel still gets its row, custody is never re-attested', () => {
    const legacy = decodeKisPlantedRow({ plantedRow: ROW })
    assert.deepEqual(legacy, { ok: true, slot: { kind: 'legacy_pk_only', row: ROW } })
    assert.deepEqual(legacy.ok ? kernelPlantedRowOf(legacy.slot) : null, { plantedRow: ROW })
    assert.deepEqual(kernelPlantedRowOf({ kind: 'none' }), {})
  })

  it('refuses malformed rows, unknown tags and tags without a row', () => {
    const cases: [unknown, string][] = [
      [{ plantedRow: { table: 'items' } }, 'malformed_planted_row'],
      [{ plantedRow: { table: 'items', pk: 7 } }, 'malformed_planted_row'],
      [{ plantedRow: ['items', 'pk-7'] }, 'malformed_planted_row'],
      [{ plantedRow: ROW, plantedRowSlot: 'legacy_pk_only' }, 'unknown_slot_tag'],
      [{ plantedRowSlot: 'custody' }, 'slot_tag_without_row'],
      [{ plantedRow: ROW, plantedRowSlot: 'custody' }, 'custody_unattested'],
      [
        { plantedRow: ROW, plantedRowSlot: 'custody', plantedRowOwnerFk: 'owner_fk_foreign' },
        'custody_unattested',
      ],
      [
        { plantedRow: ROW, plantedRowSlot: 'custody', plantedRowOwnerFk: true },
        'custody_unattested',
      ],
      [{ plantedRow: ROW, plantedRowOwnerFk: 'owned' }, 'owner_fk_without_custody'],
      [{ plantedRowOwnerFk: 'owned' }, 'owner_fk_without_custody'],
    ]
    for (const [canary, reason] of cases)
      assert.deepEqual(decodeKisPlantedRow(canary), { ok: false, reason }, JSON.stringify(canary))
  })

  it('custody encodes with its sealed owned walk; only that shape decodes as custody', () => {
    assert.deepEqual(encodeKisPlantedRow({ kind: 'custody', row: ROW }), {
      plantedRow: ROW,
      plantedRowSlot: 'custody',
      plantedRowOwnerFk: 'owned',
    })
    assert.deepEqual(encodeKisPlantedRow({ kind: 'legacy_pk_only', row: ROW }), { plantedRow: ROW })
    assert.deepEqual(
      decodeKisPlantedRow({
        plantedRow: ROW,
        plantedRowSlot: 'custody',
        plantedRowOwnerFk: 'owned',
      }),
      { ok: true, slot: { kind: 'custody', row: ROW } },
    )
  })

  it('live capture: a host-stamped row is custody, a row-less record none', () => {
    assert.deepEqual(liveMintPlantedRowSlot({ plantedRow: ROW }), { kind: 'custody', row: ROW })
    assert.deepEqual(liveMintPlantedRowSlot({}), { kind: 'none' })
  })

  it('parseKernelInputSnapshot keeps legacy and custody capsules and refuses an undecodable slot', () => {
    assert.ok(
      parseKernelInputSnapshot(capsuleWith({ plantedRow: ROW })),
      'legacy SWEEP2 capsule parses',
    )
    assert.ok(
      parseKernelInputSnapshot(capsuleWith(encodeKisPlantedRow({ kind: 'custody', row: ROW }))),
    )
    assert.ok(parseKernelInputSnapshot(capsuleWith({})))
    assert.equal(parseKernelInputSnapshot(capsuleWith({ plantedRow: { table: 'items' } })), null)
    assert.equal(parseKernelInputSnapshot(capsuleWith({ plantedRowSlot: 'custody' })), null)
    assert.equal(
      parseKernelInputSnapshot(capsuleWith({ plantedRow: ROW, plantedRowSlot: 'custody' })),
      null,
      'an unattested custody tag refuses the whole capsule',
    )
  })
})
