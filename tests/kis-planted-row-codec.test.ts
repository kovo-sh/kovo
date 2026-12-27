/**
 * KIS planted-row reader (`kis-planted-row-codec.ts`): the frozen, decode-only `PlantedRowSlot` of a recorded capsule
 * canary, and the one custody reading over it and the sealed binding ledger. `custody` decodes with its slot tag; an untagged SWEEP2-era row decodes as `legacy_pk_only` (read compat,
 * never re-attested as custody); a malformed row, an unknown tag or a tag without a row is refused, and
 * `parseKernelInputSnapshot` refuses the whole capsule (fail closed, never a silently dropped row). OB-W1B: a `custody`
 * tag decodes only beside the host-sealed `plantedRowOwnerFk: 'owned'` walk; a bare or foreign-walk custody tag is
 * `custody_unattested` (never silently custody, never downgraded to legacy).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import {
  decodeKisPlantedRow,
  kisPlantedCustodyRowsOf,
} from '../src/server/verify/replay/kis-planted-row-codec.ts'

const ROW = { table: 'items', pk: 'pk-7' }
/** The recorded canary fields of a custody row. */
const CUSTODY = { plantedRow: ROW, plantedRowSlot: 'custody', plantedRowOwnerFk: 'owned' } as const
const CARRIER = { plane: 'path', index: 3, terminal: false } as const

const capsuleWith = (canary: object) =>
  JSON.stringify({
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    facts: [],
    claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
    canaries: [
      { value: 'v', purpose: 'victim_seed', ownerPersona: 'a', ownerTenant: 't', ...canary },
    ],
    verdict: { confirmed: false },
  })

describe('planted-row slot codec', () => {
  it('decodes every frozen slot; an untagged SWEEP2 row is legacy_pk_only, never re-attested as custody', () => {
    const slots: [object, object][] = [
      [CUSTODY, { kind: 'custody', row: ROW }],
      [
        { ...CUSTODY, plantedRowCarrier: CARRIER },
        { kind: 'custody', row: { ...ROW, carrier: CARRIER } },
      ],
      [{ plantedRow: ROW }, { kind: 'legacy_pk_only', row: ROW }],
      [{}, { kind: 'none' }],
    ]
    for (const [canary, slot] of slots)
      assert.deepEqual(decodeKisPlantedRow(canary), { ok: true, slot }, JSON.stringify(canary))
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
      [{ plantedRow: ROW, plantedRowCarrier: CARRIER }, 'carrier_without_custody'],
      [{ ...CUSTODY, plantedRowCarrier: { ...CARRIER, extra: 1 } }, 'malformed_carrier'],
    ]
    for (const [canary, reason] of cases)
      assert.deepEqual(decodeKisPlantedRow(canary), { ok: false, reason }, JSON.stringify(canary))
  })

  it('custody rows read from the sealed ledger and from frozen custody canaries, never from a legacy row', () => {
    const canary = {
      value: 'v',
      purpose: 'victim_seed',
      ownerPersona: 'a',
      ownerTenant: 't',
      mintedInExchangeId: null,
      mintedSeq: null,
    }
    const row = { ...ROW, plaintext: 'v', pkCol: 'id', markerCol: 'bio', fkParents: [] }
    const bindingLedger = {
      entries: [
        {
          observation: {
            kind: 'planted_row_custody',
            holders: [],
            row: { ...row, ownerFkWalk: 'owned' },
            readback: 'x1',
          },
        },
      ],
      refusals: [],
      principals: [],
    } as unknown as SealedHostBindingLedger
    const custody = [{ plaintext: 'v', pk: ROW.pk }]
    assert.deepEqual(kisPlantedCustodyRowsOf({ canaries: [canary], bindingLedger }), custody)
    assert.deepEqual(kisPlantedCustodyRowsOf({ canaries: [{ ...canary, ...CUSTODY }] }), custody)
    assert.deepEqual(kisPlantedCustodyRowsOf({ canaries: [{ ...canary, plantedRow: ROW }] }), [])
  })

  it('parseKernelInputSnapshot keeps legacy and custody capsules and refuses an undecodable slot', () => {
    assert.ok(
      parseKernelInputSnapshot(capsuleWith({ plantedRow: ROW })),
      'legacy SWEEP2 capsule parses',
    )
    assert.ok(parseKernelInputSnapshot(capsuleWith(CUSTODY)))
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
