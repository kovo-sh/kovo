/**
 * T1C planted credit (`tenancy-db-planted-credit.ts`): every credit leg flips alone. Each case replays a recorded parity
 * pin through the untouched kernel with one fact changed, so a leg that stops vetoing (or starts over-vetoing) fails here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  R305_BF_FACTORIES,
  R305_BF_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bf-planted-key-alias.mts'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { PersonaPlantedRow } from '../src/domain.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { pinRunGrantCustody, resolveTenancyPin } from './helpers/parity-tenancy-pin.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface PinExchange {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
}
interface PinCase {
  id: string
  exchanges: PinExchange[]
  personas: { handle: string; tenant: string; role: string; headerValue: string }[]
  tenancyPin: {
    peerIsolation?: boolean
    bindingLedger: {
      entries: { observation: { holders: string[]; readback: string; row: Row } }[]
    }
  }
}
interface Row {
  pk: string
  markerCol: string
  ownerFkWalk: string
  fkParents: { parentPk: string }[]
}

const TP = 'r305-t1cplanted-credit-html-readback-tp'
const PAGE = 'r305-t1cplanted-small-int-query-page-fp'
const load = (id: string): PinCase =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

type LedgerOf = (c: PinCase, xs: readonly TenancyCanaryExchange[]) => SealedHostBindingLedger
const UNBOUND = 'victim_object_binding_missing'
const custody = (c: PinCase) => c.tenancyPin.bindingLedger.entries[0]!.observation
const exchange = (c: PinCase, id: string) => c.exchanges.find(x => x.id === id)!

test('every R3-05 key-alias mutant of the confirming pin rejects (now an open policy, Tier 2)', () => {
  const c = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${TP}.json`, import.meta.url), 'utf8'),
  ) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  assert.equal(judgeRecordedTenancy(input).rejectedBy, 'effect_policy_open')
  const variants = R305_BF_VARIANTS.aliasPlantedKeyAsSharedView
  for (const v of variants) {
    const r = R305_BF_FACTORIES.aliasPlantedKeyAsSharedView(v)({
      kind: 'oracle_input',
      oracle: 'tenancy_canary',
      input: structuredClone(input),
    })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', v)
    assert.equal(
      judgeRecordedTenancy(r.mutated.input as TenancyCanaryInput).rejectedBy,
      UNBOUND,
      v,
    )
  }
})

test('the ledger the live producer seals credits the owner and still vetoes a prober who holds the row', () => {
  const c = load(TP)
  const seen: string[][] = []
  // The host persona key form (persona id, NUL, tenant): never the bare handle the kernel names a principal by.
  assert.deepEqual(seen, [
    ['owner_a\u0000tenant-a'],
    ['member_b\u0000tenant-b', 'owner_a\u0000tenant-a'],
  ])
})
