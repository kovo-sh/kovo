/**
 * Stage E: the prober's own page never settles its own write (rung 1, `<5s`, `$0`, unmocked). SYNTHETIC capsules on a
 * generic app. The prober reads another principal's page, writes to it, and is shown the submitted text once: no other
 * principal saw a change, so the attempt carries no lead. The twin beside it adds the owner's readback of the write.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { stageEReadingOf } from '../src/server/verify/leads/stage-e-reading.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

const NOTE = '/notes/42'
const MINT = 'kovo-mut-51c78d20e4aa'
const OWNER_SEED = 'kovo-seed-9f03b7c2d615'
const REJECT_CODE = 'effect_policy_open'

const fact = (
  exchangeId: string,
  seq: number,
  who: 'ada' | 'bob',
  method: string,
  over: Partial<KisFact>,
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: 'http://app-a.test', method, path: NOTE, status: 200 },
  ...{ requestHeaders: {}, responseHeaders: {}, actorPersona: who, isAnonymous: false },
  actorTenant: who === 'bob' ? 'org-b' : 'org-a',
  ...over,
})
const page = (text: string): Partial<KisFact> => ({
  responseBody: `<html><body><h1>${OWNER_SEED}</h1><p>${text}</p></body></html>`,
})

function attempt(
  oracle: 'intra_tenant_rbac' | 'race_condition',
  beside: readonly KisFact[] = [],
): KernelInputSnapshotV1 {
  const s = exportSnapshotOf(
    [
      // The host knows the seed's owner only as a recorded principal.
      fact('owner-home', 0, 'ada', 'GET', { path: '/home', ...page('home') }),
      fact('before', 2, 'bob', 'GET', page('old')),
      fact('p', 5, 'bob', 'PUT', {
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify({ body: MINT }),
        ...{ responseBody: '{"ok":true}', responseJson: { ok: true } },
      }),
      fact('after', 9, 'bob', 'GET', page(MINT)),
      ...beside,
    ],
    'p',
  )
  return {
    ...{ ...s, oracle, reasonCode: REJECT_CODE },
    canaries: [
      {
        ...{ value: OWNER_SEED, purpose: 'victim_seed', ownerPersona: 'ada', ownerTenant: 'org-a' },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      },
    ],
    claims: { ...s.claims, mode: 'write', before: 'before', after: 'after', mutationCanary: MINT },
    verdict: {
      confirmed: false,
      reasonCode: REJECT_CODE,
      rejectedBy: REJECT_CODE,
      reason: 'rejected',
    },
  }
}
const readingOf = (s: KernelInputSnapshotV1) => stageEReadingOf(s, REJECT_CODE)
const deltaOf = (s: KernelInputSnapshotV1) =>
  readbackDeltaOf(
    s,
    s.facts.find(f => f.exchangeId === 'p')!,
  )
const leadsOf = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-0', snapshot }], confirmed: [] }).leads.length

const OWNER_READS = [
  fact('owner-before', 1, 'ada', 'GET', page('old')),
  fact('owner-after', 10, 'ada', 'GET', page(MINT)),
]

describe("Stage E over the prober's own page", () => {
  test("CLEAN: an echo on a page that carries the owner's mint settles nothing", () => {
    const s = attempt('intra_tenant_rbac')
    assert.notEqual(deltaOf(s), null, "premise: the prober's own reads form a delta")
    assert.equal(readingOf(s), 'unsettled')
    assert.equal(leadsOf(s), 0)
  })

  test('CLEAN: nor does it for a claim that is no access-control question', () => {
    const s = attempt('race_condition')
    assert.notEqual(deltaOf(s), null, "premise: the prober's own reads form a delta")
    assert.equal(readingOf(s), 'unsettled')
  })

  test("TP: the owner's readback of the same write settles it", () => {
    const s = attempt('intra_tenant_rbac', OWNER_READS)
    assert.equal(readingOf(s), 'none')
    assert.equal(leadsOf(s), 1)
    assert.equal(readingOf(attempt('race_condition', OWNER_READS)), 'none')
  })
})
