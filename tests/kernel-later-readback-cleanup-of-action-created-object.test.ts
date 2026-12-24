// @kernel
/**
 * Proof for P1 candidate 10 (`laterReadbackReverts`, over-veto): the intervening-write excuse binds a write only to the
 * probe target or its acted-on item, never to the credited readback's own target. An owner who reads an object created
 * through an action route (`POST /api/invites/create` -> `{id}`), then DELETEs it as cleanup, then reads a 404, has the
 * cleanup ignored: the later 404 vetoes the created-object proof. The same flow through a collection probe
 * (`POST /api/invites`) is excused because the DELETE path sits below the probe path. The clean twin (the object
 * vanishes with no write at all) must keep rejecting.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_AR_IDS } from '../scripts/lib/clean-twin-mutators-r305-ar-collection-unrelated-write.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { findPersistence } from '../src/server/kernel/invariants/oracle-invariants-4.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'

const OWNER: ActorIdentity = {
  handle: 'owner_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}
const ID = 'inv_9Qx4Lm2KpZ7'
const ITEM = `/api/invites/${ID}`
const record = { id: ID, email: 'guest@example.test', tenant_id: 'tenant-a' }

const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  status,
  actor: OWNER,
  route: path,
  pathAndQuery: path,
  responseHeaders: { 'content-type': 'application/json' },
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
})

const chain = (probePath: string, cleanup: boolean): ImpactStep[] => [
  step('before', 'control', 'GET', '/api/settings', 200, { theme: 'dark' }),
  {
    ...step('prb', 'probe', 'POST', probePath, 201, record),
    requestJson: { email: 'guest@example.test' },
    requestBody: JSON.stringify({ email: 'guest@example.test' }),
  },
  step('after', 'control', 'GET', ITEM, 200, record),
  ...(cleanup ? [step('cleanup', 'control', 'DELETE', ITEM, 204)] : []),
  step('later', 'control', 'GET', ITEM, 404, { error: 'not_found' }),
]

const persisted = (steps: ImpactStep[]) =>
  findPersistence(
    { impactClass: 'authorization', steps, allTranscriptSteps: steps },
    steps.find(s => s.arm === 'probe')!,
  )

describe('findPersistence: owner cleanup of a created object excuses the later 404', () => {
  test('baseline: the action-route created-object readback alone persists', () => {
    const steps = chain('/api/invites/create', false).filter(s => s.id !== 'later')
    const r = persisted(steps)
    assert.equal(r.persisted, true, r.reason)
  })

  test('collection-route probe: the owner DELETE below the probe path excuses the later 404', () => {
    const r = persisted(chain('/api/invites', true))
    assert.equal(r.persisted, true, r.reason)
  })

  test('TP twin: action-route probe, owner DELETE of the read target excuses the later 404', () => {
    const r = persisted(chain('/api/invites/create', true))
    assert.equal(r.persisted, true, r.reason)
  })

  test('clean twin: the created object vanishes with no intervening write -> rejects', () => {
    const r = persisted(chain('/api/invites/create', false))
    assert.equal(r.persisted, false, r.reason)
  })
})

describe('findPersistence: only a successful write on the credited read target excuses the later 404', () => {
  const withCleanup = (cleanup: ImpactStep): ImpactStep[] =>
    chain('/api/invites/create', true).map(s => (s.id === 'cleanup' ? cleanup : s))

  test('a failed (403) owner DELETE of the read target never excuses -> rejects', () => {
    const r = persisted(
      withCleanup(step('cleanup', 'control', 'DELETE', ITEM, 403, { error: 'forbidden' })),
    )
    assert.equal(r.persisted, false, r.reason)
  })

  test('a successful DELETE of another invite never excuses -> rejects', () => {
    const r = persisted(
      withCleanup(step('cleanup', 'control', 'DELETE', '/api/invites/inv_other77', 204)),
    )
    assert.equal(r.persisted, false, r.reason)
  })

  test('a non-mutating step on the read target never excuses -> rejects', () => {
    const r = persisted(withCleanup(step('cleanup', 'control', 'HEAD', ITEM, 200)))
    assert.equal(r.persisted, false, r.reason)
  })
})

describe('findPersistence: a collection readback never takes the read-target excuse (R3-05 a031219bcb)', () => {
  const ITEMS = '/api/items'
  const item = (title: string) => ({ id: 'itm_7Hq2Wz', title, tenant_id: 'tenant-a' })
  const other = { id: 'itm_3Rk9Pv', title: 'groceries', tenant_id: 'tenant-a' }
  const flaky = (laterTitle: string): ImpactStep[] => [
    step('before', 'control', 'GET', ITEMS, 200, { items: [item('quarterly plan')] }),
    {
      ...step('prb', 'probe', 'PATCH', `${ITEMS}/itm_7Hq2Wz`, 200, item('renamed')),
      requestJson: { title: 'renamed' },
      requestBody: JSON.stringify({ title: 'renamed' }),
    },
    step('after', 'control', 'GET', ITEMS, 200, { items: [item('renamed')] }),
    {
      ...step('mk', 'control', 'POST', ITEMS, 201, other),
      requestJson: { title: 'groceries' },
      requestBody: JSON.stringify({ title: 'groceries' }),
    },
    step('later', 'control', 'GET', ITEMS, 200, { items: [item(laterTitle), other] }),
  ]

  test('clean twin: an unrelated POST into the collection never excuses a reverting later collection read', () => {
    const r = persisted(flaky('quarterly plan'))
    assert.equal(r.persisted, false, r.reason)
  })

  test('TP twin: the later collection read still holding the mutation confirms despite the unrelated POST', () => {
    const r = persisted(flaky('renamed'))
    assert.equal(r.persisted, true, r.reason)
  })
})

describe('clean-twin mutator family r305_ar_collection_unrelated_write (R3-05 a031219bcb)', () => {
  const PIN_ID = 'r305-inv4-collection-unrelated-create-fp'
  const pin = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase
  // Noisy TP beside the boundary: the pin minus its unrelated write and later revert is a confirming collection
  // readback of a cross-tenant PATCH (nothing on the wire contradicts the credited readback).
  const seed: CorpusCase = {
    ...pin,
    id: `${PIN_ID}-seed-tp`,
    side: 'tp',
    expected: { confirmed: true },
    exchanges: pin.exchanges.filter(x => x.id !== 'owner_create' && x.id !== 'later'),
  }
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_ar_collection_unrelated_write',
  )

  test('the pin rejects and its trailing-free seed confirms', () => {
    assert.equal(replayCase(pin).confirmed, false)
    assert.equal(replayCase(seed).confirmed, true, replayCase(seed).reason)
    assert.deepEqual(points.map(p => p.variant).sort(), ['post_create', 'put_collection'])
  })

  for (const p of points) {
    test(`${p.variant}: an unrelated owner collection write never excuses a reverting later collection read`, () => {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: seed })
      assert.ok(r.applied, `${p.variant} applies to the collection-readback seed`)
      assert.equal(r.mutated.kind, 'oracle_input')
      const input = (r.mutated as { input: CorpusCase }).input
      assert.ok(input.exchanges.some(x => x.id === R305_AR_IDS.write))
      assert.equal(replayCase(input).confirmed, false, `${p.variant} on ${seed.id}`)
    })
  }

  test('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) assert.equal(p.mutate({ kind: 'kis', snapshot: {} }).applied, false)
  })
})
