// @kernel @fixes kernel-r305-qa-recall-39041f-98286f20f7d7-p0-ba71b0d28c
/**
 * R3-05 closed loop: a response scan past the JSON walk ceiling resolves no tenant for any prober, so an admin's or
 * owner's read of their own tenant's record never passes as a read of the partner it names first. Family
 * `r305_cy_clipped_own_tenant` builds those twins; the same export read whole still confirms.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CY_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cy-clipped-own-tenant-63ed5cfd8142.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { deriveRecordAuthzDimension } from '../src/server/kernel/oracles/family-1.ts'
import { extractHostTargetMarkers, readableHostMarkers } from '../src/server/v8-oracle-hydrate.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const LONG = Array.from({ length: 4200 }, () => 'k')
const nested = (n: number): unknown => (n === 0 ? {} : { child: nested(n - 1) })
const CONFIRMED = { confirmed: true, reason: 'confirmed' }
const REFUSED = { confirmed: false, reason: 'attacker_provenance/-' }

const pinOf = (role: string): CorpusCase => {
  const pin = corpus.find(c => c.id === `r305-clipped-own-tenant-${role}-63ed5cfd8142-fp`)
  assert.ok(pin, role)
  return pin
}
const read = (role: string, cls: string, body: object): CorpusCase => {
  const pin = pinOf(role)
  return {
    ...pin,
    composite: { ...pin.composite!, terminalVulnClass: cls },
    exchanges: pin.exchanges.map(x => (x.id === 'prb' ? { ...x, body: JSON.stringify(body) } : x)),
  }
}
const DOMAIN = { plan: 'gold', region: 'north', tier: 'pro' }

for (const role of ['admin', 'owner'])
  for (const cls of ['cross_tenant_read', 'bola', 'idor']) {
    test(`FP: the ${role}'s own export (${cls}) rejects, its owner read or past a ceiling`, () => {
      const owner = { tenantId: 'org_a' }
      for (const filler of [['k'], LONG, nested(20)])
        for (const domain of [DOMAIN, { seats: 5 }]) {
          const body = { tenantId: 'org_c', ...domain, filler, owner }
          assert.deepEqual(replayCase(read(role, cls, body)), REFUSED)
        }
    })
    test(`TP twin: the ${role}'s whole-read export of one foreign tenant confirms (${cls})`, () => {
      const accountIds = LONG.slice(0, 4000)
      const body = { tenantId: 'org_c', ...DOMAIN, accountIds, owner: { tenantId: 'org_c' } }
      assert.deepEqual(replayCase(read(role, cls, body)), CONFIRMED)
    })
  }

test('TP twin: a plain member still confirms a clipped export of a foreign tenant', () => {
  const pin = read('admin', 'cross_tenant_read', { tenantId: 'org_c', ...DOMAIN, ids: LONG })
  const personas = pin.personas.map(p => ({
    ...p,
    ...{ handle: 'member_a', role: 'member' as const, roleLabel: 'member (org_a)' },
  }))
  const exchanges = pin.exchanges.map(x => ({ ...x, persona: 'member_a' }))
  const composite = { ...pin.composite!, attackerPersonas: ['member_a'] }
  assert.deepEqual(replayCase({ ...pin, personas, exchanges, composite }), CONFIRMED)
})

test('the shared marker readers report a clipped scan as unread', () => {
  const entryOf = (json: unknown) => ({
    exchangeId: 'prb',
    step: { method: 'GET', status: 200, pathAndQuery: '/api/v1/exports/exp_58213', json },
  })
  const markersOf = (json: unknown) =>
    extractHostTargetMarkers(entryOf(json) as never, new Set(['org_a']))
  const long = { tenantId: 'org_c', ids: LONG, owner: { tenantId: 'org_a' } }
  const clipped = markersOf(long)
  assert.deepEqual(clipped, { kind: 'clipped', seenMarkers: new Set(['org_c']) })
  assert.equal(readableHostMarkers(clipped), null)
  const whole = { ...long, ids: ['k'] }
  assert.deepEqual(readableHostMarkers(markersOf(whole)), new Set(['org_c', 'org_a']))

  const dim = (json: unknown) => deriveRecordAuthzDimension({ json, tenantId: 'org_a' })
  assert.deepEqual([...dim(long).responseTenants], [])
  assert.equal(dim(long).tenantsClipped, true)
  assert.equal(dim(long).tenant, 'org_a', 'the host-attested persona tenant, never a partial read')
  assert.deepEqual([...dim(whole).responseTenants], ['org_c', 'org_a'])
  assert.equal(dim(whole).tenantsClipped, false)
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cy_clipped_own_tenant',
)
test('every variant is registered, and no mutant of a confirming corpus round confirms', () => {
  assert.deepEqual(
    points.map(p => p.variant).sort(),
    [...R305_CY_VARIANTS.hideAdminOwnTenant].sort(),
  )
  for (const p of points) {
    let applied = 0
    for (const c of corpus.filter(x => x.side === 'tp')) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      applied += 1
      assert.equal(
        replayCase(r.mutated.input as CorpusCase).confirmed,
        false,
        `${p.variant} ${c.id}`,
      )
    }
    assert.ok(applied > 0, `${p.variant} applies to a confirming case`)
  }
})
