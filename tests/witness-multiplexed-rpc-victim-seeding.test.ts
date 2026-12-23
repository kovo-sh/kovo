/**
 * Plane-1 `CapturedWireVault` custody under probe churn: Phase-0 frames survive (`vault.phase0_evictions` = 0) and
 * `getById` resolves host exchange ids.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'

const ORIGIN = 'http://multiplexed.test'
const OWNER_A = 'org_a_owner'
const JSON_CT = Object.freeze({ 'content-type': 'application/json' })

test('Phase-0 frames stay pinned under probe churn; getById resolves host exchange ids', () => {
  const vault = new CapturedWireVault()
  const phase0 = vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items?page=0',
    responseStatus: 200,
    responseHeaders: { ...JSON_CT },
    responseBody: JSON.stringify({ items: [{ id: 'itm_0001' }] }),
    personaLabel: OWNER_A,
    hostExchangeId: 'ex_phase0_1',
  })!
  vault.sealPhase0()
  const big = 'x'.repeat(60 * 1024)
  for (let i = 0; i < 400; i += 1)
    vault.record({
      origin: ORIGIN,
      method: 'GET',
      path: `/api/probe?page=${i}`,
      responseStatus: 200,
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: big,
      personaLabel: OWNER_A,
      hostExchangeId: `ex_live_${i}`,
    })
  const c = vault.snapshotCounters()
  assert.ok(c['autorize.vault.frames_evicted'] > 0, 'Tier-1 churn evicted')
  assert.equal(c['vault.phase0_evictions'], 0)
  assert.equal(vault.getById('ex_phase0_1')?.captureId, phase0.captureId)
  assert.equal(vault.getById(phase0.captureId)?.captureId, phase0.captureId)
  assert.equal(vault.getById('ex_live_399')?.hostExchangeId, 'ex_live_399')
})
