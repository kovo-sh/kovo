/**
 * Counterfactual edit lattice reads canonical host planes, never string guesses: `stripEnvelopeHeaders` drops exactly
 * the credential plane + request-shaping envelope from `core/http/credential-headers.ts`, `backfillTenantRef` takes a
 * tenant only from attested persona / fact attribution (a `tenant:user`-shaped handle names no tenant), and the proof
 * sandbox mint-handle grammar swaps only exact `__KOVO_MINT_<16 hex>__` handles.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractHandles,
  findHandleSpans,
  substituteBodyHandles,
  substituteUrlHandles,
} from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import { applyCounterfactualEdits } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
  KisPersona,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const fact = (o: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  seq: 1,
  origin: 'http://127.0.0.1',
  method: 'GET',
  path: '/api/items/1',
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...o,
})

function snapshot(
  facts: readonly KisFact[],
  personas: readonly KisPersona[],
): KernelInputSnapshotV1 {
  return {
    schemaVersion: 1,
    oracle: 'flow_canary',
    opId: 'GET /api/items/:id',
    outcome: 'rejected',
    reasonCode: 'tenant_missing',
    failedStage: null,
    facts,
    personas,
    canaries: [],
    policyPremise: null,
    claims: { probe: 'probe', anonControls: [], controls: [], transcript: null },
    verdict: {
      confirmed: false,
      reasonCode: 'tenant_missing',
      rejectedBy: null,
      reason: 'fixture',
    },
  }
}

test('stripEnvelopeHeaders drops the canonical credential + shaping planes and keeps every other header', () => {
  const requestHeaders = {
    Cookie: 'sid=1',
    Authorization: 'Bearer t',
    'X-Api-Key': 'k',
    Origin: 'http://127.0.0.1',
    'Sec-Fetch-Mode': 'cors',
    'X-Csrf-Token': 'c',
    'Content-Length': '0',
    'X-Probe-Marker': 'kept',
  }
  const s = snapshot([fact({ exchangeId: 'probe', requestHeaders })], [])
  const out = applyCounterfactualEdits(s, ['stripEnvelopeHeaders'])
  assert.ok(out)
  assert.deepEqual(out.facts[0]!.requestHeaders, { 'X-Probe-Marker': 'kept' })
  const bare = snapshot(
    [fact({ exchangeId: 'probe', requestHeaders: { 'X-Probe-Marker': 'kept' } })],
    [],
  )
  assert.equal(
    applyCounterfactualEdits(bare, ['stripEnvelopeHeaders']),
    null,
    'no envelope header: no-op edit',
  )
})

test('backfillTenantRef takes tenants only from attested persona tenantRef, never the handle spelling', () => {
  const probe = fact({ exchangeId: 'probe', actorPersona: 'org-a:alice' })
  const unattested = snapshot([probe], [{ handle: 'org-a:alice', tenantRef: null, role: null }])
  assert.equal(
    applyCounterfactualEdits(unattested, ['backfillTenantRef']),
    null,
    'a tenant-prefixed handle must not mint a tenant',
  )
  const attested = snapshot([probe], [{ handle: 'org-a:alice', tenantRef: 'tenant-7', role: null }])
  const out = applyCounterfactualEdits(attested, ['backfillTenantRef'])
  assert.ok(out)
  assert.equal(out.facts[0]!.actorTenant, 'tenant-7')
})

test('mint-handle grammar substitutes exact host handles byte-exactly in URL and body', () => {
  const h = '__KOVO_MINT_0123456789abcdef__'
  const mints = new Map([[h, { plaintext: 'a b"c' }]])
  const text = `x${h}y__KOVO_MINT_0123__z`
  assert.deepEqual(findHandleSpans(text), [{ handle: h, start: 1, end: 1 + h.length }])
  assert.deepEqual(extractHandles(text), [h])
  assert.equal(
    substituteUrlHandles(`/p/${h}?q=${h}&flag`, 'http://127.0.0.1', mints),
    'http://127.0.0.1/p/a%20b%22c?q=a%20b%22c&flag',
  )
  assert.equal(
    substituteBodyHandles(`{"v":"${h}", "n":9007199254740993}`, {}, mints),
    '{"v":"a b\\"c", "n":9007199254740993}',
  )
  assert.equal(substituteBodyHandles('raw body', {}, mints), 'raw body')
})
