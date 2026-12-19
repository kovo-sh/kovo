import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const MISMATCH = 'probe_target_object_mismatch'
const CANARY = 'synthetic_canary_7d21e'
const PARENT_ID = '9001'
const INNER_ID = '71283'
const FK_A = '3f0c2a5e-1b7d-4c8e-9a21-6d5e4f3b2a10'
const FK_B = '8a7b6c5d-4e3f-4a1b-8c2d-0e9f8a7b6c5d'

function exchange(
  over: Pick<RecordedProveExchange, 'seq' | 'path'> & Partial<RecordedProveExchange>,
): RecordedProveExchange {
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: over.path,
    query: {},
    rawRequestUrl: over.path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: CANARY,
    responseJson: null,
    actorPersona: 'org_a',
    actorTenant: 'synthetic_owner_tenant',
    actorRole: 'owner',
    credentialFingerprint: 'synthetic_fingerprint',
    usedHandles: [],
    ...over,
  }
}

const nestedRecord = (fks: readonly string[]) => ({
  id: PARENT_ID,
  entry: {
    id: INNER_ID,
    ...Object.fromEntries(fks.map((v, i) => [`ref${i}_id`, v])),
    note: CANARY,
  },
})

test('nested-entity facts name every structural requirement the probe / anchor fails', () => {
  const anchor = exchange({
    seq: 1,
    path: '/lists/overview',
    responseJson: nestedRecord([FK_A, FK_B]),
  })
  const probe = exchange({
    seq: 2,
    path: '/lists/other/page',
    actorPersona: 'org_b',
    actorTenant: 'synthetic_probe_tenant',
    roleTag: 'probe',
    responseBody: `<li>${CANARY}</li>`,
  })
  const hint = tenancyAnchorFactsNote([anchor, probe], anchor, probe, CANARY, null, MISMATCH)
  assert.ok(hint.includes(`nestedEntityIds=["${PARENT_ID}", "${FK_A}", "${FK_B}"]`), hint)
  assert.ok(
    hint.includes(
      'nestedEntityBindingRefused=[probeNonJsonOrArray, probeAddressesNoNestedId, anchorIsReadOp, ' +
        'multipleNestedFks]',
    ),
    hint,
  )
})

test('a bindable nested shape lists nestedEntityIds without refusal', () => {
  const anchor = exchange({
    seq: 1,
    path: '/lists',
    method: 'POST',
    responseJson: nestedRecord([FK_A]),
  })
  const probe = exchange({
    seq: 2,
    path: `/lists/${PARENT_ID}`,
    actorPersona: 'org_b',
    actorTenant: 'synthetic_probe_tenant',
    roleTag: 'probe',
    responseJson: nestedRecord([FK_A]),
  })
  const hint = tenancyAnchorFactsNote([anchor, probe], anchor, probe, CANARY, null, MISMATCH)
  assert.ok(hint.includes('nestedEntityIds=['), hint)
  assert.ok(!hint.includes('nestedEntityBindingRefused='), hint)
})

test('nestedEntityIds sit beside an unissued probe id list', () => {
  const anchor = exchange({
    seq: 1,
    path: '/lists',
    method: 'POST',
    responseJson: nestedRecord([]),
  })
  const probe = exchange({
    seq: 2,
    path: `/lists/${PARENT_ID}/media/55501`,
    actorPersona: 'org_b',
    actorTenant: 'synthetic_probe_tenant',
    roleTag: 'probe',
    responseJson: nestedRecord([]),
  })
  const hint = tenancyAnchorFactsNote([anchor, probe], anchor, probe, CANARY, null, MISMATCH)
  assert.ok(hint.includes('nestedEntityIds=['), hint)
  assert.ok(hint.includes('unissuedProbeIds=['), hint)
})
