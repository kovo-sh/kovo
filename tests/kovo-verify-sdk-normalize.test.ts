/**
 * Unit + live VerifyRpcServer regression tests for kovo_verify.ts capability handle unwrapping (exactly a
 * handle string or the documented `{ handle }` field — no alias keys, nesting, or array unwrapping),
 * value_binding alias normalization, and unambiguous capability auto-inference.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { compositeProofReceiptSchema } from '../src/server/composite-receipt.ts'
import {
  normalizeCapabilityInjection,
  normalizeCompositeReceipt,
  normalizeProofCapabilities,
  unwrapCapabilityHandle,
} from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4100'

test('unwrapCapabilityHandle reads only a handle string or the documented `handle` field; never guesses alias keys', () => {
  assert.equal(unwrapCapabilityHandle('cap:hop_1:tok'), 'cap:hop_1:tok')
  assert.equal(unwrapCapabilityHandle('  cap:hop_1:tok  '), 'cap:hop_1:tok')
  assert.equal(unwrapCapabilityHandle('cap_opaque_123'), 'cap_opaque_123')

  const jsonSpec = '{"handle":"cap:hop_1:tok","target":"bearer"}'
  assert.equal(unwrapCapabilityHandle(jsonSpec), jsonSpec)

  const sealedObj = { handle: 'cap:hop_1:tok', meta: { kind: 'bearer_token' }, exchangeId: 'ex-1', sealExchangeId: 'ex-2', scrubbedPreview: 'cap...' }
  assert.equal(unwrapCapabilityHandle(sealedObj), 'cap:hop_1:tok')
  assert.equal(unwrapCapabilityHandle({ handle: ' cap:hop_1:tok ', target: 'bearer' }), 'cap:hop_1:tok')

  // Alias keys, nested handle objects, blank handles, and arrays are returned untouched (the caller fails loudly).
  const aliasKeys = [
    'derivedHandle', 'capability', 'capabilityHandle', 'capability_handle', 'sealedHandle', 'sealedCapability', 'cap', 'cap_id',
    'capId', 'capabilityId', 'sourceCapabilityId', 'derivedCapabilityId', 'tokenHandle', 'artifactHandle', 'secretHandle', 'token', 'id',
  ]
  for (const key of aliasKeys) {
    const aliased = { [key]: 'cap:hop_1:tok' }
    assert.strictEqual(unwrapCapabilityHandle(aliased), aliased, `alias key ${key} must not be guessed`)
  }
  const notHandles = [
    { handle: sealedObj, target: 'bearer' }, { handle: '   ', capability: 'cap:hop_1:tok' }, ['cap:hop_1:tok'], [sealedObj],
  ]
  for (const v of notHandles) {
    assert.strictEqual(unwrapCapabilityHandle(v), v)
  }
  const bogus = { unrelated: 'foo' }
  assert.strictEqual(unwrapCapabilityHandle(bogus), bogus)
  assert.equal(unwrapCapabilityHandle(null), null)
  assert.equal(unwrapCapabilityHandle(undefined), undefined)
  assert.equal(unwrapCapabilityHandle(42), 42)
})

test('normalizeCompositeReceipt normalizes value_binding capability aliases & hop capability objects', () => {
  const sealed = { handle: 'cap:hop_1:tok', meta: {}, exchangeId: 'ex-1', sealExchangeId: 'ex-s1', scrubbedPreview: '...' }
  const aliasCases: Array<Record<string, unknown>> = [
    { capability: 'cap:hop_1:tok' },
    { capability: sealed },
    { cap: 'cap:hop_1:tok' },
    { handle: sealed },
    { capabilityHandle: sealed },
    { capability_handle: 'cap:hop_1:tok' },
    { sealedHandle: 'cap:hop_1:tok' },
    { sealedCapability: sealed },
    { derivedHandle: 'cap:hop_1:tok' },
  ]

  for (const aliasFields of aliasCases) {
    const wrapped = normalizeCompositeReceipt({
      chainId: 'chain-alias-cap',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: ['ex-1'], claimedDelta: 'Minted token.', produces: [sealed] },
        { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: ['ex-2'], claimedDelta: 'Read export.', consumes: [sealed], credentialHandle: sealed },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', ...aliasFields }],
      terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Foreign tenant read.' },
    }, ORIGIN)

    const rec = wrapped.receipt as Record<string, unknown>
    const hops = rec.hops as Array<Record<string, unknown>>
    assert.deepEqual(hops[0]!.producedCapabilities, ['cap:hop_1:tok'])
    assert.deepEqual(hops[1]!.consumedCapabilities, ['cap:hop_1:tok'])
    assert.equal(hops[1]!.credentialHandle, 'cap:hop_1:tok')

    const edges = rec.causalEdges as Array<Record<string, unknown>>
    assert.equal(edges[0]!.capabilityHandle, 'cap:hop_1:tok')
    for (const aliasKey of ['capability', 'cap', 'handle', 'capability_handle', 'sealedHandle', 'sealedCapability', 'derivedHandle']) {
      assert.equal(aliasKey in edges[0]!, false, `alias key ${aliasKey} should be stripped after normalization`)
    }
    const parsed = compositeProofReceiptSchema.safeParse(rec)
    assert.equal(parsed.success, true, `Alias ${JSON.stringify(aliasFields)} failed Zod schema: ${JSON.stringify(parsed)}`)
  }
})

test('normalizeCompositeReceipt never infers value_binding.capabilityHandle from hops or capOrigins (explicit handle or valueDigest only)', () => {
  const sealedA = { handle: 'cap:hop_1:a', meta: {}, exchangeId: 'ex-1' }
  const sealedB = { handle: 'cap:hop_1:b', meta: {}, exchangeId: 'ex-1' }

  const runNorm = (hops: unknown[], edges: unknown[]) => {
    const res = normalizeCompositeReceipt({
      chainId: 'chain-infer',
      terminalVulnClass: 'cross_tenant_read',
      hops,
      causalEdges: edges,
      terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Read export.' },
    }, ORIGIN)
    return res.receipt as { causalEdges: Array<Record<string, unknown>> }
  }

  // 1) Intersection of fromHop.produces and toHop.consumes is NOT turned into a handle
  const r1 = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1', produces: [sealedA, sealedB] },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2', consumes: [sealedB] },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(r1.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(r1).success, false)

  // 2) A produced handle embedded in toHop.target.pathAndQuery is NOT inferred
  const r2 = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1', producedCapabilities: ['cap:hop_1:a', 'cap:hop_1:b'] },
      { hopId: 'hop_2', target: 'GET /export?tok=cap:hop_1:a', exchangeIds: ['ex-2'], claimedDelta: 'h2' },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(r2.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(r2).success, false)

  // 3) A single fromHop.sealedCapability is NOT promoted to the edge handle
  const r3 = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1', sealedCapability: sealedA },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2' },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: '' }],
  )
  assert.equal(r3.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(r3).success, false)

  // 4) Hops without capability lists stay unbound (no _capOrigins lookup)
  const r4 = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1' },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2' },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(r4.causalEdges[0]!.capabilityHandle, undefined)

  // 5) A single toHop credentialHandle is NOT promoted to the edge handle
  const r5 = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1' },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2', credentialHandle: sealedA },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(r5.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(r5).success, false)

  // 6) Non-capability persona string in credentialHandle is NEVER mistaken for a capability handle
  const rPersona = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1' },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2', credentialHandle: 'member_a' },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(rPersona.causalEdges[0]!.capabilityHandle, undefined)

  // 7) Ambiguous (2 handles bridge fromHop -> toHop) -> must NOT guess
  const rAmbig = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1', producedCapabilities: ['cap:hop_1:a', 'cap:hop_1:b'] },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2', consumedCapabilities: ['cap:hop_1:a', 'cap:hop_1:b'] },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(rAmbig.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(rAmbig).success, false)

  // 8) No handles anywhere -> must NOT fabricate
  const rEmpty = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1' },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2' },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(rEmpty.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(rEmpty).success, false)

  // 9) Cross-hop mismatch (hop_0 produced cap, edge is hop_1 -> hop_2) -> must NOT misattribute
  const rWrongHop = runNorm(
    [
      { hopId: 'hop_0', target: 'POST /init', exchangeIds: ['ex-0'], claimedDelta: 'h0', producedCapabilities: ['cap:hop_0:a'] },
      { hopId: 'hop_1', target: 'POST /mid', exchangeIds: ['ex-1'], claimedDelta: 'h1' },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2', consumedCapabilities: ['cap:hop_0:a'] },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' }],
  )
  assert.equal(rWrongHop.causalEdges[0]!.capabilityHandle, undefined)

  // 10) Existing valueDigest is preserved without forcing capabilityHandle
  const digest = 'a'.repeat(64)
  const rDigest = runNorm(
    [
      { hopId: 'hop_1', target: 'POST /mint', exchangeIds: ['ex-1'], claimedDelta: 'h1', producedCapabilities: ['cap:hop_1:a'] },
      { hopId: 'hop_2', target: 'GET /export', exchangeIds: ['ex-2'], claimedDelta: 'h2' },
    ],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', valueDigest: digest }],
  )
  assert.equal(rDigest.causalEdges[0]!.valueDigest, digest)
  assert.equal(rDigest.causalEdges[0]!.capabilityHandle, undefined)
})

test('capability alias keys and single-element arrays are never unwrapped; normalizeEdgeRecord edge aliases still map', () => {
  const sealed = { handle: 'cap:hop_1:tok', meta: {}, exchangeId: 'ex-1' }
  const extraKeys = [
    'cap_id', 'capId', 'capabilityId', 'sourceCapabilityId',
    'derivedCapabilityId', 'tokenHandle', 'artifactHandle', 'secretHandle',
  ] as const

  for (const key of extraKeys) {
    for (const v of [{ [key]: 'cap:hop_1:tok' }, { [key]: sealed }, { [key]: sealed, target: 'header', headerName: 'X-Export-Token' }]) {
      assert.strictEqual(unwrapCapabilityHandle(v), v, `alias key ${key} must not be guessed`)
      assert.strictEqual(normalizeCapabilityInjection(v), v, `alias key ${key} must not be guessed`)
    }
  }
  assert.deepEqual(
    normalizeCapabilityInjection({ handle: ' cap:hop_1:tok ', target: 'header', headerName: 'X-Export-Token', header_name: 'X-Other' }),
    { handle: 'cap:hop_1:tok', target: 'header', headerName: 'X-Export-Token' },
    'only canonical camelCase spec fields are read',
  )
  assert.equal(normalizeCapabilityInjection({ handle: 'cap:hop_1:tok', header_name: 'X-Other', body_field: 'tok' }), 'cap:hop_1:tok')

  // Arrays (single- or multi-element) are left untouched
  for (const arr of [['cap:hop_1:tok'], [sealed], [{ handle: 'cap:hop_1:tok', target: 'header' }], [], ['cap:hop_1:a', 'cap:hop_1:b']]) {
    assert.strictEqual(unwrapCapabilityHandle(arr), arr)
    assert.strictEqual(normalizeCapabilityInjection(arr), arr)
  }

  // normalizeCompositeReceipt maps all expanded aliases on value_binding and strips alias keys
  for (const key of extraKeys) {
    const wrapped = normalizeCompositeReceipt({
      chainId: `chain-extra-${key}`,
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: ['ex-1'], claimedDelta: 'Minted token.', producedCapabilities: [sealed] },
        { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: ['ex-2'], claimedDelta: 'Read export.', consumedCapabilities: [sealed] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', [key]: sealed }],
      terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Foreign tenant read.' },
    }, ORIGIN)
    const rec = wrapped.receipt as { causalEdges: Array<Record<string, unknown>> }
    assert.equal(rec.causalEdges[0]!.capabilityHandle, 'cap:hop_1:tok')
    assert.equal(key in rec.causalEdges[0]!, false, `alias key ${key} should be stripped from value_binding`)
    assert.equal(compositeProofReceiptSchema.safeParse(rec).success, true, `Alias ${key} failed Zod schema`)
  }

  // derived_crypto_binding preserves sourceCapabilityId & derivedCapabilityId while unwrapping `{ handle }` objects
  const cryptoNorm = normalizeCompositeReceipt({
    chainId: 'chain-derived-crypto',
    terminalVulnClass: 'cross_tenant_read',
    hops: [
      { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: ['ex-1'], claimedDelta: 'Minted key.', producedCapabilities: ['cap:hop_1:key'] },
      { hopId: 'hop_2', target: 'POST /api/v1/signed', exchangeIds: ['ex-2'], claimedDelta: 'Signed request.', consumedCapabilities: ['cap:hop_1:key'] },
    ],
    causalEdges: [
      {
        kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2',
        sourceCapabilityId: { handle: 'cap:hop_1:key' }, derivedCapabilityId: { handle: 'cap:hop_2:sig' },
      },
    ],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Forged signature accepted.' },
  }, ORIGIN).receipt as { causalEdges: Array<Record<string, unknown>> }
  assert.equal(cryptoNorm.causalEdges[0]!.sourceCapabilityId, 'cap:hop_1:key')
  assert.equal(cryptoNorm.causalEdges[0]!.derivedCapabilityId, 'cap:hop_2:sig')
  assert.equal(compositeProofReceiptSchema.safeParse(cryptoNorm).success, true)
})

test('normalizeProofCapabilities recursively normalizes proof arms & lists without touching request bodies or guessing aliases', () => {
  const sealed = { handle: 'cap:hop_1:tok', meta: {}, exchangeId: 'ex-1' }
  const spec = { handle: 'cap:hop_1:tok', target: 'header', headerName: 'X-Export-Token' }
  const aliasSpec = { tokenHandle: sealed, target: 'header', headerName: 'X-Export-Token' }
  const input = {
    capability: sealed,
    control: { path: '/a', capability: { handle: ' cap:hop_1:tok ' }, body: { capability: { preserve: true } } },
    probe: { target: '/a', options: { capability: spec } },
    before: { path: '/b', capability: sealed },
    after: { path: '/b', capability: [spec] },
    attacker: { path: '/c', capability: { secretHandle: 'cap:hop_1:tok' } },
    victim: { path: '/c', capability: aliasSpec },
    requests: [{ path: '/r1', capability: sealed }, { path: '/r2', options: { capability: { capId: 'cap:hop_1:tok' } } }],
    steps: [{ path: '/s1', capability: ' cap:hop_1:tok ' }],
    arms: [{ path: '/m1', capability: [sealed] }],
    controlBody: { capability: { untouched: 1 } },
    probeBody: { capability: { untouched: 2 } },
  }
  const out = normalizeProofCapabilities(input) as Record<string, any>
  assert.equal(out.capability, 'cap:hop_1:tok')
  assert.equal(out.control.capability, 'cap:hop_1:tok')
  assert.deepEqual(out.control.body, { capability: { preserve: true } })
  assert.deepEqual(out.probe.options.capability, spec)
  assert.equal(out.before.capability, 'cap:hop_1:tok')
  assert.equal(out.requests[0].capability, 'cap:hop_1:tok')
  assert.equal(out.steps[0].capability, 'cap:hop_1:tok')
  // Arrays and alias wrappers pass through untouched so the host rejects them (never guessed)
  assert.deepEqual(out.after.capability, [spec])
  assert.deepEqual(out.attacker.capability, { secretHandle: 'cap:hop_1:tok' })
  assert.deepEqual(out.victim.capability, aliasSpec)
  assert.deepEqual(out.requests[1].options.capability, { capId: 'cap:hop_1:tok' })
  assert.deepEqual(out.arms[0].capability, [sealed])
  assert.deepEqual(out.controlBody, { capability: { untouched: 1 } })
  assert.deepEqual(out.probeBody, { capability: { untouched: 2 } })
})
