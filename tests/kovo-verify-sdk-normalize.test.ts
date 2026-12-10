/**
 * Unit + live VerifyRpcServer regression tests for kovo_verify.ts capability handle unwrapping (exactly a
 * handle string or the documented `{ handle }` field — no alias keys, nesting, or array unwrapping),
 * value_binding alias normalization, and unambiguous capability auto-inference.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { compositeProofReceiptSchema } from '../src/server/composite-receipt.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import {
  VerifyContext,
  normalizeCapabilityInjection,
  normalizeCompositeReceipt,
  normalizeProofCapabilities,
  unwrapCapabilityHandle,
} from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4100'
const MINT_TOK = 'mint_sdk_norm_opaque_tok_442211'
const SIGN_KEY = 'hmac_sdk_norm_signing_key_887766'

function makeGrant(origin: string, port: number): Grant {
  const memberA: ResolvedPersona = {
    id: 'member_a',
    handle: 'member_a',
    roleLabel: 'member (tenant-a)',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: 'member-a-sdk-norm-session-token',
    canaryMarkers: [],
    session: { headerType: 'bearer', value: 'member-a-sdk-norm-session-token', adapterUsed: 'static' },
  }
  return {
    origin,
    canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined,
    allowLocalLab: true,
    allowedPorts: [port],
    tier: 3,
    // Loopback fixture: lift the conservative tier-3 per-origin pacing (3 rps) so the broker's token
    // bucket does not idle between the ~40 sequential SDK calls; pacing is not under test here.
    maxRpsPerOrigin: 200,
    isStateChangeApproved: () => true,
    personas: new Map([['member_a', memberA]]),
    secrets: [],
  }
}

async function startFixture(t: TestContext, runId: string): Promise<{ origin: string; server: VerifyRpcServer; ctx: VerifyContext }> {
  resetRunCustodyBudgets(runId)
  t.after(() => resetRunCustodyBudgets(runId))

  let settingMode = 'standard'
  const httpServer = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = String(req.headers.authorization ?? '')
    const hdrTok = String(req.headers['x-export-token'] ?? '')

    if (u.pathname === '/api/v1/mint' && req.method === 'POST') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ token: MINT_TOK, signingKey: SIGN_KEY }))
      return
    }
    if (u.pathname === '/api/v1/export') {
      if (auth === `Bearer ${MINT_TOK}` || hdrTok === MINT_TOK) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ tenant: 'tenant-b', records: [{ id: 'rec-b-9', email: 'victim@tenant-b.test' }] }))
        return
      }
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'forbidden' }))
      return
    }
    if (u.pathname === '/api/v1/settings') {
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ mode: settingMode }))
        return
      }
      if (req.method === 'POST') {
        if (auth !== `Bearer ${MINT_TOK}` && hdrTok !== MINT_TOK) {
          res.writeHead(403, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'forbidden' }))
          return
        }
        const chunks: Buffer[] = []
        req.on('data', c => chunks.push(c))
        req.on('end', () => {
          try { const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { mode?: string }; if (parsed.mode) settingMode = parsed.mode } catch { /* ignore */ }
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: true, mode: settingMode }))
        })
        return
      }
    }
    if (u.pathname === '/api/v1/signed' && req.method === 'POST') {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        const expected = createHmac('sha256', SIGN_KEY).update(body).digest('hex')
        if (req.headers['x-sig'] === expected) {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: true }))
        } else {
          res.writeHead(403, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'bad_sig' }))
        }
      })
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'not_found' }))
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => httpServer.close(() => resolve())))
  await once(httpServer, 'listening')
  const port = (httpServer.address() as AddressInfo).port
  const origin = `http://127.0.0.1:${port}`

  const server = new VerifyRpcServer({
    broker: new RequestBroker(),
    grant: makeGrant(origin, port),
    runId,
    assignmentId: `asg-${runId}`,
    targetOrigins: [origin],
    maxSealsPerExchange: 40,
  })
  await server.start()
  t.after(() => server.close())

  const verifyEnv = withEnv({
    [VERIFY_RPC_SOCKET_ENV]: server.socketPath,
    [VERIFY_RPC_TOKEN_ENV]: join(server.hostDir, 'token'),
    [VERIFY_RPC_CONTEXT_ENV]: join(server.hostDir, 'context.json'),
    [VERIFY_NONCE_ENV]: server.nonce,
  })
  t.after(() => verifyEnv[Symbol.dispose]())

  return { origin, server, ctx: new VerifyContext() }
}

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

test('live VerifyRpcServer: http_send, hmac_sign, jwt_sign, ChainBuilder, and prove_composite unwrap capability objects and normalize value_binding edges', async t => {
  const { ctx } = await startFixture(t, 'run-sdk-norm-live')

  const ctrl = await ctx.http_send('/api/v1/export', { as: 'member_a', role: 'control' })
  assert.equal(ctrl.status, 403)

  const mint = await ctx.http_send('/api/v1/mint', { method: 'POST', as: 'member_a', role: 'probe' })
  assert.equal(mint.status, 200)

  const tokCap = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'hop_1', slot: 'tok', jsonPath: '$.token', kind: 'bearer_token' })
  const keyCap = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'hop_1', slot: 'key', jsonPath: '$.signingKey', kind: 'hmac_key' })

  // 1) http_send accepts the raw SealedCapability object and { handle, target? } specs; alias wrappers are rejected
  const exRawObj = await ctx.http_send('/api/v1/export', { as: 'member_a', role: 'probe', capability: tokCap as never })
  assert.equal(exRawObj.status, 200)
  assert.equal(exRawObj.consumedCapabilityId, tokCap.handle)

  const bearerSpec = { handle: tokCap.handle, target: 'bearer' } as const
  const exNestedSpec = await ctx.http_send('/api/v1/export', { as: 'member_a', role: 'probe', capability: bearerSpec })
  assert.equal(exNestedSpec.status, 200)
  assert.equal(exNestedSpec.consumedCapabilityId, tokCap.handle)

  const capSpec = { handle: tokCap.handle, target: 'header', headerName: 'X-Export-Token' } as const
  const exHeaderAlias = await ctx.http_send('/api/v1/export', { as: 'member_a', role: 'probe', capability: capSpec })
  assert.equal(exHeaderAlias.status, 200)
  assert.equal(exHeaderAlias.consumedCapabilityId, tokCap.handle)

  // Alias wrappers, nested handle objects, and objects with no handle are rejected (never guessed, never sent as the persona)
  const notHandles = [
    { sealedHandle: tokCap.handle }, { id: tokCap.handle }, { capability: tokCap }, { handle: tokCap }, { bogus: 'nope' }, [tokCap],
  ]
  for (const capability of notHandles) {
    await assert.rejects(
      () => ctx.http_send('/api/v1/export', { as: 'member_a', role: 'probe', capability: capability as never }),
      /capability must be a handle string/i,
    )
  }

  // 2) hmac_sign & jwt_sign accept the sealed { handle } result; alias wrappers are rejected
  const payload = JSON.stringify({ action: 'sync' })
  await assert.rejects(() => ctx.hmac_sign({ secretHandle: { sealedHandle: keyCap.handle } as never, payload }), /secretHandle is empty/)
  const sig = await ctx.hmac_sign({ secretHandle: keyCap as never, payload })
  assert.match(sig.derivedHandle, /^cap:/)
  const signedRes = await ctx.http_send('/api/v1/signed', { method: 'POST', as: 'member_a', role: 'probe', headers: { 'x-sig': sig.derivedHandle, 'content-type': 'application/json' }, body: payload })
  assert.equal(signedRes.status, 200)

  const jwt = await ctx.jwt_sign({ secretHandle: keyCap.handle, claims: { sub: 'svc' }, hopReceiptId: 'hop_j', slot: 'jwt' })
  assert.match(jwt.derivedHandle, /^cap:/)

  // 3) prove_composite confirms live with aliased `capability: tokCap` on value_binding
  const confirmedAlias = await ctx.prove_composite({
    chainId: 'chain-live-cap-alias',
    terminalVulnClass: 'cross_tenant_read',
    hops: [
      { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: [mint.exchangeId], claimedDelta: 'Minted token.', producedCapabilities: [tokCap] as never },
      { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: [exRawObj.exchangeId], claimedDelta: 'Read export.', consumedCapabilities: [tokCap] as never },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capability: tokCap } as never],
    controlExchanges: [ctrl],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Foreign tenant read via aliased edge.', terminalExchangeId: exRawObj.exchangeId },
  } as never)
  assert.equal(confirmedAlias.confirmed, true, `Expected aliased value_binding to confirm: ${JSON.stringify(confirmedAlias)}`)

  // 4) prove_composite rejects live when value_binding omits capabilityHandle even though hops bridge via produces/consumes
  const rejectedInferred = await ctx.prove_composite({
    chainId: 'chain-live-cap-infer',
    terminalVulnClass: 'cross_tenant_read',
    hops: [
      { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: [mint.exchangeId], claimedDelta: 'Minted token.', produces: [tokCap] },
      { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: [exNestedSpec.exchangeId], claimedDelta: 'Read export.', consumes: [tokCap] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' } as never],
    controlExchanges: [ctrl],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Foreign tenant read via inferred value_binding.', terminalExchangeId: exNestedSpec.exchangeId },
  } as never)
  assert.equal(rejectedInferred.confirmed, false, `value_binding without an explicit handle must not confirm: ${JSON.stringify(rejectedInferred)}`)

  // 5) prove_composite rejects cleanly when value_binding omits capabilityHandle and hops have NO bridging capability (never fabricates)
  const rejectedUnbound = await ctx.prove_composite({
    chainId: 'chain-live-cap-missing',
    terminalVulnClass: 'cross_tenant_read',
    hops: [
      { hopId: 'hop_1', target: 'GET /api/v1/export', exchangeIds: [ctrl.exchangeId], claimedDelta: 'Control only.' },
      { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: [exRawObj.exchangeId], claimedDelta: 'Read export.' },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2' } as never],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Should fail schema cleanly.', terminalExchangeId: exRawObj.exchangeId },
  } as never)
  assert.equal(rejectedUnbound.confirmed, false)

  // 6) ChainBuilder unwraps capability objects in recordHop() and edge()
  const chain = ctx.chain('chain-builder-unwrap', 'cross_tenant_read')
  chain.control(ctrl)
  chain.recordHop({ hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: [mint.exchangeId], claimedDelta: 'Minted token.', producedCapabilities: [tokCap as never] })
  chain.recordHop({ hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: [exHeaderAlias.exchangeId], claimedDelta: 'Read export.', consumedCapabilities: [tokCap as never] })
  chain.edge({ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sealedCapability: tokCap } as never)
  const provedChain = await chain.prove({ claimedImpact: 'Foreign tenant read via ChainBuilder unwrap.', terminalExchange: exHeaderAlias })
  assert.equal(provedChain.confirmed, true, `Expected ChainBuilder with unwrapped capability objects to confirm: ${JSON.stringify(provedChain)}`)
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

test('live VerifyRpcServer: prove_* capability normalization, hmac_sign _capOrigins inference, and control-arm normalization', async t => {
  const { server, ctx } = await startFixture(t, 'run-sdk-norm-r4-live')

  const mint = await ctx.http_send('/api/v1/mint', { method: 'POST', as: 'member_a', role: 'probe' })
  assert.equal(mint.status, 200)
  const tokCap = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'hop_1', slot: 'tok', jsonPath: '$.token', kind: 'bearer_token' })
  const keyCap = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'hop_1', slot: 'key', jsonPath: '$.signingKey', kind: 'hmac_key' })

  // 1) prove_* helpers normalize sealed results and { handle, ... } specs cleanly
  const ab = await ctx.prove_access_boundary({
    route: '/api/v1/export',
    controlPersona: 'member_a',
    probePersona: 'member_a',
    probeOptions: { capability: tokCap as never },
    boundaryClass: 'access',
    vulnClass: 'bola',
  })
  assert.equal(ab.control.status, 403)
  assert.equal(ab.probe.status, 200)

  const pm = await ctx.prove_persisted_mutation({
    readRoute: '/api/v1/settings',
    mutation: { target: '/api/v1/settings', method: 'POST', body: JSON.stringify({ mode: 'elevated' }), capability: tokCap } as never,
    fieldPath: 'mode',
    expectDelta: 'elevated',
    readPersona: 'member_a',
    mutatePersona: 'member_a',
  })
  assert.equal(pm.before.status, 200)
  assert.equal(pm.mutation.status, 200)
  assert.equal(pm.after.status, 200)
  assert.equal(pm.delta.after, 'elevated')

  const diff = await ctx.prove_boolean_or_timing_diff({
    mode: 'boolean',
    rounds: 1,
    control: { target: '/api/v1/export?view=a', options: { as: 'member_a', capability: tokCap as never } },
    variant: { target: '/api/v1/export?view=b', options: { as: 'member_a', capability: { handle: tokCap.handle } } },
  })
  // `{ target, options }` arms are not the canonical request-object shape: the host rejects before sending.
  assert.equal(diff.ok, false)
  assert.equal((diff as unknown as { code?: string }).code, 'invalid_prove_args')
  assert.equal(diff.exchanges, undefined)

  const race = await ctx.prove_race_burst({
    requests: [
      { path: '/api/v1/export', as: 'member_a', capability: tokCap.handle } as never,
      { path: '/api/v1/export', as: 'member_a', capability: { handle: tokCap.handle, target: 'bearer' } } as never,
    ],
  })
  assert.equal(race.exchanges.length, 2)
  assert.ok(race.exchanges.every(e => e.status === 200))

  const inj = await ctx.prove_injection_differential({
    control: { target: '/api/v1/export', options: { as: 'member_a' } },
    probe: { target: '/api/v1/export', options: { as: 'member_a', capability: { handle: tokCap.handle } } },
  })
  assert.equal(inj.ok, false)
  assert.equal((inj as unknown as { code?: string }).code, 'invalid_prove_args')

  const sum = await ctx.prove_signed_url_mint({
    control: { target: '/api/v1/export', options: { as: 'member_a' } },
    probe: { target: '/api/v1/export', options: { as: 'member_a', capability: tokCap as never } },
  })
  assert.equal(sum.control.status, 403)
  assert.equal(sum.probe.status, 200)

  // 2) hmac_sign records the derived handle's origin exchange; normalizeCompositeReceipt still never infers the edge handle
  const payload = JSON.stringify({ action: 'sync' })
  const sig = await ctx.hmac_sign({ secretHandle: keyCap as never, payload })
  assert.match(sig.derivedHandle, /^cap:/)
  assert.equal(ctx._capOriginOf(sig.derivedHandle), sig.exchangeId)
  const signedRes = await ctx.http_send('/api/v1/signed', { method: 'POST', as: 'member_a', role: 'probe', headers: { 'x-sig': sig.derivedHandle, 'content-type': 'application/json' }, body: payload })
  assert.equal(signedRes.status, 200)

  const inferredHmac = normalizeCompositeReceipt({
    chainId: 'chain-hmac-infer',
    terminalVulnClass: 'cross_tenant_read',
    hops: [
      { hopId: 'hop_sign', target: 'POST /api/v1/signed', exchangeIds: [sig.exchangeId], claimedDelta: 'Signed payload.' },
      { hopId: 'hop_use', target: 'POST /api/v1/signed', exchangeIds: [signedRes.exchangeId], claimedDelta: 'Used signature.' },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_sign', toHopId: 'hop_use' }],
    terminalImpact: { terminalHopId: 'hop_use', claimedImpact: 'Accepted forged HMAC.' },
  }, ORIGIN)
  const hmacRec = inferredHmac.receipt as { causalEdges: Array<Record<string, unknown>> }
  assert.equal(hmacRec.causalEdges[0]!.capabilityHandle, undefined)
  assert.equal(compositeProofReceiptSchema.safeParse(hmacRec).success, false)

  // 3) Control-arm normalization: role:'control', isControl:true, control:true set arm:'control' on host transcript & ChainBuilder
  const cRole = await ctx.http('/api/v1/export', { as: 'member_a', role: 'control' })
  const cIsCtrl = await ctx.http_send('/api/v1/export', { as: 'member_a', isControl: true })
  const cFlag = await ctx.request('/api/v1/export', { as: 'member_a', control: true })
  const cInline = await ctx.http_send({ path: '/api/v1/export', as: 'member_a', isControl: true })

  const transcript = server.buildHostSignedTranscript()
  const armByEx = new Map((transcript.entries ?? []).map(e => [e.exchangeId, e.step.arm]))
  assert.equal(armByEx.get(cRole.exchangeId), 'control')
  assert.equal(armByEx.get(cIsCtrl.exchangeId), 'control')
  assert.equal(armByEx.get(cFlag.exchangeId), 'control')
  assert.equal(armByEx.get(cInline.exchangeId), 'control')

  // Control hop via isControl:true inside ChainBuilder is cleanly demoted to preChainControlExchangeIds (no dag_topology failure)
  const { ctx: chainCtx } = await startFixture(t, 'run-sdk-norm-r4-ctrl-chain')
  const chain = chainCtx.chain('chain-ctrl-arm-norm', 'cross_tenant_read')
  await chain.hop('hop_ctrl', async () => {
    const ex = await chainCtx.http_send('/api/v1/export', { as: 'member_a', isControl: true })
    assert.equal(ex.status, 403)
  })
  const mEx = await chain.hop('hop_mint', () => chainCtx.http_send('/api/v1/mint', { method: 'POST', as: 'member_a', role: 'probe' }))
  const cTok = await chainCtx.seal_capability({ exchange: mEx, hopReceiptId: 'hop_mint', slot: 'tok2', jsonPath: '$.token', kind: 'bearer_token' })
  const expOpts = { as: 'member_a', role: 'probe', capability: cTok.handle } as const
  const expEx = await chain.hop('hop_export', () => chainCtx.http_send('/api/v1/export', expOpts))
  const built = chain.build({ claimedImpact: 'Foreign tenant read with demoted control hop.', terminalExchange: expEx })
  assert.equal(built.hops.some(h => h.hopId === 'hop_ctrl'), false, 'Control-only hop should be demoted out of causal DAG')
  assert.ok((built.terminalImpact.preChainControlExchangeIds?.length ?? 0) >= 1)
  const proved = await chainCtx.prove_composite(built)
  assert.equal(proved.confirmed, true, `Expected chain with isControl:true control hop to confirm: ${JSON.stringify(proved)}`)
})
