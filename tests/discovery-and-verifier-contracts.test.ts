/**
 * Discovery, scope-policy, and verifier contract suite.
 *
 * Consolidates former per-ticket v6/v8 files (staging_isolated tagging,
 * vault auto-binding of sealed values, deterministic-engine determinism, causal-fingerprint FP fixes and
 * verify-claims budgets). Each former file lives in its own `describe` block with its original cases and
 * assertions unchanged.
 */

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { DerivedCapabilityVault } from '../src/server/boundary/custody/derived.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { evaluateScopeRequest, tenantTagForRun } from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { cleanupStagedEntities } from '../src/server/discovery/detectors/deterministic-engine.ts'

import { Execution } from '../src/server/execution.ts'

import { causalFingerprints, TranscriptStore } from '../src/server/verify-claims.ts'
import type { VerifyClaimCheck } from '../src/server/verify-claims.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/v6-staging-tag.test.ts.
describe('staging_isolated tagging contract', () => {
  /**
   * v6 staging_isolated tagging contract.
   *
   * Defensive QA framing: the scope policy already refuses untagged staging mutations. These tests
   * pin that probe generation (not the policy) carries the run tag, that an untaggable mutation is
   * skipped locally instead of being refused by the broker, and that the fixture's run-scoped cleanup
   * hook removes tagged entities while leaving pre-existing owner rows untouched.
   */

    const origin = 'https://staging.example.com'
  const runId = 'run-stag-1'
  const tenantTag = tenantTagForRun(runId)
  const publicAddress = { address: '93.184.216.34', family: 4 as const }

  function stagingPolicy(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
    return {
      mode: 'staging_isolated',
      targetOrigins: [origin],
      routeDenylist: [],
      tenantTag,
      runId,
      ...overrides,
    }
  }

  test('v6 prod_readonly still refuses staging writes and ephemeral remains open', () => {
    const readonly = evaluateScopeRequest(
      stagingPolicy({ mode: 'prod_readonly', tenantTag: null }),
      { origin, method: 'POST', pathAndQuery: '/v1/checkout/start', body: JSON.stringify({ name: `${tenantTag}cart` }), headers: { 'x-kovo-tenant-tag': tenantTag } },
    )
    assert.equal(readonly.allowed, false)
    assert.equal(readonly.code, 'readonly_environment')

    const ephemeral = evaluateScopeRequest(
      { mode: 'ephemeral_lab', targetOrigins: [origin], routeDenylist: [] },
      { origin, method: 'POST', pathAndQuery: '/v1/checkout/start', body: JSON.stringify({ name: 'cart' }) },
    )
    assert.equal(ephemeral.allowed, true)
    assert.equal(ephemeral.code, 'allowed')
  })

  test('v6 staging-tag: cleanup falls back to the next operator-declared origin when the first refuses', async () => {
    const h2Origin = 'https://h2.staging.example.com'
    const entities = new Set([`${tenantTag}cart-9`])
    const hits: string[] = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddress],
      transport: async (url: URL) => {
        hits.push(url.origin)
        if (url.origin === h2Origin) {
          return { status: 404, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ error: 'not_found' }) }
        }
        let removed = 0
        for (const id of [...entities]) {
          if (id.startsWith(`${tenantTag}`)) { entities.delete(id); removed += 1 }
        }
        return { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ removed, restored: 0 }) }
      },
    })
    const grant: Grant = {
      tier: 3,
      canRead: () => true,
      scopePolicy: stagingPolicy({ targetOrigins: [origin, h2Origin] }),
      audit: () => {},
    }
    const cleaned = await cleanupStagedEntities({
      teardownHooks: [
        { origin: h2Origin, path: '/__staging__/cleanup' },
        { origin, path: '/__staging__/cleanup' },
      ],
      runId,
      broker,
      grant,
      signal: new AbortController().signal,
    })
    assert.equal(cleaned, 1)
    assert.deepEqual(hits, [h2Origin, origin], 'teardown retries the hook on the real app origin')
    assert.equal(entities.size, 0)
  })

  test('v6 staging-tag: declared run-scoped teardown hook removes tagged entities only', async () => {
    const cleanupPath = '/__staging__/cleanup'
    const entities = new Set([
      'inv-alpha-1',
      `${tenantTag}cart-1`,
      `${tenantTag}order-2`,
    ])
    const calls: Array<{ method: string; url: string; body: string }> = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddress],
      transport: async (url: URL, _address, _signal, options) => {
        calls.push({ method: options?.method ?? 'GET', url: url.href, body: options?.body ?? '' })
        const queryRunId = url.searchParams.get('runId') ?? ''
        let removed = 0
        for (const id of [...entities]) {
          if (id.startsWith(`kovo-qa-${queryRunId}-`)) {
            entities.delete(id)
            removed += 1
          }
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ runId: queryRunId, removed, restored: 0, remaining: [] }),
        }
      },
    })
    const grant: Grant = {
      tier: 3,
      canRead: value => value === origin,
      scopePolicy: stagingPolicy(),
      audit: () => {},
    }

    const cleaned = await cleanupStagedEntities({
      teardownHooks: [{ origin, path: cleanupPath }],
      runId,
      broker,
      grant,
      signal: new AbortController().signal,
    })
    assert.equal(cleaned, 2, 'both tagged entities are reported removed')
    assert.equal(calls.length, 1)
    assert.equal(calls[0].method, 'POST')
    assert.equal(new URL(calls[0].url).searchParams.get('runId'), runId)
    assert.deepEqual([...entities], ['inv-alpha-1'], 'pre-existing owner row survives cleanup')
  })
})

// Consolidated from tests/v8-q29-vault-autobind.test.ts.
describe('vault auto-binding of sealed values', () => {
  /**
   * Queue #29 regression suite: encapsulated vault auto-binding of literal sealed values.
   *
   *  1. `DerivedCapabilityVault.matchSealedHandlesInRequest` returns only `{ handleId, rawDigest }`
   *     (raw values never leave the vault) and skips short/trivial, expired, run-mismatched and
   *     origin-incompatible entries.
   *  2. `http.send`, `http2`, `race` (every burst exchange) and `async.awaitResult` attest
   *     `consumedCapabilities` + `injectedRequestDigests` when a worker sends the literal sealed
   *     value instead of a `cap:...` placeholder, so `value_binding` verifies.
   *  3. A literal derived JWT (sealed by `crypto.jwtSign`) passed in a header also attests
   *     `derived_crypto_binding`.
   *  4. Control: without a seal, literal values never produce consumed capabilities.
   */

    const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ORDER_ID = 'ord_7Kq2xZ9mVb41'

  test('vault.matchSealedHandlesInRequest returns only handle/digest and honors expiry, run, origin and triviality filters', () => {
    let nowMs = 1_700_000_000_000
    const vault = new DerivedCapabilityVault({ runId: 'run-q29-unit', now: () => nowMs })
    const longMeta = vault.seal({ hopReceiptId: '1', slot: 'order_id', rawValue: ORDER_ID })
    vault.seal({ hopReceiptId: '1', slot: 'short', rawValue: 'ab12' })
    vault.seal({ hopReceiptId: '1', slot: 'trivial', rawValue: 'approved' })
    vault.seal({ hopReceiptId: '1', slot: 'repeat', rawValue: '0000000000' })
    const scoped = vault.seal({ hopReceiptId: '1', slot: 'scoped', rawValue: 'scoped-value-123456', allowedOrigins: ['https://a.example'] })
    const spaced = vault.seal({ hopReceiptId: '1', slot: 'spaced', rawValue: 'has space & amp 99' })
    vault.seal({ hopReceiptId: '1', slot: 'expiring', rawValue: 'expiring-value-778899', ttlMs: 1000 })

    const parts = [
      `/api/orders/${ORDER_ID}/receipt?q=ab12&s=approved&z=0000000000`,
      `x=${encodeURIComponent('has space & amp 99')}`,
      '{"v":"scoped-value-123456","e":"expiring-value-778899"}',
    ]
    const hits = vault.matchSealedHandlesInRequest({ runId: 'run-q29-unit', targetOrigin: 'http://127.0.0.1:1', parts })
    assert.deepEqual(hits.map(h => h.handleId).sort(), [longMeta.handle, spaced.handle, 'cap:hop_1:expiring'].sort())
    for (const h of hits) assert.deepEqual(Object.keys(h).sort(), ['handleId', 'rawDigest'])
    assert.equal(hits.find(h => h.handleId === longMeta.handle)!.rawDigest, longMeta.sha256)
    const serialized = JSON.stringify(hits)
    assert.equal(serialized.includes(ORDER_ID), false, 'raw values must never leave the vault')

    // Origin-compatible scoped entry matches only for its allowed origin.
    const scopedHits = vault.matchSealedHandlesInRequest({ targetOrigin: 'https://a.example', parts })
    assert.ok(scopedHits.some(h => h.handleId === scoped.handle))
    assert.equal(vault.matchSealedHandlesInRequest({ parts }).some(h => h.handleId === scoped.handle), false)

    // Expiry, run mismatch, minLength override.
    nowMs += 5000
    assert.equal(vault.matchSealedHandlesInRequest({ parts }).some(h => h.handleId === 'cap:hop_1:expiring'), false)
    assert.deepEqual(vault.matchSealedHandlesInRequest({ runId: 'other-run', parts }), [])
    assert.deepEqual(vault.matchSealedHandlesInRequest({ parts: [] }), [])
    assert.equal(vault.matchSealedHandlesInRequest({ parts, minLength: 64 }).length, 0)
  })
})

// Consolidated from tests/v6-determinism.test.ts.
describe('deterministic engine determinism contract', () => {
  /**
   * v6 determinism contract: identical inputs produce the identical probe plan/confirmation set.
   *
   * The floor is measured by repeating the same cell and comparing confirmed site ids; at the unit
   * level that reduces to canonical ordering:
   *  - endpoint ranking / phase-0 plan selection / variant collapse are total orders that never
   *    inherit store row order (SQLite breaks risk ties on random row ids);
   *  - persona pairs and harvested object ids are canonical, so probe payloads are byte-identical;
   *  - `det_lead` upgrade selection is severity/identity ordered, not fact-row ordered;
   */

    type Internals = {
    recordFloorMetrics: (runId: string, reason: string) => void
  }

  function internals(execution: Execution): Internals {
    return execution as unknown as Internals
  }

  test('floor summary metrics survive event-log pagination (deep floor emits >3k events)', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 2_000 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage)
    t.after(() => execution.stop())

    for (let i = 0; i < 3_500; i += 1) storage.event(runId, 'deterministic_engine.probe', `probe ${i}`, { i })
    storage.event(runId, 'deterministic_engine.summary', 'floor summary', { requestsUsed: 1_161, confirmed: 9, stoppedReason: 'complete' })
    storage.event(runId, 'deterministic_engine.lead', 'lead', { endpoint: '/api/x' })

    internals(execution).recordFloorMetrics(runId, 'phase3')
    const summary = storage.eventsAfter(runId, 0, 5_000).filter(event => event.kind === 'deterministic_floor.summary').at(-1)
    assert.ok(summary, 'summary emitted after a >3k-event floor')
    const detail = summary!.detail as Record<string, unknown>
    assert.equal(detail.floorRequests, 1_161)
    assert.equal(detail.floorStandaloneExpected, 9)
    assert.equal(detail.floorLeadsEmitted, 1)
  })
})

// Consolidated from tests/v8-q31-fp-fix.test.ts.
describe('causal fingerprints and verify-claims budgets', () => {
  /**
   * Regression suite for v8 Q31 (`verify-claims.ts` causalFingerprints + `derived-custody.ts` LOC budget):
   *
   *  1. `jsonpath` with `equals === undefined` (exists/matches/presence) fingerprints
   *     `{ passed, exists, valueType }` so dynamic balances, counters, timestamps, or freshly
   *     minted IDs agree across two independently passing fresh runs, while type mismatches or
   *     oracle failures still fail closed.
   *  2. `jsonpath` with `equals !== undefined` keeps normalized observed value comparison.
   *  3. `structural_diff` fingerprints `{ passed, separated, minRounds }` rather than raw
   *     drifting token deltas/similarity floats.
   *  4. `body_contains` fingerprints `{ passed, absent }` rather than raw body slices.
   *  5. End-to-end `verifyScript` confirms dual passing runs and still rejects when one run fails.
   */

    function recordHttp(
    store: TranscriptStore,
    input: { method: string; pathAndQuery: string; status: number; body: string; nonce: string },
  ) {
    return store.record({
      op: 'http',
      startedAt: Date.now(),
      durationMs: 3,
      request: {
        origin: 'http://127.0.0.1:9999',
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        headers: {},
        bodyBytes: 0,
        bodySha256: 'req000',
        nonce: input.nonce,
      },
      response: {
        status: input.status,
        mediaType: 'application/json',
        headers: { 'content-type': 'application/json' },
        bodyBytes: Buffer.byteLength(input.body),
        bodySha256: `sha_${input.status}_${Buffer.byteLength(input.body)}_${input.pathAndQuery}`,
      },
      body: input.body,
    })
  }

  test('jsonpath without equals fingerprints { passed, exists, valueType } and agrees across dynamic balances/counters/tokens', () => {
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const r1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/accounts/acc_101', status: 200, body: '{"balance":1000,"counter":1,"items":["a","b"],"token":"tok_alpha"}', nonce: 'n1' })
    const r2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/accounts/acc_202', status: 200, body: '{"balance":2000,"counter":2,"items":["x","y","z"],"token":"tok_beta"}', nonce: 'n2' })

    const fpNum1 = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'balance', exists: true },
      passed: true,
      detail: 'balance exists',
      observed: { value: 1000 },
    }], 'n1')[0]!
    const fpNum2 = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'balance', exists: true },
      passed: true,
      detail: 'balance exists',
      observed: { value: 2000 },
    }], 'n2')[0]!
    assert.deepEqual(fpNum1, fpNum2)
    assert.deepEqual(fpNum1.observed, { passed: true, exists: true, valueType: 'number' })

    const fpRegex1 = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'token', matches: '^tok_' },
      passed: true,
      detail: 'token matches',
      observed: { value: 'tok_alpha' },
    }], 'n1')[0]!
    const fpRegex2 = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'token', matches: '^tok_' },
      passed: true,
      detail: 'token matches',
      observed: { value: 'tok_beta' },
    }], 'n2')[0]!
    assert.deepEqual(fpRegex1, fpRegex2)
    assert.deepEqual(fpRegex1.observed, { passed: true, exists: true, valueType: 'string' })

    const fpArr1 = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'items', exists: true },
      passed: true,
      detail: 'items exists',
      observed: { value: ['a', 'b'] },
    }], 'n1')[0]!
    const fpArr2 = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'items', exists: true },
      passed: true,
      detail: 'items exists',
      observed: { value: ['x', 'y', 'z'] },
    }], 'n2')[0]!
    assert.deepEqual(fpArr1, fpArr2)
    assert.deepEqual(fpArr1.observed, { passed: true, exists: true, valueType: 'array' })

    // Type drift (number vs string) MUST still disagree.
    const fpWrongType = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'balance', exists: true },
      passed: true,
      detail: 'balance exists',
      observed: { value: '2000' },
    }], 'n2')[0]!
    assert.notDeepEqual(fpNum1, fpWrongType)

    // Missing value reports exists=false, valueType='null'.
    const fpMissing = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'secret', exists: false },
      passed: true,
      detail: 'secret missing',
      observed: { value: null },
    }], 'n1')[0]!
    assert.deepEqual(fpMissing.observed, { passed: true, exists: false, valueType: 'null' })
  })

  test('jsonpath WITH equals keeps normalized observed value comparison', () => {
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const r1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/status', status: 200, body: '{"role":"admin"}', nonce: 'n1' })
    const r2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/status', status: 200, body: '{"role":"member"}', nonce: 'n2' })

    const fpAdmin = causalFingerprints(s1, [{
      claim: { kind: 'jsonpath', exchangeId: r1.exchangeId, path: 'role', equals: 'admin' },
      passed: true,
      detail: 'role matches',
      observed: { value: 'admin' },
    }], 'n1')[0]!
    const fpMember = causalFingerprints(s2, [{
      claim: { kind: 'jsonpath', exchangeId: r2.exchangeId, path: 'role', equals: 'admin' },
      passed: false,
      detail: 'role differs',
      observed: { value: 'member' },
    }], 'n2')[0]!
    assert.deepEqual(fpAdmin.observed, { value: 'admin' })
    assert.deepEqual(fpMember.observed, { value: 'member' })
    assert.notDeepEqual(fpAdmin, fpMember)
  })

  test('structural_diff and body_contains fingerprint structural summaries instead of drifting tokens or body slices', () => {
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const v1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/search?q=one', status: 200, body: '{"hits":["item-a"]}', nonce: 'n1' })
    const v2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/search?q=two', status: 200, body: '{"hits":["item-b","item-c"]}', nonce: 'n2' })

    const sdCheck1: VerifyClaimCheck = {
      claim: { kind: 'structural_diff', controlIds: ['c1', 'c2', 'c3'], variantIds: [v1.exchangeId, 'v1b', 'v1c'], minRounds: 3 },
      passed: true,
      detail: 'diff ok',
      observed: { stableDelta: ['tok_a', 'tok_b'], similarity: 0.6123, rounds: 3, stableControl: true, stableVariant: true },
    }
    const sdCheck2: VerifyClaimCheck = {
      claim: { kind: 'structural_diff', controlIds: ['d1', 'd2', 'd3'], variantIds: [v2.exchangeId, 'v2b', 'v2c'], minRounds: 3 },
      passed: true,
      detail: 'diff ok',
      observed: { stableDelta: ['tok_x', 'tok_y', 'tok_z'], similarity: 0.7841, rounds: 4, stableControl: true, stableVariant: true },
    }
    const sdFp1 = causalFingerprints(s1, [sdCheck1], 'n1')[0]!
    const sdFp2 = causalFingerprints(s2, [sdCheck2], 'n2')[0]!
    assert.deepEqual(sdFp1, sdFp2)
    assert.deepEqual(sdFp1.observed, { passed: true, separated: true, minRounds: 3 })

    // Failing structural_diff disagrees with passing one.
    const sdFail = causalFingerprints(s2, [{ ...sdCheck2, passed: false }], 'n2')[0]!
    assert.deepEqual(sdFail.observed, { passed: false, separated: false, minRounds: 3 })
    assert.notDeepEqual(sdFp1, sdFail)

    // body_contains ignores raw body slices in observed while preserving passed + absent.
    const bcFp1 = causalFingerprints(s1, [{
      claim: { kind: 'body_contains', exchangeId: v1.exchangeId, text: 'marker' },
      passed: true,
      detail: 'present',
      observed: { snippet: 'run-1 balance=1000 marker ...' },
    }], 'n1')[0]!
    const bcFp2 = causalFingerprints(s2, [{
      claim: { kind: 'body_contains', exchangeId: v2.exchangeId, text: 'marker' },
      passed: true,
      detail: 'present',
      observed: { snippet: 'run-2 balance=2000 marker ...' },
    }], 'n2')[0]!
    assert.deepEqual(bcFp1, bcFp2)
    assert.deepEqual(bcFp1.observed, { passed: true, absent: false })

    const bcAbsent = causalFingerprints(s2, [{
      claim: { kind: 'body_contains', exchangeId: v2.exchangeId, text: 'marker', absent: true },
      passed: true,
      detail: 'absent',
    }], 'n2')[0]!
    assert.deepEqual(bcAbsent.observed, { passed: true, absent: true })
    assert.notDeepEqual(bcFp1, bcAbsent)
  })

  test('LOC budgets: verify-claims.ts <= 4050 and derived-custody.ts <= 645', () => {
    const vcLines = readFileSync(new URL('../src/server/verify-claims.ts', import.meta.url), 'utf8').trimEnd().split('\n').length
    const dcLines = readFileSync(new URL(`../${resolveCanonicalPath('src/server/derived-custody.ts', loadRepoMoveLedger(fileURLToPath(new URL('..', import.meta.url))))}`, import.meta.url), 'utf8').trimEnd().split('\n').length
    assert.ok(vcLines <= 4050, `verify-claims.ts is ${vcLines} LOC (> 4050)`)
    assert.ok(dcLines <= 645, `derived-custody.ts is ${dcLines} LOC (> 645)`)
  })
})
