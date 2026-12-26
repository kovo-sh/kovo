/**
 * @kernel
 * LKD W0a: the pure leaves moved out of the legacy proof-receipt / proof-kernel monoliths behave as before, and the
 * legacy modules re-export those same definitions (never a second copy).
 *  - E5: a real `CodingProveHost` run over a `127.0.0.1` target counts `coding_prove.mint.oracle_issued`, confirms the
 *    evaluating app and rejects its echoing twin; a receipt parsed by the moved schema exports as one bundle record;
 *  - the wire-publicness leaf and the legacy stage give one verdict on `auth_bypass`;
 *  - a challenge verifies from its signed stamp after its map entry is evicted (no retained state needed).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  sha256Hex,
  signHostRecord,
  verifyHostRecordSignature,
} from '../src/server/core/receipts/host-record-hmac.ts'
import { stepRequestBody } from '../src/server/core/receipts/recorded-request-body.ts'
import {
  compositeProofReceiptSchema,
  proofReceiptSchema,
} from '../src/server/core/receipts/receipt-schemas.ts'
import * as compositeReceipt from '../src/server/composite-receipt.ts'
import * as legacyV8Evidence from '../src/server/kernel/support/v8-family-evidence.ts'
import { HostMintedOracle } from '../src/server/kernel/support/host-mint-oracle.ts'
import { PUBLIC_ROUTE_RE } from '../src/server/kernel/support/missing-authentication-lifecycle.ts'
import * as modernSaas from '../src/server/kernel/support/modern-saas-custody-bind.ts'
import {
  assessRecordedWirePublicness,
  isAnonymousActor,
  probeDifferentialValues,
} from '../src/server/kernel/support/non-public-wire-stage.ts'
import {
  flattenJson,
  originsAgree,
} from '../src/server/kernel/support/origin-and-body-primitives.ts'
import { validateReplayAgentScriptEnvelope } from '../src/server/kernel/support/replay-envelope-guard.ts'
import { normalizeRequestCarrier } from '../src/server/kernel/support/wire-carrier-primitives.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'
import * as sca from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import * as oracleInvariants from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import { evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import * as reflection from '../src/server/proof-kernel/reflection.ts'
import * as proofReceipt from '../src/server/proof-receipt.ts'
import { buildPortableCompositeReceiptRecord } from '../src/server/receipt-export.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://app-a.test'
const ISSUED = 'coding_prove.mint.oracle_issued'

describe('E5: host mints and receipt records reach production consumers', () => {
  it('confirms an evaluating app, rejects its echoing twin', async t => {
    const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const v = url.searchParams.get('v') ?? ''
      const out = v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
        String(BigInt(a) * BigInt(b)),
      )
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`out:${url.pathname === '/eval' ? out : v}`)
    })
    const rt = await createSeamScanRuntime({ target: origin })
    t.after(() => rt.dispose())
    const prove = (path: string) =>
      rt.kernel.runProofScript({
        oracle: 'compute_expr',
        mode: 'ssti',
        script: `
            const m = kovo.mint('mathChallenge')
            await kovo.http('anonymous', '${path}?v=' + encodeURIComponent(m.benign))
            await kovo.http('anonymous', '${path}?v=' + encodeURIComponent(m.expr))
          `,
      })
    const confirmed = await prove('/eval')
    assert.equal(confirmed.confirmed, true, JSON.stringify(confirmed))
    const twin = await prove('/echo')
    assert.equal(twin.confirmed, false, JSON.stringify(twin))
  })

  it('counts every host-oracle challenge the sandbox mints', async () => {
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'lkd-w0a-e5',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      onCounter: name => counters.push(name),
    })
    const out = await host.runExploreScript({
      script: `
        const m = kovo.mint('mathChallenge')
        const p = kovo.mint('booleanPair', { baseValue: '7' })
        return typeof m.expr + typeof p.trueArm
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counters.filter(c => c === ISSUED).length, 2)
  })

  it('exports a receipt parsed by the moved schema as one portable record', () => {
    const hop = (hopId: string) => ({
      hopId,
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/${hopId}` },
      exchangeIds: [`ex-${hopId}`],
      claimedDelta: 'benign canary delta',
    })
    const receipt = compositeProofReceiptSchema.parse({
      chainId: 'chain-1',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [hop('hop-1')],
      terminalImpact: { terminalHopId: 'hop-1', summary: 'control vs. variant differential' },
    })
    assert.equal(receipt.replayMode, 'fresh_clean_replay')
    const record = buildPortableCompositeReceiptRecord({ receipt }, { secrets: [], zdr: false })
    assert.equal(record.hops.length, 1)
    assert.equal(proofReceiptSchema.safeParse({ vulnClass: 'ssrf' }).success, false)
  })
})

describe('legacy modules re-export the moved definitions', () => {
  it('one definition per symbol', () => {
    assert.equal(proofReceipt.HostMintedOracle, HostMintedOracle)
    assert.equal(proofReceipt.proofReceiptSchema, proofReceiptSchema)
    assert.equal(proofReceipt.normalizeRequestCarrier, normalizeRequestCarrier)
    assert.equal(proofReceipt.validateReplayAgentScriptEnvelope, validateReplayAgentScriptEnvelope)
    assert.equal(compositeReceipt.compositeProofReceiptSchema, compositeProofReceiptSchema)
    assert.equal(compositeReceipt.sha256Hex, sha256Hex)
    assert.equal(compositeReceipt.signHostRecord, signHostRecord)
    assert.equal(oracleInvariants.PUBLIC_ROUTE_RE, PUBLIC_ROUTE_RE)
    assert.equal(oracleInvariants.flattenJson, flattenJson)
    assert.equal(reflection.normalizeRequestCarrier, normalizeRequestCarrier)
    assert.equal(legacyV8Evidence.stepRequestBody, stepRequestBody)
    assert.equal(legacyV8Evidence.originsAgree, originsAgree)
    assert.equal(sca.rejectModernSaasVerdict, modernSaas.rejectModernSaasVerdict)
  })
})

describe('host-record signature', () => {
  it('covers every field but its own root slot and fails closed', () => {
    const record = { exchangeId: 'ex-1', step: { status: 200, hostSignature: 'nested' } }
    const hostSignature = signHostRecord(record, 'key')
    assert.equal(verifyHostRecordSignature({ ...record, hostSignature }, 'key'), true)
    assert.equal(verifyHostRecordSignature({ ...record, hostSignature }, 'other'), false)
    assert.equal(verifyHostRecordSignature(record, 'key'), false)
    const tampered = { ...record, step: { status: 200, hostSignature: 'other' }, hostSignature }
    assert.equal(verifyHostRecordSignature(tampered, 'key'), false)
  })
})

describe('host mint oracle', () => {
  it('verifies an evicted challenge from its signed stamp; a forged operand is refused', () => {
    const oracle = new HostMintedOracle()
    const runId = 'run-1'
    const first = oracle.mintExpressionChallenge('ssti', '*', { runId })
    for (let i = 0; i < 520; i += 1) oracle.mintExpressionChallenge('ssti', '*', { runId })
    assert.ok(oracle.verifyExpressionChallenge(first, { runId }))
    const forged = { ...first, operandA: first.operandA + 1 }
    assert.equal(oracle.verifyExpressionChallenge(forged, { runId }), null)
    assert.equal(oracle.verifyExpressionChallenge(first, { runId: 'run-2' }), null)
  })
})

describe('wire publicness', () => {
  const anonymous: ActorIdentity = {
    handle: null,
    role: null,
    tenant: null,
    auth: 'unknown',
    sameSite: null,
  }
  const ROUTE = '/api/reports/7'
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
  const step = (over: Partial<ImpactStep> & Pick<ImpactStep, 'id'>): ImpactStep => ({
    arm: 'setup',
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: 200,
    actor: anonymous,
    json: { report: { id: 7, total: 12 } },
    requestHeaders: null,
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
    ...over,
  })
  const denied = step({ id: 'ctl', arm: 'control', status: 401, json: { error: 'sign_in' } })
  const probe = step({ id: 'prb', arm: 'probe', pathAndQuery: `${ROUTE}?access=x1` })
  const repeated = step({
    id: 'prb',
    arm: 'probe',
    method: 'POST',
    requestBody: '{"id":1,"id":2}',
  })
  const cases: readonly (readonly [string, readonly ImpactStep[], ImpactStep, boolean])[] = [
    [
      'clean twin: a bare anonymous read is public',
      [denied, probe, step({ id: 'w' })],
      probe,
      true,
    ],
    ['only the probe value opened it', [denied, probe], probe, false],
    [
      'a witness re-carrying the probe value is no public witness',
      [denied, probe, step({ id: 'w', pathAndQuery: `${ROUTE}?access=x1` })],
      probe,
      false,
    ],
    ['an unread probe body stays public (fail closed)', [denied, repeated], repeated, true],
  ]
  for (const [name, steps, prb, isPublic] of cases)
    it(name, () => {
      const wire = assessRecordedWirePublicness(spec, steps, prb)
      assert.equal(wire.public, isPublic, wire.reason)
      const stage = evaluateMustBeNonPublicStage({ spec, steps, probe: prb })
      assert.equal(stage.passed, !wire.public)
      if (wire.public) assert.equal(stage.reason, wire.reason)
      assert.equal(stage.referenceId, wire.referenceId)
    })

  it('reads query pairs and anonymous handles as before the move', () => {
    const carrier = (query: string) => ({ pathAndQuery: `/x?${query}` })
    for (const query of ['a=1&a=2', '?a=1', 'a=b+c&d=%zz', 'a=%FF&b= ', 'e=&f']) {
      const sent = [...probeDifferentialValues(carrier(query), [{ pathAndQuery: '/x' }])]
      const want = [...new URLSearchParams(query)].map(([k, v]) => `q\u0000${k}\u0000${v}`)
      assert.deepEqual(sent, want, query)
    }
    for (const handle of [null, '', ' Anon ', 'anonymous', 'unauthenticated', 'none', 'public'])
      assert.equal(isAnonymousActor({ ...anonymous, handle }), true, String(handle))
    for (const handle of ['guest', 'alice'])
      assert.equal(isAnonymousActor({ ...anonymous, handle }), false, handle)
    assert.equal(isAnonymousActor({ ...anonymous, tenant: 't1' }), false)
  })
})

describe('request carrier', () => {
  it('keeps every copy of a repeated JSON key and reads scalars and invalid JSON', () => {
    const read = (requestBody: string) =>
      normalizeRequestCarrier({
        pathAndQuery: '/x',
        requestBody,
        requestHeaders: { 'content-type': 'application/json' },
      })
    const repeated = read('{"q":"first-copy","q":"second-copy"}')
    assert.ok(repeated.combinedDecoded.includes('first-copy'))
    assert.ok(repeated.combinedDecoded.includes('second-copy'))
    assert.deepEqual(read('{"q":"v"}').malformedJson, false)
    assert.deepEqual(read('"scalar"').malformedJson, false)
    assert.deepEqual(read('{"q":').malformedJson, true)
  })
})
