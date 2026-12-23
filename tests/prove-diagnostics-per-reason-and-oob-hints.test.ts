/**
 * Rung-1 (<5s, $0, loopback only): rejected `--prove` diagnostics name what THIS rejection is, never a shared line.
 *
 *   - Per-reason: the `rejected:` line names the reason + stage and whether the contract holds a fix (a landed
 *     write on a cross-tenant `tenancy` claim included), never a credential.
 *   - `oob_no_connection_hit` with a hand-written loopback / internal URL in the probe (not a host OOB canary) says the broker
 *     never observes such a fetch and names the host internal sentinel; a canary-only probe gets no such fact.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import '../src/server/storage/oob-relay.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  bindRecordedEvidence,
  createProveHostFactLog,
  createProveHostKernel,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  bindBrokerOobCustody,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
  type RejectedRoundResult,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'

const SECRET = '5be0f1c2d3a4b5c6d7e8f9a0b1c2d3e4'
const CANARY = 'kovo-test-canary-2f1e'
const HANDLE = '__KOVO_MINT_mutation_1__'
const scrub = (t: string) => t.split(CANARY).join(HANDLE)

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'hx-0',
  seq: 0,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: { authorization: `Bearer ${SECRET}` },
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-alice',
  usedHandles: [],
  ...over,
})

describe('landed-write rejection on a cross-tenant tenancy claim', () => {
  const before = ex({
    exchangeId: 'hx-1',
    seq: 1,
    roleTag: 'beforeRead',
    responseBody: '{"n":"x"}',
  })
  const probe = ex({
    exchangeId: 'hx-2',
    seq: 2,
    method: 'PATCH',
    actorPersona: 'bob',
    actorTenant: 'tenant-b',
    usedHandles: [HANDLE],
    roleTag: 'probe',
  })
  const after = ex({
    exchangeId: 'hx-3',
    seq: 3,
    roleTag: 'afterRead',
    responseBody: `{"n":"${CANARY}"}`,
  })
  it('the tenancy rejection carries its reason and stage, never the credential', () => {
    const tenancyRound = {
      exchanges: [
        ex({ exchangeId: 'hx-s', seq: 0, method: 'POST', roleTag: 'victimSetup' }),
        before,
        probe,
        after,
      ],
      mintKinds: ['victimCanary', 'mutationCanary'],
      browserRoleTags: [],
      boundParams: [],
      console: [],
      scrub,
    }
    const out = rejectedProofOutcome({
      round: 1,
      round1: tenancyRound,
      input: { oracle: 'cross_tenant_write', mode: 'write', script: '' },
      result: { reasonCode: 'sibling_entity_not_bound_by_probe' },
      evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    })
    const hint = out.hint ?? ''
    assert.equal(out.reasonCode, 'sibling_entity_not_bound_by_probe')
    assert.equal(
      out.failedStage,
      undefined,
      'the settlement stage (the verdict renders `stage settlement`)',
    )
    assert.ok(!JSON.stringify(out).includes(SECRET), 'credentials never rendered')
  })
})

describe('a rejection names its reason and stage as structured fields (no per-reason prose line)', () => {
  const setup = ex({ exchangeId: 'hx-setup', seq: 1, method: 'POST', roleTag: 'victimSetup' })
  const probe = ex({ exchangeId: 'hx-probe', seq: 2, actorPersona: 'bob', roleTag: 'probe' })
  const outcomeOf = (oracle: string, result: RejectedRoundResult, mintKinds: string[]) =>
    rejectedProofOutcome({
      round: 1,
      round1: {
        exchanges: [setup, probe],
        mintKinds,
        browserRoleTags: [],
        boundParams: [],
        console: [],
        scrub,
      },
      input: { oracle, script: '' },
      result,
      evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    })

  it('a satisfied role / mint contract: distinct reasons stay distinct structured codes', () => {
    const a = outcomeOf(
      'cross_tenant_read',
      { reasonCode: 'canary_absent_from_probe_data', failedStage: 'canary' },
      ['victimCanary'],
    )
    const b = outcomeOf('cross_tenant_read', { reasonCode: 'canary_tenant_unbound' }, [
      'victimCanary',
    ])
    assert.deepEqual([a.reasonCode, a.failedStage], ['canary_absent_from_probe_data', 'canary'])
    assert.deepEqual([b.reasonCode, b.failedStage], ['canary_tenant_unbound', undefined])
    // Every role and mint slot holds; only the (advisory) anonymous control is unrecorded.
    assert.deepEqual(a.rejectionFacts?.contractGaps, [{ slot: 'anon_control' }])
    assert.deepEqual(b.rejectionFacts?.contractGaps, [{ slot: 'anon_control' }])
  })

  it('a contract with missing slots carries them as gaps; an unregistered oracle has none to check', () => {
    const missing = outcomeOf('cross_tenant_read', { reasonCode: 'canary_unminted' }, [])
    assert.ok(
      missing.rejectionFacts?.contractGaps.some(g => g.slot === 'mint'),
      JSON.stringify(missing.rejectionFacts?.contractGaps),
    )
    const unregistered = outcomeOf(
      'no_such_oracle_route',
      { reasonCode: 'kernel_unknown_code' },
      [],
    )
    assert.deepEqual(unregistered.rejectionFacts?.contractGaps, [])
  })
})

const INTERNAL_URL = 'http://10.11.12.13:8080'
const SCRIPT = (probeJson: string) => `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  kovo.bind({ control: await kovo.http('alice', { method: 'POST', url: '/fetch', json: { url: inert } }) })
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'POST', url: '/fetch', json: ${probeJson} }) })
`

let broker: CanaryBroker

before(async () => {
  broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
})

after(async () => {
  await broker.stopListener()
  broker.closeOob()
})

/** In-process silent target: every hop answers 202 and is recorded; nothing is ever fetched (0 callbacks). */
function silentSend(factLog: HostFactLog, runId: string): CodingProveHostOptions['send'] {
  let seq = 0
  return async (_persona: string, req: RuntimeHttpRequest) => {
    const url = new URL(req.url)
    const startedAt = Date.now() + seq
    const exchangeId = `${runId}:x${++seq}`
    const body = '{"queued":true}'
    const brokerReq = {
      origin: url.origin,
      method: req.method.toUpperCase(),
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
    }
    const resp = { ...brokerReq, status: 202, reqHeaders: brokerReq.headers, respHeaders: {} }
    factLog.recordBrokerExchange(
      exchangeId,
      brokerReq as never,
      { ...resp, body, bodyPreview: body, bodyTruncated: false, durationMs: 1 } as never,
      { actorTenant: 't-a', startedAt },
    )
    return { status: 202, headers: { 'x-kovo-exchange-id': exchangeId }, body }
  }
}

async function proveSilent(runId: string, probeJson: string): Promise<string> {
  using _narrow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(150)
  const targetOrigin = 'http://127.0.0.1:65530'
  const factLog = createProveHostFactLog()
  const recording = bindRecordedEvidence(factLog, silentSend(factLog, runId))
  const host = createCodingProveHost({
    runId,
    targetOrigin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: recording.send,
    ...proveHostTestPorts(recording.evidence),
    kernel: createProveHostKernel(),
    oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin, OOB_DIRECT_TARGET),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script: SCRIPT(probeJson) })
  assert.equal(outcome.confirmed, false)
  assert.match(outcome.reasonCode ?? '', /oob_no_connection_hit/)
  assert.equal(factLog.listOobEvents().length, 0, 'never an OOB event (0 FP)')
  return outcome.hint ?? ''
}

describe('oob_no_connection_hit: hand-written loopback / internal URL in the probe', () => {
  it('names the unminted internal origin and the host internal sentinel', async () => {
    const hint = await proveSilent(
      'oob-unminted-internal',
      `{ url: '${INTERNAL_URL}/hand-path-q7', alt: encodeURIComponent('http://[::1]:7/x'), cb: live }`,
    )
    assert.match(
      hint,
      /probeInternalUrlUnminted=http:\/\/10\.11\.12\.13:8080, http:\/\/\[::1\]:7: /,
    )
    assert.match(hint, /broker observes callbacks only on its minted relay \/ sentinel URLs/)
    assert.match(hint, /kovo\.mint\('oobCanary', \{ carrier: 'internal' \}\)/)
    assert.doesNotMatch(hint, /hand-path-q7/, 'origin only: never the hand-written path')
  })

  it('a canary-only probe carries no unminted-internal fact (the broker origin is minted)', async () => {
    const hint = await proveSilent('oob-canary-only', '{ url: live }')
    assert.doesNotMatch(hint, /probeInternalUrlUnminted/)
    assert.match(hint, /Live callback base\(s\) the target was given/)
  })
})
