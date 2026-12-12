/**
 * Rung-1 (<5s, $0, loopback only): rejected `--prove` diagnostics name what THIS rejection is, never a shared line.
 *
 *   - Per-reason: evidence gaps the host holds no correction for read their own lattice class (integrity, premise,
 *     custody, host stage), and the `expected:` line names the reason + stage and whether the contract holds a fix.
 *   - A landed write on a cross-tenant `tenancy` claim coaches the victim binding, never the intra-tenant RBAC role
 *     premise (outranking control / denial witness); a role-ranked claim keeps the RBAC repair.
 *   - `oob_no_hit` with a hand-written loopback / internal URL in the probe (not a host OOB canary) says the broker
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
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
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

const gap = (reasonCode: string) =>
  proveNextMoveOf({ reasonCode, fix: [], visibility: null, probe: { status: 200 } })

describe('per-reason evidence-gap verdicts', () => {
  const codes = {
    integrity: 'transcript_integrity_failed',
    premise: 'missing_role_restriction_premise',
    custody: 'canary_tenant_unbound',
    hostStage: 'settlement_stage_unclassified_code',
  }

  it('distinct lattice classes never collapse into one generic evidence_gap line', () => {
    const integrity = gap(codes.integrity)
    const premise = gap(codes.premise)
    const custody = gap(codes.custody)
    const host = gap(codes.hostStage)
    const all = [integrity, premise, custody, host]
    for (const m of all) assert.equal(m.category, 'evidence_gap')
    assert.match(
      integrity.line,
      /evidence integrity \/ provenance, so an unchanged re-run is refused identically/,
    )
    assert.match(premise.line, /premise the kernel requires .* is unproven/)
    assert.match(custody.line, /victim custody .* was not established/)
    assert.match(host.line, /not a classified kernel refutation/)
    const bodies = all.map(m => m.line.split(': ').slice(2).join(': '))
    assert.equal(new Set(bodies).size, 4, 'each class renders its own guidance')
    for (const m of all) assert.doesNotMatch(m.line, /compare recorded vs/)
  })

  it('a denied probe still pivots as enforced before any per-class gap line', () => {
    const m = proveNextMoveOf({
      reasonCode: codes.custody,
      fix: [],
      visibility: null,
      probe: { status: 403 },
    })
    assert.equal(m.category, 'target_enforced_pivot')
  })
})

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

describe('landed-write repair follows the oracle settlement', () => {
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
  const round = { exchanges: [before, probe, after], scrub }
  const landed = (settlement: 'tenancy' | 'intra_tenant_rbac' | null) =>
    proveNextMoveOf({
      reasonCode: 'sibling_entity_not_bound_by_probe',
      fix: [],
      visibility: null,
      probe: { status: 200 },
      round,
      settlement,
    })

  it('cross-tenant tenancy: victim-binding repair, never the RBAC role premise', () => {
    const m = landed('tenancy')
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /write landed/)
    assert.match(m.line, /repair the victim binding \(no role premise applies across tenants\)/)
    assert.doesNotMatch(m.line, /outranking control|denial witness|role premise \(/)
  })

  it('intra-tenant RBAC (and an unknown settlement) keep the role-premise repair', () => {
    for (const s of ['intra_tenant_rbac', null] as const) {
      const m = landed(s)
      assert.equal(m.category, 'evidence_gap')
      assert.match(m.line, /repair the role premise \(outranking control \/ denial witness/)
    }
  })

  it('the rendered tenancy rejection threads the registry settlement into the verdict', () => {
    const tenancyRound = {
      exchanges: [
        ex({ exchangeId: 'hx-s', seq: 0, method: 'POST', roleTag: 'victimSetup' }),
        before,
        probe,
        after,
      ],
      mintKinds: ['victimCanary', 'mutationCanary'],
      browserRoleTags: [],
      console: [],
      scrub,
    }
    const out = rejectedProofOutcome({
      round: 1,
      round1: tenancyRound,
      input: { oracle: 'cross_tenant_write', mode: 'write', script: '' },
      result: { reasonCode: 'sibling_entity_not_bound_by_probe' },
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    })
    const hint = out.hint ?? ''
    assert.match(hint, /verdict: evidence_gap: sibling_entity_not_bound_by_probe: .*write landed/)
    assert.match(hint, /repair the victim binding/)
    assert.doesNotMatch(hint, /outranking control/)
    assert.ok(!hint.includes(SECRET), 'credentials never rendered')
  })
})

describe('rejected: line names the rejecting reason and stage', () => {
  const setup = ex({ exchangeId: 'hx-setup', seq: 1, method: 'POST', roleTag: 'victimSetup' })
  const probe = ex({ exchangeId: 'hx-probe', seq: 2, actorPersona: 'bob', roleTag: 'probe' })
  const outcomeOf = (oracle: string, result: RejectedRoundResult, mintKinds: string[]) =>
    rejectedProofOutcome({
      round: 1,
      round1: { exchanges: [setup, probe], mintKinds, browserRoleTags: [], console: [], scrub },
      input: { oracle, script: '' },
      result,
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    }).hint ?? ''
  const rejectedLine = (hint: string) =>
    hint.split('\n').find(l => l.startsWith('  rejected: ')) ?? ''

  it('a satisfied contract says the gap is in the evidence the named stage reads', () => {
    const a = rejectedLine(
      outcomeOf(
        'cross_tenant_read',
        { reasonCode: 'canary_absent_from_probe_data', failedStage: 'canary' },
        ['victimCanary'],
      ),
    )
    const b = rejectedLine(
      outcomeOf('cross_tenant_read', { reasonCode: 'canary_tenant_unbound' }, ['victimCanary']),
    )
    assert.match(
      a,
      /canary_absent_from_probe_data rejected at stage canary \(every contract slot satisfied/,
    )
    assert.match(b, /canary_tenant_unbound rejected at stage settlement \(every contract slot/)
    assert.notEqual(a, b)
  })

  it('a contract with missing slots points at the fix lines; an unregistered oracle at the hint', () => {
    const missing = rejectedLine(
      outcomeOf('cross_tenant_read', { reasonCode: 'canary_unminted' }, []),
    )
    assert.match(
      missing,
      /canary_unminted rejected at stage settlement \(contract corrections listed under fix:\)/,
    )
    const unregistered = rejectedLine(
      outcomeOf('no_such_oracle_route', { reasonCode: 'kernel_unknown_code' }, []),
    )
    assert.match(
      unregistered,
      /\(no resolved registry mode to check slots against: read the hint above\)/,
    )
  })
})

const INTERNAL_URL = 'http://10.11.12.13:8080'
const SCRIPT = (probeJson: string) => `
  const live = kovo.mint('oobCanary')
  const inert = kovo.mint('oobCanary', { carrier: 'inert' })
  await kovo.http('alice', { method: 'POST', url: '/fetch', json: { url: inert }, role: 'control' })
  await kovo.http('alice', { method: 'POST', url: '/fetch', json: ${probeJson}, role: 'probe' })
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
      { ...resp, body, bodyPreview: body, durationMs: 1 } as never,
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
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
    ]),
    send: recording.send,
    ...proveHostTestPorts(recording.evidence),
    kernel: createProveHostKernel(),
    oobCustody: bindBrokerOobCustody(broker, runId, targetOrigin),
  })
  const outcome = await host.runProofScript({ oracle: 'oob_custody', script: SCRIPT(probeJson) })
  assert.equal(outcome.confirmed, false)
  assert.match(outcome.reasonCode ?? '', /oob_no_hit/)
  assert.equal(factLog.listOobEvents().length, 0, 'never an OOB event (0 FP)')
  return outcome.hint ?? ''
}

describe('oob_no_hit: hand-written loopback / internal URL in the probe', () => {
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
