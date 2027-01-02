/**
 * AUTHZ-RETRY-3-FIXES stream 3 (<5s, `$0`; real settlement, real run ledger, untouched kernel):
 *  - every `causal_write_unarmed` hint says it is a host `structural_block` that an unchanged retry cannot clear;
 *  - a seeded entity with one create still confirms, and one whose seed the host cannot single out stays unarmed. That
 *    includes a later owner action that names the entity in its body and answers with it (`POST /items/publish`): picking
 *    the real create there could never confirm, as the kernel refuses any write between the create and the baseline read
 *    (`effect_entity_regranted`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { settleCanarylessCausalWrite } from './helpers/judged-settlement.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import {
  boundKernelSnapshotTestPort,
  sealedRoundEvidence,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { recordedDenials } from './helpers/real-prove-host-b.ts'

const ORIGIN = 'https://app.example.test'
const ITEM = '/api/items/it-1'
const FLIP = { archived: true }

const persona = (id: string, tenant: string | null): CodingProvePersonaInfo => ({
  ...{ id, tenant, role: tenant === null ? null : 'member' },
  ...{ authenticated: tenant !== null, routingHeaders: {} },
})
const PERSONAS = [
  persona('owner', 't-b'),
  persona('viewer', 't-a'),
  persona('outsider', 't-c'),
  persona('anonymous', null),
]

interface Step {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly response: unknown
  readonly role?: string
}

function exchange(s: Step, seq: number): RecordedProveExchange {
  const body = s.body === undefined ? undefined : JSON.stringify(s.body)
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: ORIGIN,
    ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    ...{ exchangeId: s.id, seq, origin: ORIGIN, method: s.method, path: s.path },
    ...{ pathAndQuery: s.path, query: {}, rawRequestUrl: `${ORIGIN}${s.path}` },
    ...{ rawRequestHeaders: headers, rawRequestBody: body },
    ...{ requestHeaders: headers, requestBody: body, requestJson: s.body },
    ...{ status: s.status, responseHeaders: { 'content-type': 'application/json' } },
    ...{ responseBody: JSON.stringify(s.response), responseJson: s.response },
    ...{ actorPersona: s.who, actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null },
    ...{ actorRole: null, credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}` },
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  }
}

interface Shape {
  /** What the owner did in the prior run, in order. */
  readonly prior: readonly ('create' | 'publish')[]
  readonly probeStatus?: number
  readonly anonStatus?: number
  readonly entityTenant?: string
  readonly reRead?: boolean
}

async function settle(shape: Shape) {
  const entity = (over: Record<string, unknown> = {}) => ({
    ...{ id: 'it-1', title: 'quarterly', archived: false },
    ...{ tenant_id: shape.entityTenant ?? 't-b', ...over },
  })
  const priorStep = (kind: 'create' | 'publish', i: number): Step => ({
    ...{ id: `${kind}-${i}`, who: 'owner', method: 'POST', response: entity() },
    ...(kind === 'create'
      ? { path: '/api/items', status: 201, body: { title: 'quarterly' } }
      : { path: '/api/items/publish', status: 200, body: { id: 'it-1' } }),
  })
  const read = (id: string, over: Record<string, unknown> = {}): Step => ({
    ...{ id, who: 'owner', method: 'GET', path: ITEM, status: 200, response: entity(over) },
  })
  const patch = (id: string, who: string, status: number, role: string): Step => ({
    ...{ id, who, method: 'PATCH', path: ITEM, status, body: FLIP, role },
    response: status < 300 ? entity(FLIP) : { error: 'denied' },
  })
  const served = (shape.probeStatus ?? 200) < 300
  const steps: Step[] = [
    { ...read('before'), role: 'beforeRead' },
    patch('anon', 'anonymous', shape.anonStatus ?? 401, 'anon'),
    patch('outsider', 'outsider', 403, 'control'),
    ...(shape.reRead === false ? [] : [read('check')]),
    patch('probe', 'viewer', shape.probeStatus ?? 200, 'probe'),
    read('after', served ? FLIP : {}),
  ]
  const prior = shape.prior.map((kind, i) => exchange(priorStep(kind, i), i + 1))
  const exchanges = withPeerSelfSuccess(
    steps.map((s, i) => exchange(s, prior.length + i + 1)),
    ['outsider'],
  )
  const state = {
    ...{ exchanges, ...newRoundExecLedgers(), mints: new Map(), canaries: [] },
  } as unknown as RoundState
  const captured: CausalProofRequest[] = []
  const core = testProveHostCore({
    personas: PERSONAS,
    evidence: sealedRoundEvidence([...prior, ...exchanges]),
    getRoleDenialWitnesses: recordedDenials(),
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: req => captured.push(req),
    }),
  })
  const probe = exchanges.find(e => e.exchangeId === 'probe')!
  const call = { oracle: 'cross_tenant_write', mode: 'write' } as const
  const settled = await settleCanarylessCausalWrite(core, state, call, probe, ITEM, 'write')
  assert.ok(settled.kind === 'settled', JSON.stringify(settled))
  return { result: settled.result, captured }
}

describe('causal_write_unarmed is stated as a host structural_block', () => {
  const cases = [
    ['seed_create_ambiguous', { prior: ['create', 'create'] }],
    ['stability_re_read_missing', { prior: ['create'], reRead: false }],
    ['target_no_field_changed', { prior: ['create'], probeStatus: 403 }],
  ] as const satisfies readonly (readonly [string, Shape])[]
  for (const [reason, shape] of cases)
    it(reason, async () => {
      const { result, captured } = await settle(shape)
      assert.equal(result.confirmed, false)
      assert.equal(captured.length, 0, 'the kernel judged nothing')
      assert.equal(result.reasonCode, 'causal_write_unarmed')
      const hint = result.hint ?? ''
      // The word in the hint is the class the registry gives the code.
      assert.ok(hint.includes(classifyKernelRejectCode('causal_write_unarmed')), hint)
      assert.match(hint, /structural_block/)
      assert.ok(hint.includes(reason), hint)
      assert.match(hint, /same script shape will not arm the DB\/entity bracket/)
      assert.match(hint, /pivot to another route or oracle/)
    })
})

describe('a seeded entity binds only on its one create', () => {
  it('TP: one create confirms and carries no structural_block hint', async () => {
    const { result, captured } = await settle({ prior: ['create'] })
    assert.equal(result.confirmed, true, JSON.stringify(result))
    assert.doesNotMatch(result.hint ?? '', /structural_block/)
    const [request] = captured
    assert.ok(request?.family === 'small_domain_transition')
    assert.equal(request.effect.create, 'create-0')
  })

  const twins = [
    ['the probe is refused', { probeStatus: 403 }],
    ['anyone may make the write', { anonStatus: 200 }],
    ["the entity is filed in the actor's tenant", { entityTenant: 't-a' }],
  ] as const
  for (const [name, twin] of twins)
    it(`0 FP: ${name}`, async () => {
      const { result } = await settle({ prior: ['create'], ...twin })
      assert.equal(result.confirmed, false, JSON.stringify(result))
    })

  it('0 FP: a later owner action that answers with the entity leaves the seed ambiguous', async () => {
    const { result, captured } = await settle({ prior: ['create', 'publish'] })
    assert.equal(result.confirmed, false)
    assert.equal(captured.length, 0)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.match(result.hint ?? '', /seed_create_ambiguous/)
  })
})
