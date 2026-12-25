// @kernel
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  assessBusinessLogicImpact,
  assessInjectionImpact,
  assessStatusOnlyDivergence,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  MODEL_SUPPLIED_CANARIES,
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
} from './helpers/query-diff-canaries.ts'

const owner = {
  handle: 'owner_a',
  role: 'owner',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const

function step(
  fields: Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'> & Partial<ImpactStep>,
): ImpactStep {
  // c60-dcb4c49ebf: production steps always carry their recorded target (`HostFactLog.toImpactStep`).
  return { actor: owner, ...(fields.route ? { pathAndQuery: fields.route } : {}), ...fields }
}

function setterSteps(
  route: string,
  field: string,
  before: number,
  requested: number,
): ImpactStep[] {
  const read = (id: string, value: number) =>
    step({ id, arm: 'control', method: 'GET', route, status: 200, json: { id: 1, [field]: value } })
  return [
    read('before', before),
    step({
      id: 'probe',
      arm: 'probe',
      method: 'PUT',
      route,
      status: 200,
      requestJson: { [field]: requested },
      json: { id: 1, [field]: requested },
    }),
    read('after', requested),
  ]
}

test('an owner setting a legitimate cart quantity does not establish a business invariant violation', () => {
  const route = '/api/warenkorb/artikel/1'
  const steps = setterSteps(route, 'menge', 2, 5)
  const omitted = step({
    id: 'omitted',
    arm: 'control',
    method: 'PUT',
    route,
    status: 422,
    requestJson: {},
  })
  const verdict = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps: [omitted, ...steps],
  })
  assert.equal(verdict.evidence.persisted, true)
  assert.equal(verdict.satisfied, false, verdict.reason)
})

test('a negative lastDelta value does not establish an overdraft', () => {
  const route = '/api/ledger/1'
  const steps = setterSteps(route, 'lastDelta', 0, -50)
  steps.unshift(
    step({
      id: 'refusal',
      arm: 'control',
      method: 'PUT',
      route,
      status: 422,
      requestJson: { lastDelta: 50 },
    }),
  )
  const verdict = assessBusinessLogicImpact({ impactClass: 'business_logic', steps })
  assert.equal(verdict.evidence.persisted, true)
  assert.equal(verdict.satisfied, false, verdict.reason)
})

test('a numeric readback represented in scientific notation still needs independent evidence', () => {
  const verdict = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps: setterSteps('/api/ledger/1', 'balance', 2e23, 5e23),
  })
  assert.equal(verdict.evidence.persisted, true)
  assert.equal(verdict.satisfied, false, verdict.reason)
})

test('a declared invariant event still corroborates persisted state', () => {
  const verdict = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps: setterSteps('/api/ledger/1', 'amount', 2.125, 5.875),
    oracleEvents: ['invariant_violation'],
  })
  assert.equal(verdict.satisfied, true, verdict.reason)
})

const quote = String.fromCharCode(39)

for (const [status, body] of [
  [400, 'Input rejected by the quote validator'],
  [500, 'PrismaClientKnownRequestError: invalid cast'],
  [500, 'SequelizeDatabaseError: invalid cast'],
] as const) {
  test(`quote validation with HTTP ${status} and ${body} cannot confirm injection`, () => {
    const read = (
      id: string,
      arm: ImpactStep['arm'],
      value: string,
      status: number,
      body: string,
    ) =>
      step({
        id,
        arm,
        method: 'GET',
        route: '/api/items',
        pathAndQuery: `/api/items?name=${encodeURIComponent(value)}`,
        status,
        body,
      })
    const baseline = read('base', 'control', 'item', 200, '{"items":["item"]}')
    const accepted = read('accepted', 'probe', quote.repeat(2), 200, '{"items":["item"]}')
    const refused = read('refused', 'probe', quote, status, body)
    const verdict = assessInjectionImpact({
      impactClass: 'injection',
      steps: [baseline, accepted, refused],
      injection: { family: 'sqli' },
    })
    assert.equal(verdict.satisfied, false, verdict.reason)
    assert.equal(assessStatusOnlyDivergence([baseline, refused]).statusOnly, true)
  })
}

test('a repeatable server error without independent semantic evidence rejects', () => {
  const exchange = (
    exchangeId: string,
    value: string,
    seq: number,
    status = 200,
  ): QueryDiffExchange => ({
    exchangeId,
    seq,
    method: 'GET',
    pathAndQuery: `/api/items?name=${encodeURIComponent(value)}`,
    status,
    responseBody:
      status === 200
        ? '{"items":["item"]}'
        : '{"error":"PrismaClientKnownRequestError: invalid cast"}',
  })
  // pmr-5f2694bbd815: host-minted round canaries, so custody holds and the response plane is what rejects (a
  // model-supplied canary now rejects `operand_not_host_fresh` first: custody judges before any response outcome).
  const input = withHostCanaries({
    vulnClass: 'sqli_error',
    baseline: exchange('base', 'item', 1),
    pair1: {
      trueStep: exchange('accepted1', `a${quote.repeat(2)}`, 2),
      falseStep: exchange('refused1', `b${quote}`, 3, 500),
    },
    pair2: {
      trueStep: exchange('accepted2', `d${quote.repeat(2)}`, 5),
      falseStep: exchange('refused2', `c${quote}`, 4, 500),
    },
  } as const)
  assert.equal(input.roundCanaries.round_1.kind, 'host_minted')
  assert.equal(input.roundCanaries.round_2.kind, 'host_minted')
  const verdict = settleQueryDiffFixture(input)
  assert.equal(verdict.confirmed, false)
  // P2-2D-4a2: a non-2xx false arm is no observable predicate result on the six-arm round.
  assert.equal(verdict.reasonCode, 'false_arm_error')
})

// S7-001 R3-05 clean twin: a slow clean endpoint and a bare model-asserted callback flag are not host-attested
// wire proof. Only the host-minted timing suite (`proof-receipt-9.ts`) can confirm a timing arm.
test('model-supplied timing pairs and bare out-of-band flags never confirm an injection claim', () => {
  const route = '/api/items'
  const steps = [
    step({
      id: 'base',
      arm: 'control',
      method: 'GET',
      route,
      status: 200,
      body: '{"items":["item"]}',
    }),
    step({
      id: 'slow',
      arm: 'probe',
      method: 'GET',
      route,
      status: 200,
      body: '{"items":["item"]}',
    }),
  ]
  const unattested = [
    { family: 'sqli' as const, timing: { controlMs: 300, probeMs: 1000 } },
    { family: 'cmdi' as const, timing: { controlMs: 300, probeMs: 1000 } },
    { family: 'sqli' as const, oobDelivered: true },
    { family: 'xxe' as const, oobDelivered: true },
  ]
  for (const injection of unattested) {
    const verdict = assessInjectionImpact({ impactClass: 'injection', steps, injection })
    assert.equal(verdict.satisfied, false, JSON.stringify(injection))
    assert.equal('timing' in (verdict.evidence ?? {}), false)
    assert.equal('oobDelivered' in (verdict.evidence ?? {}), false)
  }
})

// S7-N03: the status-only ban lifts on body length alone; short acknowledgements stay under the ban.
test('a short 2xx acknowledgement never lifts the status-only ban while a 16-char body does', () => {
  const route = '/api/items'
  const refused = step({
    id: 'refused',
    arm: 'probe',
    method: 'GET',
    route,
    status: 500,
    body: 'error',
  })
  const sibling = (body: string) =>
    step({ id: 'ack', arm: 'probe', method: 'GET', route, status: 200, body })
  for (const body of ['"ok"', '"DONE"', '{}', '[]', '0123456789abcde']) {
    assert.equal(assessStatusOnlyDivergence([refused, sibling(body)]).statusOnly, true, body)
  }
  assert.equal(assessStatusOnlyDivergence([refused, sibling('0123456789abcdef')]).statusOnly, false)
})
