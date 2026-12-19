/**
 * Tier-2 oracle soundness regressions (C-6, C-7, H-16, H-17).
 *
 * Authorized local differential fixtures only. These tests pin host-verified evidence requirements;
 * they never treat model-declared labels, reflected input, transport noise, or a lost control as a
 * confirmed vulnerability or a verified fix.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  assessBoundary,
  assessBusinessLogicImpact,
  assessInjectionImpact,
  assessStatusOnlyDivergence,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  assessBooleanDifferential,
  type BooleanDifferentialRound,
} from '../src/server/proof-kernel/boolean-differential.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const owner: ActorIdentity = { handle: 'owner', role: 'owner', tenant: 'acme', auth: 'cookie', sameSite: 'Lax' }
const admin: ActorIdentity = { handle: 'admin', role: 'admin', tenant: 'acme', auth: 'cookie', sameSite: 'Lax' }
const viewer: ActorIdentity = { handle: 'viewer', role: 'viewer', tenant: 'acme', auth: 'cookie', sameSite: 'Lax' }
const foreignOwner: ActorIdentity = { handle: 'foreign-owner', role: 'owner', tenant: 'globex', auth: 'cookie', sameSite: 'Lax' }

function step(overrides: Partial<ImpactStep> = {}): ImpactStep {
  return {
    id: overrides.id ?? 'step',
    arm: overrides.arm ?? 'probe',
    method: overrides.method ?? 'POST',
    route: overrides.route ?? '/api/orders/1',
    status: overrides.status ?? 200,
    actor: overrides.actor ?? viewer,
    ...overrides,
  }
}

test('C-6: declared role/tenant labels alone never confirm business-logic impact', () => {
  const labelsOnly = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    requiredRole: 'admin',
    resourceTenant: 'globex',
    steps: [step({ requestJson: { status: 'paid' }, json: { ok: true } })],
  })
  assert.equal(labelsOnly.satisfied, false, labelsOnly.reason)
  assert.equal(labelsOnly.evidence.boundary, false)

  const entitledSelfService = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    requiredRole: 'admin',
    resourceTenant: 'globex',
    steps: [
      step({ id: 'before', arm: 'control', method: 'GET', actor: owner, json: { id: 1, status: 'draft' } }),
      step({ id: 'write', actor: owner, method: 'PATCH', requestJson: { status: 'paid' }, json: { ok: true } }),
      step({ id: 'after', arm: 'control', method: 'GET', actor: owner, json: { id: 1, status: 'paid' } }),
    ],
  })
  assert.equal(entitledSelfService.satisfied, false, entitledSelfService.reason)
  assert.equal(entitledSelfService.evidence.boundary, false)
})

test('C-6: host-recorded denial or entitled cross-tenant read supplies the boundary', () => {
  // The boundary alone is not impact: both arms also carry a host-recorded before/after GET
  // readback proving the probe's own sent value persisted (a mutation echo is not a state delta).
  const denied = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps: [
      // QA-7D9F4030B (n8): the admin minted order 1, so its refusal is a boundary on a foreign object.
      step({ id: 'mint', arm: 'setup', route: '/api/orders', status: 201, actor: admin, json: { id: 1, status: 'draft' } }),
      step({ id: 'before', arm: 'control', method: 'GET', actor: viewer, json: { id: 1, status: 'draft' } }),
      step({ id: 'deny', arm: 'control', actor: admin, status: 403, requestJson: { status: 'paid' } }),
      step({ id: 'write', requestJson: { status: 'paid' }, json: { ok: true } }),
      step({ id: 'after', arm: 'control', method: 'GET', actor: viewer, json: { id: 1, status: 'paid' } }),
    ],
  })
  assert.equal(denied.satisfied, true, denied.reason)
  assert.equal(denied.evidence.boundary, true)
  assert.equal(denied.evidence.persisted, true)

  const entitledRead = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    resourceTenant: 'globex',
    steps: [
      step({ id: 'entitled', arm: 'control', method: 'GET', actor: foreignOwner, json: { id: 1, status: 'draft' } }),
      step({ id: 'write', requestJson: { status: 'paid' }, json: { ok: true } }),
      step({ id: 'victim-after', arm: 'control', method: 'GET', actor: foreignOwner, json: { id: 1, status: 'paid' } }),
    ],
  })
  assert.equal(entitledRead.satisfied, true, entitledRead.reason)
  assert.equal(entitledRead.evidence.boundary, true)
  assert.equal(entitledRead.evidence.persisted, true)
})

test('C-6: numeric persistence requires independent invariant evidence', () => {
  const persisted = assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps: [
      step({ id: 'before', arm: 'control', method: 'GET', actor: owner, json: { id: 1, balance: 100 } }),
      step({ id: 'write', actor: owner, method: 'PATCH', requestJson: { balance: 999 }, json: { ok: true } }),
      step({ id: 'after', arm: 'control', method: 'GET', actor: owner, json: { id: 1, balance: 999 } }),
    ],
  })
  assert.equal(persisted.satisfied, false, persisted.reason)
  assert.ok(persisted.evidence.protectedFields.includes('balance'))
})

function booleanRounds(controlValue: string, probeValue: string, baselineValue?: string): BooleanDifferentialRound[] {
  return [0, 1].map(() => ({
    ...(baselineValue === undefined ? {} : {
      baseline: {
        status: 200,
        method: 'POST',
        pathAndQuery: '/api/search',
        requestJson: { q: baselineValue },
        json: { count: 2, results: [{ id: 1 }, { id: 2 }] },
      },
    }),
    control: {
      status: 200,
      method: 'POST',
      pathAndQuery: '/api/search',
      requestJson: { q: controlValue },
      json: { count: 2, results: [{ id: 1 }, { id: 2 }] },
    },
    probe: {
      status: 200,
      method: 'POST',
      pathAndQuery: '/api/search',
      requestJson: { q: probeValue },
      json: { count: 0, results: [] },
    },
  }))
}

test('C-7: opposite literal predicates with a stable structural delta confirm', () => {
  // Full baseline / true-variant / false-variant triangle per round: the predicates are bound to
  // the benign baseline value, the true arm matches the baseline structure, the false arm diverges.
  const assessment = assessBooleanDifferential({ rounds: booleanRounds('42 AND 7919=7919', '42 AND 7919=7920', '42'), param: 'q' })
  assert.equal(assessment.satisfied, true, assessment.reason)
  assert.equal(assessment.evidence.predicateContrast, true)
  assert.equal(assessment.evidence.controlStable, true)
  assert.equal(assessment.evidence.probeStable, true)
  assert.equal(assessment.evidence.hasBaseline, true)
  assert.equal(assessment.evidence.trueMatchesBaseline, true)
})

test('C-7: arbitrary two-value and same-truth differences do not confirm', () => {
  const arbitrary = assessBooleanDifferential({ rounds: booleanRounds('red', 'blue'), param: 'q' })
  assert.equal(arbitrary.satisfied, false, arbitrary.reason)
  assert.equal(arbitrary.evidence.predicateContrast, false)
  assert.match(arbitrary.reason, /baseline \/ true-variant \/ false-variant triangle/i)

  const sameTruth = assessBooleanDifferential({ rounds: booleanRounds('1=1', '2=2'), param: 'q' })
  assert.equal(sameTruth.satisfied, false, sameTruth.reason)
  assert.equal(sameTruth.evidence.predicateContrast, false)
  assert.match(sameTruth.reason, /baseline \/ true-variant \/ false-variant triangle/i)

  // Even with a full triangle (benign baseline present), arbitrary values and same-truth
  // predicates are not an opposite predicate contrast.
  const arbitraryTriangle = assessBooleanDifferential({ rounds: booleanRounds('red', 'blue', 'green'), param: 'q' })
  assert.equal(arbitraryTriangle.satisfied, false, arbitraryTriangle.reason)
  assert.equal(arbitraryTriangle.evidence.predicateContrast, false)
  assert.match(arbitraryTriangle.reason, /opposite, explicit non-empty-base boolean predicate/i)

  const sameTruthTriangle = assessBooleanDifferential({ rounds: booleanRounds('42 AND 1=1', '42 AND 2=2', '42'), param: 'q' })
  assert.equal(sameTruthTriangle.satisfied, false, sameTruthTriangle.reason)
  assert.equal(sameTruthTriangle.evidence.predicateContrast, false)
  assert.match(sameTruthTriangle.reason, /opposite, explicit non-empty-base boolean predicate/i)
})

test('C-7: the third status arm must be the false predicate counterpart', () => {
  const benign = step({ id: 'benign', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=item' })
  const tautology = step({ id: 'true', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=1%3D1' })
  const contradiction = step({ id: 'false', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=1%3D2', status: 403 })
  // Standalone empty-base predicates are not bound to the benign baseline value and never confirm.
  const unbound = assessInjectionImpact({
    impactClass: 'injection',
    steps: [benign, tautology, contradiction],
    injection: { family: 'sqli', statusBoolean: { benign, tautology, contradiction } },
  })
  assert.equal(unbound.satisfied, false, unbound.reason)

  // Paired status-boolean contrast: benign 2xx baseline + 2xx tautology + 403 contradiction, with
  // both predicate arms bound to the baseline value on the same canonical skeleton and length.
  const boundTautology = step({ id: 'true', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=item%20AND%201%3D1' })
  const boundContradiction = step({ id: 'false', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=item%20AND%201%3D2', status: 403 })
  const positive = assessInjectionImpact({
    impactClass: 'injection',
    steps: [benign, boundTautology, boundContradiction],
    injection: { family: 'sqli', statusBoolean: { benign, tautology: boundTautology, contradiction: boundContradiction } },
  })
  assert.equal(positive.satisfied, true, positive.reason)
  assert.equal(positive.evidence?.statusBoolean, true)

  const boundAnotherTrue = step({ id: 'another-true', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=item%20AND%202%3D2', status: 403 })
  const boundNegative = assessInjectionImpact({
    impactClass: 'injection',
    steps: [benign, boundTautology, boundAnotherTrue],
    injection: { family: 'sqli', statusBoolean: { benign, tautology: boundTautology, contradiction: boundAnotherTrue } },
  })
  assert.equal(boundNegative.satisfied, false, boundNegative.reason)

  const anotherTrue = step({ id: 'another-true', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?sku=2%3D2', status: 403 })
  const negative = assessInjectionImpact({
    impactClass: 'injection',
    steps: [benign, tautology, anotherTrue],
    injection: { family: 'sqli', statusBoolean: { benign, tautology, contradiction: anotherTrue } },
  })
  assert.equal(negative.satisfied, false, negative.reason)
})

test('H-16: echoes and parser errors cannot establish injection', () => {
  const control = step({ id: 'control', arm: 'control', method: 'GET', route: '/api/search', status: 200, json: { results: [] } })
  const echoed = step({
    id: 'echoed',
    method: 'GET',
    route: '/api/search',
    pathAndQuery: '/api/search?q=SQLITE_ERROR',
    status: 400,
    body: '{"error":"invalid input: SQLITE_ERROR"}',
    json: { error: 'invalid input: SQLITE_ERROR' },
  })
  const assessment = assessInjectionImpact({ impactClass: 'injection', steps: [control, echoed], injection: { family: 'sqli' } })
  assert.equal(assessment.satisfied, false, assessment.reason)
  assert.equal(assessStatusOnlyDivergence([control, echoed]).statusOnly, true)

  const echoedJson = step({
    id: 'echoed-json',
    method: 'POST',
    route: '/api/search',
    status: 400,
    requestJson: { q: 'PostgreSQL' },
    body: '{"error":"invalid input: PostgreSQL"}',
    json: { error: 'invalid input: PostgreSQL' },
  })
  const jsonEcho = assessInjectionImpact({ impactClass: 'injection', steps: [control, echoedJson], injection: { family: 'sqli' } })
  assert.equal(jsonEcho.satisfied, false, jsonEcho.reason)

  const genuine = step({
    id: 'genuine',
    method: 'GET',
    route: '/api/search',
    pathAndQuery: '/api/search?q=benign',
    status: 500,
    body: 'SQLITE_ERROR: near "x": syntax error',
  })
  const result = assessInjectionImpact({ impactClass: 'injection', steps: [control, genuine], injection: { family: 'sqli' } })
  assert.equal(result.satisfied, false, result.reason)
})

test('H-17: per-request query/body/header noise is not an access differential', () => {
  const noise = assessBoundary({
    impactClass: 'authorization',
    boundaryClass: 'access',
    expectControlDenied: false,
    steps: [
      step({
        id: 'control', arm: 'control', method: 'GET', route: '/api/items',
        pathAndQuery: '/api/items?id=1&nonce=first', requestHeaders: { 'X-Request-ID': 'first' },
        requestJson: { id: 1, requestId: 'first' }, json: { id: 1 },
      }),
      step({
        id: 'probe', method: 'GET', route: '/api/items',
        pathAndQuery: '/api/items?nonce=second&id=1', requestHeaders: { 'X-Request-ID': 'second' },
        requestJson: { requestId: 'second', id: 1 }, json: { id: 1 },
      }),
    ],
  })
  assert.equal(noise.satisfied, false, noise.reason)
  assert.equal(noise.evidence.requestDifferential, false)
})

test('H-17: meaningful actor and precondition differentials still confirm', () => {
  const actorDifferential = assessBoundary({
    impactClass: 'bfla',
    boundaryClass: 'access',
    requiredRole: 'admin',
    expectControlDenied: false,
    steps: [
      step({ id: 'control', arm: 'control', method: 'GET', actor: admin, route: '/api/admin/activity', json: { rows: [] } }),
      step({ id: 'probe', method: 'GET', actor: viewer, route: '/api/admin/activity', json: { rows: [] } }),
    ],
  })
  assert.equal(actorDifferential.satisfied, true, actorDifferential.reason)
  assert.equal(actorDifferential.arm, 'actor_differential')

  const preconditionDifferential = assessBoundary({
    impactClass: 'authorization',
    boundaryClass: 'access',
    expectControlDenied: false,
    steps: [
      step({ id: 'control', arm: 'control', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?scope=own', json: { id: 1 } }),
      step({ id: 'probe', method: 'GET', route: '/api/items', pathAndQuery: '/api/items?scope=other', json: { id: 2 } }),
    ],
  })
  assert.equal(preconditionDifferential.satisfied, true, preconditionDifferential.reason)
  assert.equal(preconditionDifferential.evidence.requestDifferential, true)
})

test('H-17: an owner persona cannot be the denied control for role escalation', () => {
  const assessment = assessBoundary({
    impactClass: 'bfla',
    boundaryClass: 'access',
    requiredRole: 'admin',
    expectControlDenied: true,
    steps: [
      step({ id: 'owner-deny', arm: 'control', method: 'GET', actor: owner, route: '/api/admin/activity', status: 403 }),
      step({ id: 'admin-probe', method: 'GET', actor: admin, route: '/api/admin/activity', json: { rows: [] } }),
    ],
  })
  assert.equal(assessment.satisfied, false, assessment.reason)
  assert.equal(assessment.controlDenied, false)
})

test('H-17: owner denial remains valid evidence for a cross-tenant object boundary', () => {
  const assessment = assessBoundary({
    impactClass: 'authorization',
    boundaryClass: 'access',
    requiredRole: 'owner',
    resourceTenant: 'globex',
    expectControlDenied: true,
    steps: [
      step({ id: 'entitled', arm: 'control', method: 'GET', actor: foreignOwner, route: '/api/items/1', json: { id: 1 } }),
      step({ id: 'owner-deny', arm: 'control', method: 'GET', actor: foreignOwner, route: '/api/items/1', status: 404 }),
      step({ id: 'probe', method: 'GET', actor: viewer, route: '/api/items/1', json: { id: 1 } }),
    ],
  })
  assert.equal(assessment.satisfied, true, assessment.reason)
  assert.equal(assessment.arm, 'control_denied')
})
