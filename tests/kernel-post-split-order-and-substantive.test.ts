// @kernel @fixes FIX-POST-SPLIT-QA-MONOLITH-CALLERS
/**
 * FIX-POST-SPLIT-QA-MONOLITH-CALLERS: two kernel bug classes that waited on the monolith splits.
 *
 * 1. `assessAuthorizationImpact` (`oracle-invariants-8.ts`, QA-14E6205D7) read causal order from array position
 *    (`steps.indexOf(control) < steps.indexOf(probe)`), so a denied control the host recorded CONCURRENT with the
 *    probe (an equal sealed rank, or a span straddling the probe's) still counted as "denied before the probe ran"
 *    just because the worker cited it first. It now orders through `stepHostOrder` (`'concurrent'` vetoes).
 * 2. `hasSubstantivePayload` (`family-2.ts`, QA-03AAD72E4 #5, third recurrence after BH62 / C60-HY-1) fell back to
 *    `artifactDigest || capabilityHandle`, so a bodiless record carrying only a digest or a handle was "substantive".
 *    A digest or handle names an artifact; it is never one. The fallback is gone (fail closed).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { HOST_DISCLOSURE_SECRET_PATTERNS } from '../src/server/evidence-provenance.ts'
import { hasSubstantivePayload, type HostSignedRecord } from '../src/server/v8-oracle-families.ts'

const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const PEER = member('member_p')
const ACTOR = member('member_a')
const ROUTE = '/api/docs/1001'
const RECORD = { id: 1001, ownerId: 'member_p', title: 'Quarterly plan draft' }

type Order = Pick<ImpactStep, 'seq' | 'startedAt' | 'endedAt'>
const step = (id: string, arm: 'control' | 'probe', order: Order): ImpactStep => {
  const denied = arm === 'control'
  const json = denied ? { error: 'forbidden' } : RECORD
  return {
    id,
    arm,
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: denied ? 403 : 200,
    actor: denied ? PEER : ACTOR,
    json,
    body: JSON.stringify(json),
    ...order,
  }
}
const boundaryDenied = (control: Order, probe: Order, probeFirst = false): boolean => {
  const [c, p] = [step('ctl', 'control', control), step('prb', 'probe', probe)]
  const steps = probeFirst ? [p, c] : [c, p]
  return assessAuthorizationImpact({ impactClass: 'authorization', steps }).evidence
    .boundaryControlDenied
}

describe('assessAuthorizationImpact: a boundary denial orders by host order, never array index', () => {
  test('an equal sealed host-order rank is concurrent: the control cited first never precedes the probe', () => {
    assert.equal(boundaryDenied({ seq: 4 }, { seq: 4 }), false)
  })

  test('a control span straddling the probe span is concurrent, whatever the ranks and citation order say', () => {
    // Distinct ranks, but the control was still in flight when the probe was sent.
    assert.equal(
      boundaryDenied(
        { seq: 1, startedAt: 100, endedAt: 300 },
        { seq: 2, startedAt: 200, endedAt: 400 },
      ),
      false,
    )
    // A touching boundary (control done === probe sent) is no order either.
    assert.equal(
      boundaryDenied(
        { seq: 1, startedAt: 100, endedAt: 200 },
        { seq: 2, startedAt: 200, endedAt: 400 },
      ),
      false,
    )
  })

  test('a control ranked after the probe never counts, even when the worker cites it first', () => {
    assert.equal(boundaryDenied({ seq: 2 }, { seq: 1 }), false)
  })

  test('clean twin: a control strictly earlier in host order still denies before the probe', () => {
    assert.equal(boundaryDenied({ seq: 1 }, { seq: 2 }), true)
    assert.equal(
      boundaryDenied(
        { seq: 1, startedAt: 100, endedAt: 150 },
        { seq: 2, startedAt: 200, endedAt: 400 },
      ),
      true,
    )
    // Host order, not citation order: the probe cited first but ranked later still orders after the control.
    assert.equal(boundaryDenied({ seq: 1 }, { seq: 2 }, true), true)
  })

  test('clean twin: a wholly untimed legacy transcript keeps transcript order', () => {
    assert.equal(boundaryDenied({}, {}), true)
    assert.equal(boundaryDenied({}, {}, true), false)
  })

  test('R3-05: a concurrent or post-probe higher-role read denial does not set roleDifferential', () => {
    const admin: ActorIdentity = {
      handle: 'admin_a',
      role: 'admin',
      tenant: 't1',
      auth: 'bearer',
      sameSite: null,
    }
    const orgRecord = {
      id: '1001',
      tenantId: 't1',
      title: 'Quarterly plan draft',
      budgetCents: 500,
    }
    const runRole = (controlOrder: Order, probeOrder: Order) => {
      const ctl: ImpactStep = {
        ...step('ctl', 'control', controlOrder),
        actor: admin,
      }
      const prb: ImpactStep = {
        ...step('prb', 'probe', probeOrder),
        json: orgRecord,
        body: JSON.stringify(orgRecord),
      }
      return assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [ctl, prb],
        allTranscriptSteps: [ctl, prb],
      })
    }
    const concurrent = runRole(
      { seq: 2, startedAt: 200, endedAt: 400 },
      { seq: 2, startedAt: 300, endedAt: 350 },
    )
    assert.equal(concurrent.evidence.roleDifferential, false)
    assert.equal(concurrent.satisfied, false)

    const straddling = runRole(
      { seq: 1, startedAt: 100, endedAt: 300 },
      { seq: 2, startedAt: 200, endedAt: 400 },
    )
    assert.equal(straddling.evidence.roleDifferential, false)
    assert.equal(straddling.satisfied, false)

    const reversed = runRole(
      { seq: 3, startedAt: 300, endedAt: 350 },
      { seq: 2, startedAt: 200, endedAt: 250 },
    )
    assert.equal(reversed.evidence.roleDifferential, false)
    assert.equal(reversed.satisfied, false)

    const cleanTwin = runRole(
      { seq: 1, startedAt: 100, endedAt: 150 },
      { seq: 2, startedAt: 200, endedAt: 250 },
    )
    assert.equal(cleanTwin.evidence.roleDifferential, true)
    assert.equal(cleanTwin.satisfied, true)
  })

  test('R3-05: a concurrent, straddling, or post-probe unauthenticated denial does not satisfy disclosure control precedence', () => {
    const anon: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const configRoute = '/api/v1/config'
    const secretPayload = { service: 'billing', publishableKey: 'pk_test_0123456789abcdef' }
    const runDisclosure = (controlOrder: Order, probeOrder: Order) => {
      const ctl: ImpactStep = {
        ...step('ctl', 'control', controlOrder),
        route: configRoute,
        pathAndQuery: configRoute,
        status: 401,
        actor: anon,
        json: { error: 'unauthorized' },
        body: '{"error":"unauthorized"}',
      }
      const prb: ImpactStep = {
        ...step('prb', 'probe', probeOrder),
        route: configRoute,
        pathAndQuery: configRoute,
        json: secretPayload,
        body: JSON.stringify(secretPayload),
      }
      return assessAuthorizationImpact({
        impactClass: 'disclosure',
        steps: [ctl, prb],
        allTranscriptSteps: [ctl, prb],
        credentialPatterns: HOST_DISCLOSURE_SECRET_PATTERNS,
      })
    }
    assert.equal(
      runDisclosure(
        { seq: 2, startedAt: 200, endedAt: 400 },
        { seq: 2, startedAt: 300, endedAt: 350 },
      ).satisfied,
      false,
    )
    assert.equal(
      runDisclosure(
        { seq: 1, startedAt: 100, endedAt: 300 },
        { seq: 2, startedAt: 200, endedAt: 400 },
      ).satisfied,
      false,
    )
    assert.equal(
      runDisclosure(
        { seq: 3, startedAt: 300, endedAt: 350 },
        { seq: 2, startedAt: 200, endedAt: 250 },
      ).satisfied,
      false,
    )
    assert.equal(
      runDisclosure(
        { seq: 1, startedAt: 100, endedAt: 150 },
        { seq: 2, startedAt: 200, endedAt: 250 },
      ).satisfied,
      true,
    )
  })

  test('R3-05: same-tenant protected-field write requires a strictly preceding differential in host order', () => {
    const projectRoute = '/api/v1/projects/proj-1001'
    const beforeRec = { id: 'proj-1001', tenantId: 't1', plan: 'starter' }
    const afterRec = { id: 'proj-1001', tenantId: 't1', plan: 'enterprise' }
    const runWrite = (controlOrder: Order, probeOrder: Order) => {
      const b: ImpactStep = {
        id: 'b',
        arm: 'control',
        method: 'GET',
        route: projectRoute,
        pathAndQuery: projectRoute,
        status: 200,
        actor: ACTOR,
        json: beforeRec,
        body: JSON.stringify(beforeRec),
        seq: 1,
        startedAt: 100,
        endedAt: 150,
      }
      const ctl: ImpactStep = {
        id: 'ctl',
        arm: 'control',
        method: 'PATCH',
        route: projectRoute,
        pathAndQuery: projectRoute,
        status: 403,
        actor: PEER,
        requestJson: { plan: 'enterprise' },
        requestBody: '{"plan":"enterprise"}',
        json: { error: 'forbidden' },
        body: '{"error":"forbidden"}',
        ...controlOrder,
      }
      const prb: ImpactStep = {
        id: 'prb',
        arm: 'probe',
        method: 'PATCH',
        route: projectRoute,
        pathAndQuery: projectRoute,
        status: 200,
        actor: ACTOR,
        requestJson: { plan: 'enterprise' },
        requestBody: '{"plan":"enterprise"}',
        json: afterRec,
        body: JSON.stringify(afterRec),
        ...probeOrder,
      }
      const a: ImpactStep = {
        id: 'a',
        arm: 'control',
        method: 'GET',
        route: projectRoute,
        pathAndQuery: projectRoute,
        status: 200,
        actor: ACTOR,
        json: afterRec,
        body: JSON.stringify(afterRec),
        seq: 5,
        startedAt: 450,
        endedAt: 500,
      }
      return assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [b, ctl, prb, a],
        allTranscriptSteps: [b, ctl, prb, a],
      })
    }

    const concurrent = runWrite(
      { seq: 2, startedAt: 180, endedAt: 320 },
      { seq: 2, startedAt: 200, endedAt: 300 },
    )
    assert.equal(concurrent.evidence.boundaryControlDenied, false)
    assert.equal(concurrent.satisfied, false)

    const straddling = runWrite(
      { seq: 2, startedAt: 180, endedAt: 260 },
      { seq: 3, startedAt: 220, endedAt: 300 },
    )
    assert.equal(straddling.evidence.boundaryControlDenied, false)
    assert.equal(straddling.satisfied, false)

    const touching = runWrite(
      { seq: 2, startedAt: 180, endedAt: 220 },
      { seq: 3, startedAt: 220, endedAt: 300 },
    )
    assert.equal(touching.evidence.boundaryControlDenied, false)
    assert.equal(touching.satisfied, false)

    const reversed = runWrite(
      { seq: 4, startedAt: 350, endedAt: 400 },
      { seq: 3, startedAt: 220, endedAt: 300 },
    )
    assert.equal(reversed.evidence.boundaryControlDenied, false)
    assert.equal(reversed.satisfied, false)

    const cleanTwin = runWrite(
      { seq: 2, startedAt: 160, endedAt: 190 },
      { seq: 3, startedAt: 220, endedAt: 300 },
    )
    assert.equal(cleanTwin.evidence.boundaryControlDenied, true)
    assert.equal(cleanTwin.satisfied, true)
  })
})

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord>): HostSignedRecord => ({
  id: 'sec',
  hostSignature: 'hmac-sha256:sec:deadbeefcafebabe',
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/v1/reports/q3',
  surface: 'http',
  actorId: 'member_a',
  ...o,
})

describe('hasSubstantivePayload: a digest or capability handle is never a payload', () => {
  test('a bare artifactDigest with no response payload is not substantive', () => {
    assert.equal(
      hasSubstantivePayload(rec({ artifactDigest: 'sha256:report-stream-payload' })),
      false,
    )
  })

  test('a bare capabilityHandle with no response payload is not substantive', () => {
    assert.equal(hasSubstantivePayload(rec({ capabilityHandle: 'cap:pat_01' })), false)
  })

  test('digest + handle beside an empty, null or whitespace body are not substantive', () => {
    const both = { artifactDigest: 'sha256:x', capabilityHandle: 'cap:pat_01' }
    assert.equal(hasSubstantivePayload(rec(both)), false)
    assert.equal(hasSubstantivePayload(rec({ ...both, body: '' })), false)
    assert.equal(hasSubstantivePayload(rec({ ...both, body: '   ' })), false)
    assert.equal(hasSubstantivePayload(rec({ ...both, json: null })), false)
    assert.equal(hasSubstantivePayload(rec({ ...both, json: {} })), false)
  })

  test('a digest beside a denial envelope or an ack-only body is not substantive', () => {
    const d = { artifactDigest: 'sha256:x' }
    assert.equal(hasSubstantivePayload(rec({ ...d, json: { error: 'forbidden' } })), false)
    assert.equal(hasSubstantivePayload(rec({ ...d, body: '{"ok":true}' })), false)
  })

  test('clean twin: a real JSON record or non-stub body is substantive, with or without a digest', () => {
    const page = { records: [{ id: 'r1', title: 'Quarterly plan draft' }] }
    assert.equal(hasSubstantivePayload(rec({ json: page })), true)
    assert.equal(hasSubstantivePayload(rec({ json: page, artifactDigest: 'sha256:x' })), true)
    assert.equal(hasSubstantivePayload(rec({ body: 'id,title\nr1,Quarterly plan draft\n' })), true)
  })
})
