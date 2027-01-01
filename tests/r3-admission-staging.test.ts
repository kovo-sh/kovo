// @kernel @fixes R3-H-1
/**
 * R3-H-1(a) & R3-H-1(b) regression suite:
 *  - R3-H-1(a): a stored non-lab run (`staging_isolated`, `prod_readonly`) refuses every state-changing write,
 *    whatever tag, policy, lease or approval it carries.
 *  - R3-H-1(b): `detectMethodOverride` NEVER truncates at 64 KiB; form, JSON, and multipart
 *    bodies with `_method` after 70 KiB of filler (as well as plain over-cap >64 KiB and
 *    unscannable bodies) are classified structural / override-risk everywhere, escalate to
 *    approval, and NEVER satisfy a durable POST route lease (`checkLease`) under ANY policy.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ApprovalPolicy } from '../src/domain.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import {
  classifyRequestMutation,
  isDurableRouteLeaseEligible,
  RequestAdmissionEngine,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'
import {
  detectMethodOverride, MAX_OVERRIDE_BODY_SCAN_CHARS
} from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

const APP_ORIGIN = requireCanonicalOrigin('https://app.example.test')
const RUN_ID = 'run-r3h1-verify'

function makeScope(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
  return {
    mode: 'staging_isolated',
    targetOrigins: [APP_ORIGIN],
    routeDenylist: ['/billing/charge'],
    runId: RUN_ID,
    ...overrides,
  }
}

function makeGrant(overrides: Partial<AdmissionGrant> = {}): AdmissionGrant {
  return {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    canRead: origin => origin === APP_ORIGIN,
    ...overrides,
  }
}

// ============================================================================
// 1. R3-H-1(a): a stored non-lab run is read-only under every approval policy
// ============================================================================

test('R3-H-1(a): a non-lab run refuses every write under every policy and keeps its reads', () => {
  const engine = new RequestAdmissionEngine({ env: {} })
  const json = { 'content-type': 'application/json' }
  const writes = [
    { method: 'PATCH', headers: json, body: '{"role":"admin"}' },
    { method: 'PUT', headers: json, body: '{"tenant":"kovo-qa-1","role":"admin"}' },
    {
      method: 'POST',
      headers: { ...json, 'x-kovo-tenant-tag': 'kovo-qa-1', 'x-kovo-run-id': RUN_ID },
      body: '{"name":"kovo-qa-1"}',
    },
    { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'role=admin' },
    { method: 'DELETE', headers: {}, body: undefined },
  ]
  for (const mode of ['staging_isolated', 'prod_readonly'] as const) {
    for (const approvalPolicy of ['auto_review', 'strict', 'yolo', undefined] as const) {
      const grant = makeGrant({
        scopePolicy: makeScope({ mode }),
        approvalPolicy,
        approvalLeases: () => assert.fail('no lease can widen a read-only environment'),
        isStateChangeApproved: () => assert.fail('no approval can widen a read-only environment'),
      })
      const at = { origin: APP_ORIGIN, pathAndQuery: '/api/users/42?tenant=kovo-qa-1' }
      for (const { method, headers, body } of writes) {
        const decision = engine.admit({ ...at, method, headers, ...(body ? { body } : {}) }, grant)
        const label = `${mode}/${String(approvalPolicy)}: ${method}`
        assert.equal(decision.outcome, 'deny', label)
        assert.equal(decision.reasonCode, 'readonly_environment', label)
      }
      const read = engine.admit({ ...at, method: 'GET' }, grant)
      assert.equal(read.outcome, 'allow')
      assert.equal(read.reasonCode, 'allowed_read_only')
    }
  }
})

// ============================================================================
// 2. R3-H-1(b): Method override after 70 KiB filler (form, JSON, multipart)
//    and plain over-cap / malformed bodies MUST be structural and fail checkLease
// ============================================================================

test('R3-H-1(b): form & JSON _method=DELETE placed after 70 KiB filler are detected, classified structural, escalate to approval, and fail durable POST leases under ANY policy', () => {
  const filler = 'a'.repeat(70 * 1024)
  assert.ok(filler.length > MAX_OVERRIDE_BODY_SCAN_CHARS)

  const overridePayloads = [
    {
      label: 'form-urlencoded _method=DELETE after 70 KiB filler',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `pad=${filler}&_method=DELETE`,
      expectedCarrier: 'form:_method',
    },
    {
      label: 'JSON _method=DELETE after 70 KiB filler',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pad: filler, _method: 'DELETE', name: 'item' }),
      expectedCarrier: 'json:_method',
    },
    {
      label: 'multipart _method=DELETE after 70 KiB filler',
      headers: { 'content-type': 'multipart/form-data; boundary=kovo70k' },
      body:
        `--kovo70k\r\nContent-Disposition: form-data; name="pad"\r\n\r\n${filler}\r\n` +
        `--kovo70k\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--kovo70k--\r\n`,
      expectedCarrier: 'multipart:_method',
    },
  ]

  const engine = new RequestAdmissionEngine({ env: {} })
  const policies: Array<ApprovalPolicy | undefined> = ['auto_review', 'strict', 'yolo', undefined]

  for (const tc of overridePayloads) {
    // 1. detectMethodOverride must NOT truncate at 64 KiB
    const det = detectMethodOverride({
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: tc.headers,
      body: tc.body,
    })
    assert.equal(det.hasOverride, true, tc.label)
    assert.equal(det.bodyExceedsScanWindow, true, tc.label)
    assert.equal(det.hasOverrideRisk, true, tc.label)
    assert.equal(det.effectiveMethod, 'DELETE', tc.label)
    assert.ok(det.carriers.includes(tc.expectedCarrier), `${tc.label}: got ${det.carriers.join(',')}`)

    // 2. classifyRequestMutation + shared isDurableRouteLeaseEligible helper
    const cls = classifyRequestMutation({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: tc.headers,
      body: tc.body,
    })
    assert.equal(cls.hasMethodOverride, true, tc.label)
    assert.equal(cls.hasOverCapBody, true, tc.label)
    assert.equal(cls.hasOverrideRisk, true, tc.label)
    assert.equal(cls.isStructuralMutation, true, tc.label)
    assert.equal(cls.effectiveMethod, 'DELETE', tc.label)
    assert.equal(isDurableRouteLeaseEligible(cls), false, tc.label)

    // 3. Durable POST route lease under every non-lab mode AND ephemeral_lab MUST fail under ANY policy
    //    (auto_review, strict, yolo, explicit).
    for (const approvalPolicy of policies) {
      for (const mode of ['prod_readonly', 'staging_isolated'] as const) {
        let prodLeaseCalls = 0
        const prodDecision = engine.admit(
          {
            origin: APP_ORIGIN,
            method: 'POST',
            pathAndQuery: '/api/items/42',
            headers: tc.headers,
            body: tc.body,
          },
          makeGrant({
            scopePolicy: makeScope({ mode }),
            approvalPolicy,
            approvalLeases: (o, m, p) => {
              prodLeaseCalls += 1
              return o === APP_ORIGIN && m === 'POST' && p.startsWith('/api/items/')
            },
            isStateChangeApproved: tier3ApprovalRequired,
          }),
        )
        assert.equal(prodDecision.allowed, false, `${tc.label} ${mode} policy=${String(approvalPolicy)}`)
        assert.equal(prodDecision.reasonCode, 'readonly_environment')
        assert.equal(prodLeaseCalls, 0, `${tc.label} ${mode} policy=${String(approvalPolicy)}: lease must not be consumed`)
      }

      let labLeaseCalls = 0
      let labApprovalCalls = 0
      const labDecision = engine.admit(
        {
          origin: APP_ORIGIN,
          method: 'POST',
          pathAndQuery: '/api/items/42',
          headers: tc.headers,
          body: tc.body,
        },
        makeGrant({
          scopePolicy: makeScope({ mode: 'ephemeral_lab' }),
          approvalPolicy,
          approvalLeases: () => {
            labLeaseCalls += 1
            return true
          },
          isStateChangeApproved: (o, m, p, c) => {
            labApprovalCalls += 1
            return tier3ApprovalRequired(o, m, p, c)
          },
        }),
      )
      assert.equal(labDecision.outcome, 'require_approval', `${tc.label} ephemeral_lab policy=${String(approvalPolicy)}`)
      assert.equal(labLeaseCalls, 0, `${tc.label} ephemeral_lab policy=${String(approvalPolicy)}: lease must not authorize`)
      assert.equal(labApprovalCalls, 1)
    }

    // 4. `authorizeStateChange` agrees with admission, whatever a durable lease would say.
    const authVerdict = authorizeStateChange({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      context: {
        headers: tc.headers,
        body: tc.body,
        hasMethodOverride: cls.hasMethodOverride,
      },
      leaseAuthorizes: () => true,
    })
    assert.equal(authVerdict.approved, false, `${tc.label}: a durable lease must not authorize`)
  }
})

test('R3-H-1(b): plain over-cap (>64 KiB), malformed JSON, and >4 MiB unscannable bodies fail closed as structural & reject durable leases', () => {
  const engine = new RequestAdmissionEngine({ env: {} })
  const plainOverCapJson = JSON.stringify({ pad: 'b'.repeat(70 * 1024), name: 'item' })
  const malformedJson = '{"pad":"unterminated'
  const overHardCapBody = 'x'.repeat(4 * 1024 * 1024 + 128)

  // 1. Plain >64 KiB JSON (no _method): structural + over-cap + fails durable POST lease + escalates
  const overCapCls = classifyRequestMutation({
    origin: APP_ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items/42',
    headers: { 'content-type': 'application/json' },
    body: plainOverCapJson,
  })
  assert.equal(overCapCls.hasMethodOverride, false)
  assert.equal(overCapCls.hasOverCapBody, true)
  assert.equal(overCapCls.hasOverrideRisk, true)
  assert.equal(overCapCls.isStructuralMutation, true)
  assert.equal(isDurableRouteLeaseEligible(overCapCls), false)

  let overCapLeaseCalls = 0
  const overCapProd = engine.admit(
    {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'content-type': 'application/json' },
      body: plainOverCapJson,
    },
    makeGrant({
      scopePolicy: makeScope({ mode: 'prod_readonly' }),
      approvalPolicy: 'auto_review',
      approvalLeases: () => {
        overCapLeaseCalls += 1
        return true
      },
    }),
  )
  assert.equal(overCapProd.allowed, false)
  assert.equal(overCapProd.reasonCode, 'readonly_environment')
  assert.equal(overCapLeaseCalls, 0)

  const overCapExplicitStaging = engine.admit(
    {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'content-type': 'application/json' },
      body: plainOverCapJson,
    },
    makeGrant({
      scopePolicy: makeScope({ mode: 'staging_isolated' }),
      approvalPolicy: undefined,
      isStateChangeApproved: tier3ApprovalRequired,
    }),
  )
  assert.equal(overCapExplicitStaging.reasonCode, 'readonly_environment')

  // 2. Malformed JSON (unscannable): structural + overrideScanIncomplete + fails durable POST lease
  const malformedCls = classifyRequestMutation({
    origin: APP_ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items/42',
    headers: { 'content-type': 'application/json' },
    body: malformedJson,
  })
  assert.equal(malformedCls.overrideScanIncomplete, true)
  assert.equal(malformedCls.hasOverrideRisk, true)
  assert.equal(malformedCls.isStructuralMutation, true)
  assert.equal(isDurableRouteLeaseEligible(malformedCls), false)

  // 3. Body exceeding 4 MiB full-scan ceiling: fails closed with explicit scan-cap carrier
  const hugeDet = detectMethodOverride({
    method: 'POST',
    pathAndQuery: '/api/items/42',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: overHardCapBody,
  })
  assert.equal(hugeDet.hasOverride, true)
  assert.equal(hugeDet.bodyExceedsScanWindow, true)
  assert.equal(hugeDet.scanIncomplete, true)
  assert.equal(hugeDet.hasOverrideRisk, true)
  assert.ok(hugeDet.carriers.includes('body:exceeds_scan_cap'))
})
