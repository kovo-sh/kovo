// @kernel @fixes R3-H-1
/**
 * R3-H-1(b) regression suite:
 *  - R3-H-1(b): `detectMethodOverride` NEVER truncates at 64 KiB; form, JSON, and multipart
 *    bodies with `_method` after 70 KiB of filler (as well as plain over-cap >64 KiB and
 *    unscannable bodies) are classified structural / override-risk everywhere, escalate to
 *    approval, and NEVER satisfy a durable POST route lease (`checkLease`).
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import {
  classifyRequestMutation,
  RequestAdmissionEngine,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'
import {
  detectMethodOverride, MAX_OVERRIDE_BODY_SCAN_CHARS
} from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { isRouteLeaseEligible } from './helpers/route-lease-eligible.ts'

const APP_ORIGIN = requireCanonicalOrigin('https://app.example.test')
const RUN_ID = 'run-r3h1-verify'

function makeScope(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
  return {
    mode: 'ephemeral_lab',
    targetOrigins: [APP_ORIGIN],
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
// 2. R3-H-1(b): Method override after 70 KiB filler (form, JSON, multipart)
//    and plain over-cap / malformed bodies MUST be structural and fail checkLease
// ============================================================================

test('R3-H-1(b): form & JSON _method=DELETE placed after 70 KiB filler are detected, classified structural, escalate to approval, and fail durable POST leases', () => {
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

    // 2. classifyRequestMutation + the shared eligibility rule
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
    assert.equal(isRouteLeaseEligible(cls), false, tc.label)

    // 3. Admission never lets the write through by itself: it asks for approval.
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
        isStateChangeApproved: (o, m, p, c) => {
          labApprovalCalls += 1
          return tier3ApprovalRequired(o, m, p, c)
        },
      }),
    )
    assert.equal(labDecision.outcome, 'require_approval', tc.label)
    assert.equal(labApprovalCalls, 1)

    // 4. `authorizeStateChange` agrees with admission.
    const authVerdict = authorizeStateChange({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      context: {
        headers: tc.headers,
        body: tc.body,
        hasMethodOverride: cls.hasMethodOverride,
      },
    })
    assert.equal(authVerdict.approved, false, `${tc.label}: must not authorize`)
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
  assert.equal(isRouteLeaseEligible(overCapCls), false)

  const overCapWrite = engine.admit(
    {
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/42',
      headers: { 'content-type': 'application/json' },
      body: plainOverCapJson,
    },
    makeGrant({ scopePolicy: makeScope(), isStateChangeApproved: tier3ApprovalRequired }),
  )
  assert.equal(overCapWrite.outcome, 'require_approval')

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
  assert.equal(isRouteLeaseEligible(malformedCls), false)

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
