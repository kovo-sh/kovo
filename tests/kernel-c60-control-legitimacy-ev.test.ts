/**
 * C60-1FILE-CONTROL-LEGITIMACY: `control-legitimacy.ts` reads every request body through a sealed `EvidenceView`
 * (raw wire text first) and shapes query / body values as ordered pairs (a repeated key keeps every value).
 *
 * - Held QA P1 (cycle 9499a8723 #17, `checkPriorIssuedLoginToken`): a probe replaying a token a prior 2xx login issued
 *   escaped the reject when the token rode as the first of two repeated query keys, after a `;`-joined pair, or in a
 *   form-encoded body. Each now rejects; the clean twin (a token no exchange issued) still passes.
 * - Repeated JSON key: the folded `requestJson` record hid the reading a first-wins server acted on. A control or probe
 *   body with no single lossless reading rejects (`unreadable_request_body`).
 * - Fail closed: an unsealable arm (no response status) is never read as bodyless.
 * - Preserved: a record-only fixture (no raw text) still decodes, so the contract-parity body check still rejects.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/api/files/report'
const ISSUED = 'tok-issued-7f3a9c2e51d84b60'
const UNISSUED = 'tok-unissued-0b6d4e1f9a27c385'
const PRIOR_ISSUED = /credential issued by a prior 2xx login/

const ex = (
  id: string,
  status: number | null,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  method: 'GET',
  route: ROUTE,
  pathAndQuery: ROUTE,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  status,
  requestHeaders: { accept: 'application/json' },
  body: status === 200 ? '{"file":{"name":"report.pdf","size":2048}}' : '{"error":"unauthorized"}',
  ...more,
})
const login = ex('login', 200, {
  method: 'POST',
  route: '/api/login',
  pathAndQuery: '/api/login',
  requestHeaders: { 'content-type': 'application/json' },
  requestJson: { username: 'alice' },
  body: `{"token":"${ISSUED}"}`,
})
const control = ex('ctl', 401)
const run = (probe: ControlLegitimacyExchange, ctl = control) =>
  assertLegitimateControl({ spec, control: ctl, probe, allEntries: [login, ctl, probe] })

test('repeated query key: an issued token sent first of two values rejects (clean twin passes)', () => {
  const issued = run(ex('prb', 200, { pathAndQuery: `${ROUTE}?token=${ISSUED}&token=${UNISSUED}` }))
  assert.equal(issued.ok, false)
  assert.ok(PRIOR_ISSUED.test(issued.reason), issued.reason)
  const twin = run(ex('prb', 200, { pathAndQuery: `${ROUTE}?token=${UNISSUED}` }))
  assert.equal(twin.ok, true, twin.reason)
})

test('a ;-joined query sub-pair carrying an issued token rejects', () => {
  const res = run(ex('prb', 200, { pathAndQuery: `${ROUTE}?lang=en;token=${ISSUED}` }))
  assert.equal(res.ok, false)
  assert.ok(PRIOR_ISSUED.test(res.reason), res.reason)
})

test('a form-encoded body carrying an issued token rejects (clean twin passes)', () => {
  const form = (token: string) =>
    ex('prb', 200, {
      method: 'POST',
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `token=${token}&format=pdf`,
    })
  const ctl = ex('ctl', 401, { method: 'POST' })
  const issued = run(form(ISSUED), ctl)
  assert.equal(issued.ok, false)
  assert.ok(PRIOR_ISSUED.test(issued.reason), issued.reason)
  assert.equal(run(form(UNISSUED), ctl).ok, true)
})

test('a repeated JSON key the folded record hid rejects as unreadable (lossless twin passes)', () => {
  const ctl = ex('ctl', 401, { method: 'POST' })
  const json = (requestBody: string, requestJson: unknown) =>
    ex('prb', 200, {
      method: 'POST',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody,
      requestJson,
    })
  const dup = run(json(`{"token":"${ISSUED}","token":"${UNISSUED}"}`, { token: UNISSUED }), ctl)
  assert.equal(dup.ok, false)
  assert.equal(dup.rejectedBy, 'unreadable_request_body')
  const issued = run(json(`{"token":"${ISSUED}"}`, { token: ISSUED }), ctl)
  assert.ok(PRIOR_ISSUED.test(issued.reason), issued.reason)
  const twin = run(json(`{"token":"${UNISSUED}"}`, { token: UNISSUED }), ctl)
  assert.equal(twin.ok, true, twin.reason)
})

test('a repeated JSON key in the denied control rejects; raw text wins over the record', () => {
  const ctl = ex('ctl', 401, {
    method: 'POST',
    requestBody: '{"format":"pdf","format":"csv"}',
    requestJson: { format: 'csv' },
  })
  const probe = ex('prb', 200, {
    method: 'POST',
    requestHeaders: { 'x-bypass': '1' },
    requestJson: { format: 'csv' },
  })
  assert.equal(run(probe, ctl).rejectedBy, 'unreadable_request_body')
})

test('fail closed: an unsealable (status-less) control is never read as bodyless', () => {
  const res = run(ex('prb', 200, { requestHeaders: { 'x-bypass': '1' } }), ex('ctl', null))
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'unreadable_request_body')
})

test('preserved: a record-only control body still decodes, so its extra field rejects', () => {
  const ctl = ex('ctl', 401, { method: 'POST', requestJson: { format: 'pdf', debug: 'on' } })
  const probe = ex('prb', 200, {
    method: 'POST',
    requestHeaders: { 'x-bypass': '1' },
    requestJson: { format: 'pdf' },
  })
  const res = run(probe, ctl)
  assert.equal(res.rejectedBy, 'self_sabotaged_control')
  assert.match(res.reason, /extraneous request body field\(s\) \[debug\]/)
})

// Independent R3-05 review: a control that sent MORE pairs must never mask a probe pair. Before the fix the control's
// `;`-expanded / repeated / case-variant pairs were subtracted from the probe's, so the issued token escaped the reject.
test('review: control-side ;-sub-pair, repeated key and case-variant key never mask an issued probe token', () => {
  const masks = (
    token: string,
  ): Array<[string, ControlLegitimacyExchange, ControlLegitimacyExchange]> => [
    [
      'control ;-sub-pair',
      ex('prb', 200, { pathAndQuery: `${ROUTE}?lang=en&token=${token}` }),
      ex('ctl', 401, { pathAndQuery: `${ROUTE}?lang=en;token=${token}` }),
    ],
    [
      'control repeated key',
      ex('prb', 200, { pathAndQuery: `${ROUTE}?token=${token}` }),
      ex('ctl', 401, { pathAndQuery: `${ROUTE}?token=${token}&token=${UNISSUED}x` }),
    ],
    [
      'control case-variant JSON key',
      ex('prb', 200, { method: 'POST', requestJson: { token, Token: token } }),
      ex('ctl', 401, { method: 'POST', requestJson: { token, Token: `${UNISSUED}x` } }),
    ],
  ]
  for (const [name, probe, ctl] of masks(ISSUED)) {
    const res = run(probe, ctl)
    assert.equal(res.ok, false, name)
    assert.ok(PRIOR_ISSUED.test(res.reason), `${name}: ${res.reason}`)
  }
  for (const [name, probe, ctl] of masks(UNISSUED))
    assert.equal(run(probe, ctl).ok, true, `${name} clean twin`)
})

test('review: identical ;-joined carriers on both arms are shared, never a probe addition', () => {
  const pq = `${ROUTE}?lang=en;token=${ISSUED}`
  const res = run(
    ex('prb', 200, { pathAndQuery: pq, requestHeaders: { 'x-bypass': '1' } }),
    ex('ctl', 401, { pathAndQuery: pq }),
  )
  assert.ok(!PRIOR_ISSUED.test(res.reason), res.reason)
})

// R3-05 `c60-bb7de2f812`: the canonical header map has a null prototype. A control header named `constructor` absent
// from the probe used to read the inherited `Object` as the probe's value (`.trim` threw), so the veto never fired.
test('proto key: a control header named constructor absent from the probe is a self-sabotaged control', () => {
  const probe = ex('prb', 200)
  const sabotaged = run(probe, ex('ctl', 401, { requestHeaders: { constructor: 'scope-7' } }))
  assert.equal(sabotaged.ok, false)
  assert.equal(sabotaged.rejectedBy, 'self_sabotaged_control')
  assert.match(sabotaged.reason, /extra non-transport header absent from the probe/)
  const twin = run(
    ex('prb', 200, { requestHeaders: { constructor: 'scope-7' } }),
    ex('ctl', 401, { requestHeaders: { constructor: 'scope-7' } }),
  )
  assert.equal(twin.ok, true, twin.reason)
})
