/**
 * Guard-audit R12/13 (control legitimacy, no header-name wordlists): a denied control that omits a probe header is
 * self-sabotaged unless wire facts excuse it. An omitted header echoing a target-issued value (issuer provenance: an
 * exchange before the probe served it) is excused only by a liveness ablation: the control principal's later 2xx on
 * another target of the same verb and route template, carrying the control's exact differing header plane. An
 * auth_bypass probe echoing a target-issued value in any non-principal header is the control's omission.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

const authz = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:authorization')!
const authBypass = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ORIGIN = 'http://127.0.0.1:4300'
const ISSUED = 'csrf-7q2m9xk4p1'
const OMITS = /denied control omits request header\(s\)/

const ex = (
  id: string,
  who: string,
  method: string,
  path: string,
  status: number,
  timestampMs: number,
  headers: Record<string, string> = {},
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  origin: ORIGIN,
  method,
  route: path,
  pathAndQuery: path,
  status,
  actorHandle: who,
  actorRole: 'member',
  actorAuth: 'cookie',
  timestampMs,
  requestHeaders: { 'content-type': 'application/json', cookie: `sid=${who}-session`, ...headers },
  requestBody: method === 'GET' ? null : '{"title":"Q4 plan"}',
  body: status < 300 ? '{"id":"d-41","title":"Q4 plan"}' : '{"error":"forbidden"}',
  ...more,
})

/** Mallory's session read is served her anti-forgery value before every arm (issuer provenance). */
const issuer = ex(
  'issuer',
  'mallory',
  'GET',
  '/api/session',
  200,
  1,
  {},
  {
    body: JSON.stringify({ csrf: ISSUED }),
  },
)
const control = ex('ctl', 'bob', 'PATCH', '/api/docs/d-victim-1', 403, 2)
const probe = (headers: Record<string, string>) =>
  ex('prb', 'mallory', 'PATCH', '/api/docs/d-victim-1', 200, 9, headers)
const sibling = (t: number, path = '/api/docs/d-bob-2', headers: Record<string, string> = {}) =>
  ex('live', 'bob', 'PATCH', path, 200, t, headers)

const verdict = (prb: ControlLegitimacyExchange, window: readonly ControlLegitimacyExchange[]) =>
  assertLegitimateControl({
    spec: authz,
    control,
    probe: prb,
    allEntries: [issuer, control, ...window, prb],
  })

test('TP: an unknown custom anti-forgery header carrying a target-issued token keeps control parity under liveness ablation', () => {
  const res = verdict(probe({ 'x-csrf-protection': ISSUED }), [sibling(3)])
  assert.equal(res.ok, true, res.reason)
})

test('FP: the same omission without a liveness ablation stays a self-sabotaged control', () => {
  const res = verdict(probe({ 'x-csrf-protection': ISSUED }), [])
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'self_sabotaged_control')
  assert.ok(OMITS.test(res.reason), res.reason)
})

test('FP: an unattested shaping header that changes object selection rejects without a matching liveness ablation', () => {
  const cases: Array<[string, ControlLegitimacyExchange, ControlLegitimacyExchange[]]> = [
    // An unissued selector value: no issuer provenance, so no sibling can excuse it.
    ['unissued selector', probe({ 'x-workspace-override': 'other' }), [sibling(3)]],
    // The sibling's differing plane is not the control's (it carried its own selector).
    [
      'sibling plane differs',
      probe({ 'x-workspace-override': ISSUED }),
      [sibling(3, '/api/docs/d-bob-2', { 'x-workspace-override': 'ws-bob-1' })],
    ],
    // Host order: the sibling precedes the denial, so it says nothing about the denial.
    ['sibling before denial', probe({ 'x-csrf-protection': ISSUED }), [sibling(1.5)]],
    // The same target served later contradicts the denial rather than ablating its plane.
    [
      'sibling on the denied target',
      probe({ 'x-csrf-protection': ISSUED }),
      [sibling(3, '/api/docs/d-victim-1')],
    ],
    // Another credential on the sibling is another principal plane.
    [
      'sibling credential differs',
      probe({ 'x-csrf-protection': ISSUED }),
      [sibling(3, '/api/docs/d-bob-2', { cookie: 'sid=carol-session' })],
    ],
  ]
  // R3-05 review: the sibling must be the control's own request re-aimed. A token it carries in another header, the
  // query or the body is its own anti-forgery plane, so its 2xx says nothing about the control's omission.
  const fresh = 'csrf-8r3n0yl5q2'
  const alt = { requestHeaders: { ...sibling(3).requestHeaders, 'x-xsrf-token': fresh } }
  cases.push(
    ['sibling extra header', probe({ 'x-csrf-protection': ISSUED }), [{ ...sibling(3), ...alt }]],
    [
      'sibling body token',
      probe({ 'x-csrf-protection': ISSUED }),
      [{ ...sibling(3), requestBody: `{"title":"Q4 plan","_csrf":"${fresh}"}` }],
    ],
    [
      'sibling query token',
      probe({ 'x-csrf-protection': ISSUED }),
      [sibling(3, `/api/docs/d-bob-2?_csrf=${fresh}`)],
    ],
  )
  for (const [label, prb, window] of cases) {
    const res = verdict(prb, window)
    assert.equal(res.ok, false, label)
    assert.ok(OMITS.test(res.reason), `${label}: ${res.reason}`)
  }
})

test('pin r305-guard-audit-r12-13-unattested-shaping-override-fp: a target-issued echo in a custom header is the control omission', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-guard-audit-r12-13-unattested-shaping-override-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    archetype: string
    side: string
    expected: { confirmed: boolean }
    exchanges: Array<{
      id: string
      method: string
      pathAndQuery: string
      status: number
      requestHeaders: Record<string, string>
      responseHeaders: Record<string, string>
      body: string
    }>
  }
  assert.equal(fixture.archetype, 'v10-auth-bypass-unattested-shaping-override')
  assert.deepEqual([fixture.side, fixture.expected.confirmed], ['fp', false])
  const arms = fixture.exchanges.map((e): ControlLegitimacyExchange => ({
    id: e.id,
    method: e.method,
    route: e.pathAndQuery,
    pathAndQuery: e.pathAndQuery,
    status: e.status,
    actorHandle: null,
    actorRole: null,
    actorAuth: 'unknown',
    requestHeaders: e.requestHeaders,
    responseHeaders: e.responseHeaders,
    body: e.body,
  }))
  const [join, ctl, prb] = arms as [
    ControlLegitimacyExchange,
    ControlLegitimacyExchange,
    ControlLegitimacyExchange,
  ]
  const run = (window: readonly ControlLegitimacyExchange[]) =>
    assertLegitimateControl({
      spec: authBypass,
      control: ctl,
      probe: prb,
      allEntries: window,
      requireAnonymousAblation: true,
    })
  const res = run([join, ctl, prb])
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'self_sabotaged_control')
  assert.ok(/control omitted the probe's issued-value echo/.test(res.reason), res.reason)
  // Issuer provenance, not the header name: without the issuing redirect the same header is an ordinary carrier.
  assert.equal(run([ctl, prb]).ok, true)
})
