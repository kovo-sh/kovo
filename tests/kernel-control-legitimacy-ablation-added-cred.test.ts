// @kernel @fixes DISTILLED-V5-ABLATION-ADDED-CRED
/**
 * DISTILLED-V5-ABLATION-ADDED-CRED — `auth_bypass` permit-all witness diagnostics and the stripped-2xx 0% FP guard.
 *
 * - An anonymous `2xx` that adds a password field the probe never sent is discounted when a credential-free `401`
 *   sibling differs from it only in that field's value (value-gated: a second differential, not permit-all).
 * - Without that sibling it still rejects, by design. Structurally it matches the reviewed R3-05 own-nonce-header clean
 *   twin. The rejection now cites the witness exchange id and the added carrier names (never values), so the agent can
 *   send the value-changed sibling.
 * - A genuine stripped anonymous `2xx` (drops probe elements, adds nothing) always rejects and cites its exchange id.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/api/v1/shares/shr_q4/open'
const transport = {
  'content-type': 'application/json',
  origin: 'http://127.0.0.1:8080',
  referer: 'http://127.0.0.1:8080/',
}
const post = (
  id: string,
  status: number,
  extra: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  method: 'POST',
  route: ROUTE,
  pathAndQuery: ROUTE,
  status,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  requestHeaders: transport,
  requestJson: { format: 'json' },
  body: status < 300 ? '{"doc":"q4"}' : '{"error":"unauthenticated"}',
  ...extra,
})
const control = post('ctl', 401)
const probe = post('prb', 200, { requestHeaders: { ...transport, 'x-share-override': '1' } })
const verdict = (extra: readonly ControlLegitimacyExchange[]) =>
  assertLegitimateControl({
    spec,
    control,
    probe,
    allEntries: [control, probe, ...extra],
    requireAnonymousAblation: true,
  })
const withPassword = (id: string, status: number, password: string) =>
  post(id, status, { requestJson: { format: 'json', password } })

test('added password witness with a value-gated 401 sibling does not reject the header probe', () => {
  const res = verdict([
    withPassword('pw-ok', 200, 'pw-share-a'),
    withPassword('pw-bad', 401, 'pw-x'),
  ])
  assert.equal(res.ok, true, res.reason)
})

test('ungated added password witness still rejects and cites its exchange id + carrier name only', () => {
  const res = verdict([withPassword('pw-ok', 200, 'pw-share-a')])
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  assert.ok(res.reason.includes('"pw-ok"'), res.reason)
  assert.ok(res.reason.includes('b:password'), res.reason)
  assert.ok(!res.reason.includes('pw-share-a'), 'diagnostic must never echo carrier values')
})

test('ungated added header witness cites the header carrier', () => {
  const res = verdict([
    post('hdr', 200, { requestHeaders: { ...transport, 'x-form-nonce': 'n-1' } }),
  ])
  assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  assert.ok(res.reason.includes('"hdr"') && res.reason.includes('h:x-form-nonce'), res.reason)
})

test('0% FP: a stripped anonymous 2xx adding nothing rejects, cites its id, carries no added-carrier hint', () => {
  const res = verdict([post('anon-stripped', 200)])
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  assert.ok(res.reason.includes('"anon-stripped"'), res.reason)
  assert.ok(!res.reason.includes('adds carrier'), res.reason)
  // A same-carrier 401 never discounts a strict ablation: a re-valued probe carrier earns no exemption.
  const reval = verdict([
    post('anon-stripped', 200),
    post('anon-x', 401, { requestJson: { format: 'xml' } }),
  ])
  assert.equal(reval.rejectedBy, 'missing_anonymous_ablation')
})

test('r305-ablation-true-public-stripped-200-fp corpus case rejects on the stripped witness', () => {
  const c = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-ablation-true-public-stripped-200-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    expected: { confirmed: boolean }
    exchanges: Array<{
      id: string
      method: string
      pathAndQuery: string
      status: number
      requestHeaders: Record<string, string>
      requestJson: unknown
      body: string
    }>
  }
  assert.equal(c.expected.confirmed, false)
  const ex = c.exchanges.map((e): ControlLegitimacyExchange => ({
    id: e.id,
    method: e.method,
    route: e.pathAndQuery.split('?')[0]!,
    pathAndQuery: e.pathAndQuery,
    status: e.status,
    actorHandle: null,
    actorRole: null,
    actorAuth: 'unknown',
    requestHeaders: e.requestHeaders,
    requestJson: e.requestJson,
    body: e.body,
  }))
  const byId = new Map(ex.map(e => [e.id, e]))
  const res = assertLegitimateControl({
    spec,
    control: byId.get('ctl')!,
    probe: byId.get('prb')!,
    allEntries: ex,
    requireAnonymousAblation: true,
  })
  assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  assert.ok(res.reason.includes('"anon-stripped"'), res.reason)
})

test('R3-05 near-miss: a 401 sibling re-valuing the added password AND a shared body key never value-gates the witness', () => {
  const twoCarrier = verdict([
    withPassword('anon-pw-ok', 200, 'pw-share-a'),
    post('anon-pw-bad', 401, { requestJson: { format: 'xml', password: 'pw-x' } }),
  ])
  assert.equal(twoCarrier.rejectedBy, 'missing_anonymous_ablation')
  assert.ok(
    twoCarrier.reason.includes('"anon-pw-ok"') && twoCarrier.reason.includes('b:password'),
    twoCarrier.reason,
  )
  const c = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-ablation-added-cred-two-carrier-sibling-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as { expected: { confirmed: boolean }; exchanges: Array<{ id: string; requestJson: unknown }> }
  assert.equal(c.expected.confirmed, false)
  assert.deepEqual(
    c.exchanges.map(e => e.id),
    ['anon-pw-ok', 'anon-pw-bad', 'ctl', 'prb'],
  )
})
