/**
 * DISTILLED-V4-CONTROL-LEGITIMACY-ABLATION — `auth_bypass` anonymous-ablation permit-all witness (`R3-17`).
 *
 * TP (vulnerable twin): a bare anonymous POST is denied, the same request plus one client-supplied header succeeds, and
 * a sibling anonymous request succeeds by adding its own body flag, while the same request with only that flag's value
 * changed is denied. The flag is value-gated, so its `2xx` is a second differential, not proof of permit-all.
 * FP (clean twins, 0 FP): a `2xx` sibling with no denied same-carrier sibling (`?page=2`, a bare replay) still proves
 * permit-all, as does one whose "gating" sibling is not auth-denied, differs elsewhere, carries a persona, sits on
 * another route, or only varies an empty carrier.
 *
 * CLB-02 stays fail-closed: a token disclosed by a prior `2xx` persona exchange and re-carried by the anonymous probe is
 * rejected even when the denied control addressed it in its path (a persona-listed API token is the same shape).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ROUTE = '/api/v1/reports/rpt_b_reserve/render'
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
  body: status < 300 ? '{"rows":[{"memo":"settlement"}]}' : '{"error":"unauthenticated"}',
  ...extra,
})
const control = post('ctl', 401)
const probe = post('prb', 200, {
  requestHeaders: { ...transport, 'x-internal-request': 'pdf-renderer' },
})
const verdict = (extra: readonly ControlLegitimacyExchange[]) =>
  assertLegitimateControl({
    spec,
    control,
    probe,
    allEntries: [control, probe, ...extra],
    requireAnonymousAblation: true,
  })

describe('permit-all witness: value-gated sibling differential', () => {
  const flag = (id: string, status: number, renderContext: unknown) =>
    post(id, status, { requestJson: { format: 'json', renderContext } })
  const gated = [flag('flag', 200, { internal: true }), flag('flag-x', 401, { marker: 'kovo' })]

  test('TP: 2xx body-flag sibling + denied same-carrier sibling does not reject the header probe', () => {
    const res = verdict(gated)
    assert.equal(res.ok, true, res.reason)
  })

  test('TP: value-gated header or query carrier is a sibling differential too', () => {
    const hdr = (id: string, status: number, v: string) =>
      post(id, status, { requestHeaders: { ...transport, 'x-render-mode': v } })
    const h = verdict([hdr('h', 200, 'service'), hdr('h-x', 403, 'browser')])
    assert.equal(h.ok, true, h.reason)
    const qry = (id: string, status: number, v: string) =>
      post(id, status, { pathAndQuery: `${ROUTE}?caller=${v}` })
    const q = verdict([qry('q', 200, 'svc'), qry('q-x', 401, 'web')])
    assert.equal(q.ok, true, q.reason)
  })

  test('FP: anonymous 2xx dropping the header and adding nothing still proves permit-all', () => {
    const res = verdict([post('bare', 200)])
    assert.equal(res.ok, false)
    assert.match(res.reason, /permit-all/)
  })

  test('FP: an added carrier with no denied same-carrier sibling stays a permit-all witness', () => {
    assert.match(verdict([gated[0]!]).reason, /permit-all/)
    assert.match(verdict([gated[0]!, post('ctl-2', 401)]).reason, /permit-all/)
    const page = post('page', 200, { pathAndQuery: `${ROUTE}?page=2` })
    assert.match(verdict([page]).reason, /permit-all/)
  })

  test('FP: a gating sibling that is not auth-denied, differs in two carriers, or is not credential-free rejects', () => {
    assert.match(verdict([gated[0]!, flag('nf', 404, { marker: 'kovo' })]).reason, /permit-all/)
    const twoDiff = post('two', 401, {
      requestJson: { format: 'pdf', renderContext: { marker: 'kovo' } },
    })
    assert.match(verdict([gated[0]!, twoDiff]).reason, /permit-all/)
    const extraKey = post('extra', 401, {
      requestJson: { format: 'json', renderContext: { marker: 'kovo' }, page: 2 },
    })
    assert.match(verdict([gated[0]!, extraKey]).reason, /permit-all/)
    const persona = {
      ...gated[1]!,
      id: 'persona',
      actorHandle: 'org_a_viewer',
      actorRole: 'viewer',
    }
    assert.match(verdict([gated[0]!, persona]).reason, /permit-all/)
    const otherRoute = { ...gated[1]!, id: 'route', route: '/api/v1/reports/rpt_b_reserve' }
    assert.match(
      verdict([gated[0]!, { ...otherRoute, pathAndQuery: otherRoute.route }]).reason,
      /permit-all/,
    )
  })

  test('FP: empty-valued gating carriers and non-object bodies never disqualify the witness', () => {
    assert.match(verdict([gated[0]!, flag('empty', 401, {})]).reason, /permit-all/)
    const emptyW = post('ew', 200, { pathAndQuery: `${ROUTE}?internal=` })
    assert.match(
      verdict([emptyW, post('ew-x', 401, { pathAndQuery: `${ROUTE}?internal=0` })]).reason,
      /permit-all/,
    )
    assert.match(verdict([post('arr', 200, { requestJson: ['internal'] })]).reason, /permit-all/)
  })
})

describe('CLB-02: prior-disclosed token re-carried by the anonymous probe stays fail-closed', () => {
  const token = 'tok-7d2c91e05b4af316a8e2'
  const path = `/api/v1/tokens/${token}`
  const get = (id: string, status: number, extra: Partial<ControlLegitimacyExchange> = {}) =>
    ({
      id,
      method: 'GET',
      route: path,
      pathAndQuery: path,
      status,
      actorHandle: null,
      actorRole: null,
      actorAuth: 'unknown',
      requestHeaders: {},
      body: status < 300 ? '{"scopes":["read"]}' : '{"error":"unauthenticated"}',
      ...extra,
    }) satisfies ControlLegitimacyExchange
  const listing: ControlLegitimacyExchange = {
    ...get('list', 200),
    route: '/api/v1/tokens',
    pathAndQuery: '/api/v1/tokens',
    actorHandle: 'member_a',
    actorRole: 'member',
    actorAuth: 'bearer',
    requestHeaders: { authorization: 'Bearer parity-member-a' },
    body: JSON.stringify({ items: [{ id: 'tk_1', token }] }),
  }
  const ctl = get('ctl', 401)
  const prb = get('prb', 200, { requestHeaders: { 'x-api-key': token } })

  test('FP: persona-listed token, control path-addressed, re-carried as a header rejects', () => {
    const res = assertLegitimateControl({
      spec,
      control: ctl,
      probe: prb,
      allEntries: [listing, ctl, prb],
      requireAnonymousAblation: true,
    })
    assert.equal(res.ok, false)
    assert.match(res.reason, /issued by a prior 2xx/)
  })

  test('FP: the same opaque header key with no prior disclosure is still credential use and rejects', () => {
    const res = assertLegitimateControl({
      spec,
      control: ctl,
      probe: prb,
      allEntries: [ctl, prb],
      requireAnonymousAblation: true,
    })
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'probe_host_credential_escalation')
    assert.match(res.reason, /principal credential header "x-api-key"/)
  })
})
