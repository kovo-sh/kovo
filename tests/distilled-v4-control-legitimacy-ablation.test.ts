/**
 * DISTILLED-V4-CONTROL-LEGITIMACY-ABLATION — `auth_bypass` anonymous-ablation permit-all witness (`R3-17`).
 *
 * TP (vulnerable twin): a bare anonymous POST is denied, the same request plus one client-supplied header succeeds, and
 * a sibling anonymous request on the route succeeds by adding its own filled body carrier the probe never sent. That
 * sibling `2xx` is a second differential, not proof the route is permit-all, so it must not reject the header probe.
 * FP (clean twins, 0 FP): a `2xx` sibling that adds nothing beyond the probe (dropping the header, changing a probe
 * value, or adding only empty / transport carriers) still proves permit-all and rejects.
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

describe('permit-all witness: sibling differential adding its own carrier', () => {
  test('TP: anonymous 2xx adding a filled body flag does not reject the header probe', () => {
    const bodyFlag = post('flag', 200, {
      requestJson: { format: 'json', renderContext: { internal: true } },
    })
    const res = verdict([bodyFlag])
    assert.equal(res.ok, true, res.reason)
  })

  test('TP: nested filled body key, novel header, or novel query key is a sibling differential', () => {
    const nestedProbe = post('prb', 200, {
      requestHeaders: { ...transport, 'x-internal-request': 'pdf-renderer' },
      requestJson: { format: 'json', renderContext: { locale: 'en' } },
    })
    const nestedCtl = post('ctl', 401, { requestJson: nestedProbe.requestJson })
    const nested = post('n', 200, {
      requestJson: { format: 'json', renderContext: { locale: 'en', internal: true } },
    })
    const nestedRes = assertLegitimateControl({
      spec,
      control: nestedCtl,
      probe: nestedProbe,
      allEntries: [nestedCtl, nestedProbe, nested],
      requireAnonymousAblation: true,
    })
    assert.equal(nestedRes.ok, true, nestedRes.reason)
    const header = post('h', 200, { requestHeaders: { ...transport, 'x-renderer-mode': 'batch' } })
    assert.equal(verdict([header]).ok, true, verdict([header]).reason)
    const query = post('q', 200, { pathAndQuery: `${ROUTE}?internal=1` })
    assert.equal(verdict([query]).ok, true, verdict([query]).reason)
  })

  test('FP: anonymous 2xx dropping the header and adding nothing still proves permit-all', () => {
    const res = verdict([post('bare', 200)])
    assert.equal(res.ok, false)
    assert.match(res.reason, /permit-all/)
  })

  test('FP: changing a probe body value or adding only empty / transport carriers still rejects', () => {
    const changed = post('chg', 200, { requestJson: { format: 'pdf' } })
    assert.match(verdict([changed]).reason, /permit-all/)
    const emptyAdds = post('empty', 200, {
      pathAndQuery: `${ROUTE}?internal=`,
      requestHeaders: { ...transport, 'accept-language': 'en', 'x-renderer-mode': '' },
      requestJson: { format: 'json', renderContext: {}, note: '  ', tags: [], flag: null },
    })
    const res = verdict([emptyAdds])
    assert.equal(res.ok, false)
    assert.match(res.reason, /permit-all/)
  })

  test('FP: a non-object or dropped-key body sibling stays a permit-all witness (fail closed)', () => {
    assert.match(verdict([post('arr', 200, { requestJson: ['internal'] })]).reason, /permit-all/)
    assert.match(verdict([post('nobody', 200, { requestJson: undefined })]).reason, /permit-all/)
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

  test('TP baseline: the same header probe with no prior disclosure confirms', () => {
    const res = assertLegitimateControl({
      spec,
      control: ctl,
      probe: prb,
      allEntries: [ctl, prb],
      requireAnonymousAblation: true,
    })
    assert.equal(res.ok, true, res.reason)
  })
})
