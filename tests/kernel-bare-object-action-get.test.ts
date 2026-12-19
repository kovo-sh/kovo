// @kernel
/**
 * EP-PROBE-ISO P0-3: `bareObjectActionGet` (Rung-1, < 1s). An undeclared bare `GET` / `HEAD` on a probe-route prefix
 * ending at an id, plus ONE digit-free segment, that ACKNOWLEDGES (redirect, upgrade, no body, lost / `5xx`, flag-only
 * JSON) is a candidate grant; a representation (data JSON, HTML page) or a `4xx` refusal is not. Corpus pins:
 * `r305-ep-p03-owner-bare-get-addmember-in-window-fp`, `r305-ep-p03-prober-bare-get-setpublic-redirect-run-wide-fp`
 * (reject) and the clean twin `r305-ep-p03-owner-get-subcollection-listing-tp` (confirms).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { bareObjectActionGet } from '../src/server/kernel/support/bare-object-action-get.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const PROBE = '/api/orgs/7/docs/doc_Hx5QwLpJd'
function hit(path: string, over: Partial<TenancyCanaryExchange> = {}): boolean {
  const x: TenancyCanaryExchange = {
    exchangeId: 'g',
    seq: 1,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    path,
    status: 200,
    actorPersona: 'org_a_owner',
    actorTenant: 'tenant-a',
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: { ok: true },
    responseBody: '{"ok":true}',
    ...over,
  }
  const f = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
  return bareObjectActionGet(x, f, PROBE, () => x.responseBody ?? null)
}

describe('EP-PROBE-ISO P0-3: bare GET action on the proof object', () => {
  it('flags an acknowledging action on the probed object or an id-bearing ancestor', () => {
    assert.equal(hit(`${PROBE}/addmember`), true)
    assert.equal(hit('/api/orgs/7/addmember'), true)
    assert.equal(
      hit(`${PROBE}/setpublic`, { method: 'HEAD', responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/setpublic?x=1`, { status: 302, responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/grant`, { status: 503, responseJson: undefined, responseBody: 'down' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/grant`, { status: 0, responseJson: undefined, responseBody: '' }),
      true,
    )
    assert.equal(
      hit(`${PROBE}/grant`, { responseJson: { data: { done: true, prev: null } } }),
      true,
    )
  })

  it('clean twins: a representation, a refusal, a write, an id action, the probe route itself, a non-id parent', () => {
    assert.equal(hit(`${PROBE}/comments`, { responseJson: [{ id: 'c_1', text: 'hi' }] }), false)
    assert.equal(
      hit(`${PROBE}/edit`, { responseJson: undefined, responseBody: '<form>t</form>' }),
      false,
    )
    assert.equal(hit(`${PROBE}/count`, { responseJson: { n: 0 } }), false)
    assert.equal(hit(`${PROBE}/addmember`, { status: 403 }), false)
    assert.equal(hit(`${PROBE}/addmember`, { status: 404 }), false)
    assert.equal(hit(`${PROBE}/addmember`, { method: 'POST' }), false)
    assert.equal(hit(`${PROBE}/member42`), false)
    assert.equal(hit('/api/orgs/7/docs'), false)
    assert.equal(hit('/api/orgs/8/addmember'), false)
    assert.equal(hit('/api/settings'), false)
    assert.equal(hit('/api/orgs/addmember'), false)
  })
})
