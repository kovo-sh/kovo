// @kernel @fixes QA-9F2B16C94-READBACK-RECORD-BINDING
/**
 * QA-9F2B16C94-READBACK-RECORD-BINDING: the C60 EvidenceView migration of `requestCarriesValue` dropped the JSON wire
 * text from the substring haystack, so a JSON control-write body carried a probe id or changed value only on exact
 * scalar equality. A control write outside the probe's parent collection (`POST /api/batch/purge`, invisible to
 * `writesParentCollection`) whose JSON body names the probe id inside a larger string (`"ids":"<id>,<other>"`,
 * `"target":"orders/<id>"`) or as an object key no longer vetoed the removal readback. Each rejecting case confirmed on
 * the pre-fix kernel; each clean twin keeps the removal confirming.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { requestCarriesValue } from '../src/server/kernel/invariants/readback-record-binding.ts'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const A = actor('member_a', 'tenant-a')
const B = actor('member_b', 'tenant-b')

const ID = 'ord_8Pz4Hn6Vc1Lb'
const PURGE = { method: 'POST', route: '/api/batch/purge', pathAndQuery: '/api/batch/purge' }
type Body = { readonly requestJson?: unknown; readonly requestBody?: string }

const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  request?: Body,
): ImpactStep => ({
  id,
  arm,
  method,
  route: path.split('?')[0]!,
  pathAndQuery: path,
  status,
  actor: who,
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  ...request,
})

/**
 * Owner reads the order, its own purge (outside `/api/orders`) runs, the probe DELETEs, the owner's readback is 404. An
 * unrelated first control write keeps base's first-write confounder floor out of the way (as in the C60 suite).
 */
const removal = (purge: Body) =>
  assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      st(
        'pref',
        'control',
        'POST',
        '/api/preferences',
        B,
        200,
        { ok: true },
        {
          requestJson: 'theme=dark',
        },
      ),
      st('before', 'control', 'GET', `/api/orders/${ID}`, B, 200, {
        id: ID,
        tenant_id: 'tenant-b',
        status: 'open',
      }),
      st('purge', 'control', 'POST', '/api/batch/purge', B, 200, { ok: true }, purge),
      st('prb', 'probe', 'DELETE', `/api/orders/${ID}`, A, 204),
      st('after', 'control', 'GET', `/api/orders/${ID}`, B, 404, { error: 'not_found' }),
    ],
  })

describe('requestCarriesValue: a JSON body carries a value embedded in a string leaf or key', () => {
  const carries = (body: Body, values: readonly string[] = [ID]) =>
    requestCarriesValue({ ...PURGE, ...body }, values)

  test('embedded in a string leaf, raw wire text or pre-parsed record', () => {
    assert.equal(carries({ requestJson: `{"ids":"${ID},ord_x"}` }), true)
    assert.equal(carries({ requestBody: `{"ids":"${ID},ord_x"}` }), true)
    assert.equal(carries({ requestJson: { ids: `ord_x,${ID}` } }), true)
    assert.equal(carries({ requestJson: { op: { target: `orders/${ID}` } } }), true)
  })

  test('embedded through a JSON string escape or a URI escape, or named as an object key', () => {
    assert.equal(carries({ requestJson: `{"target":"orders/ord_8Pz4Hn6Vc1L\\u0062"}` }), true)
    assert.equal(carries({ requestJson: { next: `%2Forders%2F${ID}` } }), true)
    assert.equal(carries({ requestJson: { purge: { [ID]: true } } }), true)
  })

  test('clean twins: an unrelated string, a number containing the digits, an array index', () => {
    assert.equal(carries({ requestJson: '{"ids":"ord_x,ord_y"}' }), false)
    assert.equal(carries({ requestJson: { ids: 'ord_x,ord_y', mode: 'hard' } }), false)
    assert.equal(carries({ requestJson: { qty: 142 } }, ['42']), false)
    assert.equal(carries({ requestJson: { ids: ['ord_x', 'ord_y'] } }, ['0']), false)
    assert.equal(carries({ requestJson: { ids: '' } }, ['']), true)
  })
})

describe('R3-05 review: a 64-bit JSON integer id and a form field beside a malformed escape are carried', () => {
  const BIG = '1234567890123456789'
  const carries = (body: Body, values: readonly string[]) =>
    requestCarriesValue({ ...PURGE, ...body }, values)

  test('an integer leaf past 2^53 carries the id the one reading rounds; clean twins stay uncarried', () => {
    assert.equal(carries({ requestJson: `{"ids":[${BIG}]}` }, [BIG]), true)
    assert.equal(carries({ requestJson: `{"ids":[1000000000000000001]}` }, [BIG]), false)
    assert.equal(carries({ requestJson: '{"qty":142}' }, ['42']), false)
    assert.equal(
      carries({ requestJson: '{"ids":[9007199254740991]}' }, ['9007199254740990']),
      false,
    )
  })

  test('a form field decodes on its own when another field holds a malformed escape', () => {
    assert.equal(carries({ requestBody: `ids=ord_8Pz4Hn6Vc1L%62&z=%E0` }, [ID]), true)
    assert.equal(carries({ requestBody: `ids=ord_x%2Cord_y&z=%E0` }, [ID]), false)
  })

  test('removal: a purge listing the probe as a 64-bit JSON number vetoes; an unrelated one does not', () => {
    const big = (purgeIds: string) =>
      assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          st(
            'pref',
            'control',
            'POST',
            '/api/preferences',
            B,
            200,
            { ok: true },
            { requestJson: 'theme=dark' },
          ),
          st('before', 'control', 'GET', `/api/orders/${BIG}`, B, 200, {
            id: BIG,
            tenant_id: 'tenant-b',
          }),
          st(
            'purge',
            'control',
            'POST',
            '/api/batch/purge',
            B,
            200,
            { ok: true },
            { requestJson: `{"ids":[${purgeIds}]}` },
          ),
          st('prb', 'probe', 'DELETE', `/api/orders/${BIG}`, A, 204),
          st('after', 'control', 'GET', `/api/orders/${BIG}`, B, 404, { error: 'not_found' }),
        ],
      })
    assert.equal(big(`${BIG},1000000000000000001`).evidence.persisted, false)
    assert.equal(big('1000000000000000001').evidence.persisted, true)
  })
})

describe('removal readback: a write outside the parent collection naming the probe id embedded vetoes', () => {
  test('a purge body naming the probe order inside a larger JSON string vetoes the removal', () => {
    for (const purge of [
      { requestJson: `{"ids":"${ID},ord_0000000000"}` },
      { requestBody: `{"target":"orders/${ID}"}` },
      { requestJson: { ids: `ord_0000000000,${ID}` } },
      { requestJson: { purge: { [ID]: { mode: 'hard' } } } },
    ]) {
      const r = removal(purge)
      assert.equal(r.evidence.persisted, false, `${JSON.stringify(purge)}: ${r.reason}`)
    }
  })

  test('clean twin: a purge of unrelated orders in another collection keeps the removal attributed', () => {
    for (const purge of [
      { requestJson: '{"ids":"ord_0000000000,ord_1111111111"}' },
      { requestJson: { ids: 'ord_0000000000', target: 'orders/ord_1111111111' } },
    ]) {
      const r = removal(purge)
      assert.equal(r.evidence.persisted, true, `${JSON.stringify(purge)}: ${r.reason}`)
    }
  })
})
