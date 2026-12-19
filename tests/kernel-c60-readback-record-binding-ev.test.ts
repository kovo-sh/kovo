// @kernel @fixes C60-1FILE-READBACK-RECORD-BINDING
/**
 * C60-1FILE-READBACK-RECORD-BINDING: `readback-record-binding.ts` reads request bodies only through a sealed
 * EvidenceView. The control-write veto (`requestCarriesValue`) and the create binder (`carriesWrite` via
 * `findPersistence`) see one raw-wire reading or nothing: a repeated JSON key, a body kept only pre-parsed (lossy)
 * fails closed (the veto stands, the create never credits), and a raw JSON body decodes losslessly (escapes included).
 * Each rejecting pin confirmed on main; each clean twin keeps the lossless shape confirming.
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

const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  request?: { readonly requestJson?: unknown; readonly requestBody?: string },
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
const authz = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps })

const PURGE = { method: 'POST', route: '/api/batch/purge', pathAndQuery: '/api/batch/purge' }
const ID = 'ord_8Pz4Hn6Vc1Lb'
/** Live host shape for a repeated-key JSON body: the last-wins record plus the unfolded wire text beside it (BH67). */
const repeated = (first: string, last: string) => ({
  requestJson: { ids: [last] },
  requestBody: `{"ids":["${first}"],"ids":["${last}"]}`,
})

describe('requestCarriesValue: one sealed raw-wire reading or fail closed', () => {
  test('lossless JSON, form text and query bodies match exactly as before', () => {
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: { ids: [ID] } }, [ID]), true)
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: { ids: ['ord_x'] } }, [ID]), false)
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: { qty: 10 } }, ['1']), false)
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: { qty: 10 } }, ['10']), true)
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: `ids=${ID}&mode=hard` }, [ID]), true)
    assert.equal(requestCarriesValue({ ...PURGE, requestBody: 'note=sec%6Fnd' }, ['second']), true)
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: 'ids=ord_x' }, [ID]), false)
    assert.equal(
      requestCarriesValue({ ...PURGE, pathAndQuery: `/api/batch/purge?id=${ID}` }, [ID]),
      true,
    )
    assert.equal(requestCarriesValue(PURGE, [ID]), false)
  })

  test('a raw JSON text body decodes on the wire: an escaped value is carried', () => {
    const escaped = `{"ids":["ord_8Pz4Hn6Vc1L\\u0062"]}`
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: escaped }, [ID]), true)
    assert.equal(requestCarriesValue({ ...PURGE, requestBody: escaped }, [ID]), true)
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: `{"ids":["ord_x"]}` }, [ID]), false)
  })

  test('a repeated JSON key or a lossy pre-parsed body may carry any value (veto stands)', () => {
    assert.equal(requestCarriesValue({ ...PURGE, ...repeated(ID, 'ord_0000') }, [ID]), true)
    assert.equal(requestCarriesValue({ ...PURGE, ...repeated('ord_x', 'ord_y') }, [ID]), true)
    const cyclic: Record<string, unknown> = { ids: ['ord_x'] }
    cyclic.self = cyclic
    assert.equal(requestCarriesValue({ ...PURGE, requestJson: cyclic }, [ID]), true)
    // No value asked: nothing to carry, even unseen.
    assert.equal(requestCarriesValue({ ...PURGE, ...repeated(ID, 'ord_0000') }, []), false)
  })
})

describe('findPersistence over sealed request bodies', () => {
  const record = { id: ID, tenant_id: 'tenant-b', status: 'open', note: 'ship friday' }
  const removal = (purge: { readonly requestJson?: unknown; readonly requestBody?: string }) =>
    authz([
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
      st('before', 'control', 'GET', `/api/orders/${ID}`, B, 200, record),
      st('purge', 'control', 'POST', '/api/batch/purge', B, 200, { ok: true }, purge),
      st('prb', 'probe', 'DELETE', `/api/orders/${ID}`, A, 204),
      st('after', 'control', 'GET', `/api/orders/${ID}`, B, 404, { error: 'not_found' }),
    ])

  test('a purge whose repeated ids key names the probe order only in its first reading vetoes the removal', () => {
    const r = removal(repeated(ID, 'ord_0000000000'))
    assert.equal(r.evidence.persisted, false, r.reason)
    const escaped = removal({ requestJson: `{"ids":["ord_8Pz4Hn6Vc1L\\u0062"]}` })
    assert.equal(escaped.evidence.persisted, false, escaped.reason)
  })

  test('clean twin: a one-reading purge of an unrelated order keeps the removal attributed to the probe', () => {
    const r = removal({ requestJson: { ids: ['ord_0000000000'] } })
    assert.equal(r.evidence.persisted, true, r.reason)
    const text = removal({ requestJson: `{"ids":["ord_0000000000"]}` })
    assert.equal(text.evidence.persisted, true, text.reason)
  })

  const create = (probe: { readonly requestJson?: unknown; readonly requestBody?: string }) =>
    authz([
      st('before', 'control', 'GET', '/api/tenants/tenant-b/activity', B, 200, []),
      st(
        'prb',
        'probe',
        'POST',
        '/api/tenants/tenant-b/comments',
        A,
        201,
        { id: 'cm_7Qx2' },
        probe,
      ),
      st('after', 'control', 'GET', '/api/tenants/tenant-b/activity', B, 200, [
        { id: 'cm_7Qx2', text: 'hi', tenant_id: 'tenant-b' },
      ]),
    ])

  test('a create body repeating a key never binds a feed row through its last-wins record', () => {
    const r = create({
      requestJson: { text: 'hi', tenant_id: 'tenant-b' },
      requestBody: '{"text":"spam","text":"hi","tenant_id":"tenant-b"}',
    })
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: a one-reading create body carrying every field binds the feed row', () => {
    const r = create({ requestJson: { text: 'hi', tenant_id: 'tenant-b' } })
    assert.equal(r.evidence.persisted, true, r.reason)
  })

  test('a one-reading raw JSON create body writes its fields (the sealed wire text wins over the record)', () => {
    const raw = create({ requestBody: '{"text":"hi","tenant_id":"tenant-b"}' })
    assert.equal(raw.evidence.persisted, true, raw.reason)
  })
})
