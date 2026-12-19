// @kernel @fixes BH73
/**
 * BH73 (`requestCarriesValue`): the host fact log projects a non-JSON (form / text) request body as a raw `requestJson`
 * string, and sets `requestBody` only for repeated-key JSON. A control write whose form body carries the probe target's id
 * or the changed value must veto exactly like its JSON-body twin. The rejecting pins confirmed on main; the clean twins
 * (a form control carrying an unrelated id) keep the legitimate removal confirming.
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

function st(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    status,
    actor: who,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

const ITEM = '/api/items/it_42'
const record = { id: 'it_42', tenant_id: 'tenant-b', title: 'victim record' }
const removal = (bulkBody: unknown) =>
  assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      // An earlier unrelated control write keeps the bulk purge from being base's first-control floor.
      st('pref', 'control', 'POST', '/api/preferences', B, 200, { ok: true }, 'theme=dark'),
      st('victim_before', 'control', 'GET', ITEM, B, 200, record),
      st('bulk', 'control', 'POST', '/api/batch/purge', B, 200, { ok: true }, bulkBody),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('victim_after', 'control', 'GET', ITEM, B, 404, { error: 'not_found' }),
    ],
  })

describe('requestCarriesValue reads a raw form/text body projected into requestJson', () => {
  test('a form or text requestJson string carrying the value matches, like its JSON twin', () => {
    const base = { method: 'POST', route: '/api/batch/purge', pathAndQuery: '/api/batch/purge' }
    assert.equal(requestCarriesValue({ ...base, requestJson: { ids: ['it_42'] } }, ['it_42']), true)
    assert.equal(
      requestCarriesValue({ ...base, requestJson: 'ids=it_42&mode=hard' }, ['it_42']),
      true,
    )
    assert.equal(
      requestCarriesValue({ ...base, requestJson: 'title=renamed%20row' }, ['renamed row']),
      true,
    )
    assert.equal(requestCarriesValue({ ...base, requestJson: 'ids=it_99' }, ['it_42']), false)
  })

  test('a form control on the probe target before the removal readback vetoes the DELETE (JSON twin vetoes)', () => {
    const json = removal({ ids: ['it_42'] })
    assert.equal(json.evidence.persisted, false, json.reason)
    const form = removal('ids=it_42&mode=hard')
    assert.equal(form.evidence.persisted, false, form.reason)
    assert.equal(form.satisfied, false, form.reason)
  })

  test('clean twin: a form control carrying an unrelated id leaves the removal attributed to the probe', () => {
    const r = removal('ids=it_99&mode=hard')
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})
