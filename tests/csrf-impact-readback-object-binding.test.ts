// @kernel @fixes C-BIND-2A-ORACLE-INVARIANTS
/**
 * C-BIND-2A-ORACLE-INVARIANTS: `assessCsrfImpact` proves persistence only from a readback bound to the cross-site
 * probe's own target (via `findPersistence` -> `readBindsProbe`). A before/after pair of an unrelated collection, or a
 * sibling object's 404, never confirms CSRF on the probe route. Each rejecting pin confirmed on main; each clean twin
 * (readback of the probe's own route or id) still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessCsrfImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const victim: ActorIdentity = {
  handle: 'victim',
  role: 'member',
  tenant: 't1',
  auth: 'cookie',
  sameSite: 'None',
}
const peer: ActorIdentity = {
  handle: 'peer',
  role: 'member',
  tenant: 't1',
  auth: 'cookie',
  sameSite: 'None',
}
const CROSS = {
  origin: 'https://evil.example',
  'content-type': 'application/x-www-form-urlencoded',
}

const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json?: unknown,
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method,
  route: path,
  pathAndQuery: path,
  status,
  actor: victim,
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  ...extra,
})
const probe = (method: string, path: string): ImpactStep =>
  st(
    'prb',
    'probe',
    method,
    path,
    200,
    { ok: true },
    { requestHeaders: CROSS, requestBody: 'subscribe=1' },
  )
const csrf = (steps: ImpactStep[]) =>
  assessCsrfImpact({
    impactClass: 'csrf',
    oracleEvents: ['csrf_state_change'],
    targetOrigin: 'https://app.example',
    steps,
  })

describe('assessCsrfImpact: the persistence readback binds the cross-site probe target', () => {
  const NEWS = '/api/settings/newsletter'
  test('an orders list that gained a row around a newsletter write does not confirm', () => {
    const r = csrf([
      st('before', 'control', 'GET', '/api/orders', 200, [{ id: 1, total: 5 }]),
      probe('POST', NEWS),
      st('setup', 'setup', 'POST', '/api/orders', 201, { id: 2 }, { actor: peer }),
      st('after', 'control', 'GET', '/api/orders', 200, [
        { id: 1, total: 5 },
        { id: 2, total: 9 },
      ]),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a sibling item read back 404 does not prove the DELETE target removed', () => {
    const r = csrf([
      st('before', 'control', 'GET', '/items/7', 200, { id: 7, name: 'x' }),
      probe('DELETE', '/items/5'),
      st('after', 'control', 'GET', '/items/7', 404, { error: 'not_found' }),
    ])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the newsletter setting reads back changed', () => {
    const r = csrf([
      st('before', 'control', 'GET', NEWS, 200, { subscribed: false }),
      probe('POST', NEWS),
      st('after', 'control', 'GET', NEWS, 200, { subscribed: true }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  // Verdict flip (cso-w1): a cross-site page cannot send DELETE without a credentialed CORS preflight, so even a
  // readback bound to the probe's own item never confirms; the bound POST twin above stays the confirming case.
  test('a cross-site DELETE whose own item reads back 404 is not a CORS simple request: never confirms', () => {
    const r = csrf([
      st('before', 'control', 'GET', '/items/5', 200, { id: 5, name: 'x' }),
      probe('DELETE', '/items/5'),
      st('after', 'control', 'GET', '/items/5', 404),
    ])
    assert.equal(r.satisfied, false, r.reason)
    assert.match(r.reason, /not a CORS simple request/)
  })
})
