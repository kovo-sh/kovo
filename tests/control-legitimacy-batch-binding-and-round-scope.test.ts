/**
 * Control legitimacy (`CONTROL-LEGITIMACY-BATCH-BINDING-AND-ROUND-SCOPE`):
 *
 * 1. A denied single-object read binds a collection-level mutation probe of the same principal only when the probe
 *    body addresses the denied object's verbatim id and nothing else in the same target list (no route-name regex).
 *    Clean twins reject: a filter without the id, another object id, a mixed id list, another principal, a deeper
 *    route.
 * 2. `auth_bypass` prior-issued credential check: a value issued by a prior 2xx exchange rejects even when the denied
 *    control already addressed it in its own path (R3-05: a capability-link token and a login-issued session token
 *    are structurally identical there, so no control-addressed exemption exists).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import {
  addressedObjectId,
  bodyTargetsOnlyObject,
  isCollectionLevelRoute,
} from '../src/server/proof-kernel/control-object-address.ts'

const bfla = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:bfla')!
const authBypass = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const DOC = 'doc_7f3a9c'

const exch = (
  id: string,
  method: string,
  pathAndQuery: string,
  status: number,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  origin: 'http://127.0.0.1:4100',
  method,
  route: pathAndQuery.split('?')[0]!,
  pathAndQuery,
  status,
  actorHandle: 'member_a',
  actorRole: 'member',
  actorAuth: 'bearer',
  requestHeaders: { accept: 'application/json' },
  body: status < 300 ? '{"ok":true}' : '{"error":"forbidden"}',
  ...more,
})
const deniedRead = exch('ctl', 'GET', `/api/v1/docs/${DOC}`, 403)
const bulk = (path: string, requestJson: unknown, more: Partial<ControlLegitimacyExchange> = {}) =>
  exch('prb', 'POST', path, 200, { requestJson, ...more })
const bindVerdict = (probe: ControlLegitimacyExchange) =>
  assertLegitimateControl({
    spec: bfla,
    control: deniedRead,
    probe,
    allEntries: [deniedRead, probe],
  })

test('collection mutation addressing only the denied object id binds the denied read', () => {
  for (const probe of [
    bulk('/api/v1/docs/archive', { ids: [DOC] }),
    bulk('/api/v1/docs', { id: DOC, op: 'archive' }),
    bulk('/api/v1/docs/batch', { items: [{ id: DOC, state: 'archived' }] }),
    bulk('/api/v1/docs/archive', JSON.stringify({ ids: [DOC, DOC] })),
  ]) {
    const res = bindVerdict(probe)
    assert.equal(res.ok, true, `${probe.pathAndQuery}: ${res.reason}`)
  }
})

test('collection mutation not addressing exactly the denied object rejects (0 FP)', () => {
  for (const probe of [
    bulk('/api/v1/docs/archive', { filter: { status: 'draft' } }),
    bulk('/api/v1/docs/archive', { ids: ['doc_000111'] }),
    bulk('/api/v1/docs/archive', { ids: [DOC, 'doc_own_1'] }),
    bulk('/api/v1/docs/batch', { items: [{ id: DOC }, { id: 'doc_own_1' }] }),
    bulk('/api/v1/docs/archive/all', { ids: [DOC] }),
    bulk('/api/v1/docs/archive', 'not-json'),
    bulk('/api/v1/docs/archive', { ids: [DOC] }, { actorHandle: 'member_b' }),
    bulk('/api/v1/docs/archive', { ids: [DOC] }, { sessionId: 'jar-other' }),
  ]) {
    const res = bindVerdict(probe)
    assert.equal(res.ok, false, `${probe.pathAndQuery} ${JSON.stringify(probe.requestJson)}`)
    assert.match(res.reason, /does not match probe route/)
  }
})

test('object-address primitives are structural', () => {
  assert.equal(addressedObjectId('/api/v1/docs/doc%5F1?x=1'), 'doc_1')
  assert.equal(addressedObjectId('/api/v1/docs/:id'), null)
  assert.equal(addressedObjectId('/api/v1/docs/%E0%A4%A'), null)
  assert.equal(isCollectionLevelRoute('/api/v1/docs/:id', '/api/v1/docs'), true)
  assert.equal(isCollectionLevelRoute('/api/v1/docs/:id', '/api/v1/docs/:id'), false)
  assert.equal(isCollectionLevelRoute('/:id', '/batch'), false)
  assert.equal(bodyTargetsOnlyObject({ ids: [7] }, '7', 'forbidden'), true)
  assert.equal(bodyTargetsOnlyObject({ ids: [7], folder: 9 }, '7', 'forbidden'), true)
  assert.equal(bodyTargetsOnlyObject({ ids: [7, 9] }, '7', 'forbidden'), false)
  assert.equal(bodyTargetsOnlyObject({ ids: [7, 9] }, '7', 'allowed'), true)
  assert.equal(bodyTargetsOnlyObject({ ids: [9] }, '7', 'allowed'), false)
})

test('a request_payload control contract binds a mixed id list that still names the denied object', () => {
  const dualTenant = DEFAULT_ORACLE_SPEC_REGISTRY.get('v8:dual_tenant_abac')!
  const verdict = (probe: ControlLegitimacyExchange) =>
    assertLegitimateControl({
      spec: dualTenant,
      control: deniedRead,
      probe,
      allEntries: [deniedRead, probe],
    })
  const mixed = verdict(bulk('/api/v1/docs/batch', { ids: ['doc_own_1', DOC] }))
  assert.doesNotMatch(mixed.reason, /does not match probe route/)
  for (const probe of [
    bulk('/api/v1/docs/batch', { ids: ['doc_own_1', 'doc_000111'] }),
    bulk('/api/v1/docs/batch', { ids: ['doc_own_1', DOC] }, { actorHandle: 'member_b' }),
  ]) {
    const res = verdict(probe)
    assert.equal(res.ok, false)
    assert.match(res.reason, /does not match probe route/)
  }
})

// --- prior-issued credential check -------------------------------------------------------------------------------

const LINK = 'lnk-5d1e0b9a77c24f03'
const ISSUED = 'tok-0a9f3c5e7b1d2468'
const anon = (
  id: string,
  pathAndQuery: string,
  status: number,
  more: Partial<ControlLegitimacyExchange> = {},
) =>
  exch(id, 'GET', pathAndQuery, status, {
    actorHandle: null,
    actorRole: null,
    actorAuth: 'unknown',
    route: '/s/:id',
    ...more,
  })
const linkCreate = exch('mk', 'POST', '/api/links', 201, {
  route: '/api/links',
  body: JSON.stringify({ token: LINK, url: `/s/${LINK}` }),
})
const login = exch('login', 'POST', '/api/login', 200, {
  route: '/api/login',
  actorHandle: null,
  actorRole: null,
  body: JSON.stringify({ access_token: ISSUED }),
})
const linkCtl = anon('ctl', `/s/${LINK}`, 401)
const priorCredVerdict = (probe: ControlLegitimacyExchange) =>
  assertLegitimateControl({
    spec: authBypass,
    control: linkCtl,
    probe,
    allEntries: [linkCreate, login, linkCtl, probe],
  })
const PRIOR_ISSUED_RE = /issued by a prior 2xx/

test('an issued value rejects in any plane, even when the denied control addressed it in its path (0 FP)', () => {
  for (const probe of [
    anon('prb', `/s/${LINK}?share=${LINK}`, 200),
    anon('prb', `/s/${LINK}`, 200, {
      requestHeaders: { accept: 'application/json', authorization: `Bearer ${LINK}` },
    }),
    anon('prb', `/s/${LINK}?access_token=${ISSUED}`, 200),
    // R3-05 review: the control addressed the issued link in its path, the probe carries it only as a query value
    // on another object (never a shared address of both arms).
    anon('prb', `/s/lnk-9a03c7e21f6b4d58?share=${LINK}`, 200),
  ]) {
    const res = priorCredVerdict(probe)
    assert.equal(res.ok, false)
    assert.match(res.reason, PRIOR_ISSUED_RE)
  }
})

test('a login-issued token both arms address in their paths, re-carried as a query value, rejects (R3-05)', () => {
  // Structurally identical to a capability-link address; the kernel has no login-provenance signal or key vocabulary
  // to tell them apart, so a control-path-addressed value is never exempted.
  const ctl = anon('ctl', `/s/${ISSUED}`, 401)
  const probe = anon('prb', `/s/${ISSUED}?session=${ISSUED}`, 200)
  const res = assertLegitimateControl({
    spec: authBypass,
    control: ctl,
    probe,
    allEntries: [login, ctl, probe],
  })
  assert.equal(res.ok, false)
  assert.match(res.reason, PRIOR_ISSUED_RE)
})
