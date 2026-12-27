/**
 * Shared template card + derived clone clean twins for `tenancy_canary` seeded reads @kernel (R3-05).
 *
 * 1. Shared card: principal_a's own parent-collection listing (the host's prober listing readback) already serves
 *    principal_b's canary, so principal_a is entitled to the object; the E2 boundary witness rejects
 *    (`attacker_already_entitled`) whatever denied control is present, a named third tenant's 403 included. A genuine
 *    two-tenant read (principal_a's listing holds only its own objects) still confirms on the anon control.
 * 2. Derived clone: a mutating probe returns a NEW object (its own id) that carries the canary but blanks owner-supplied
 *    nested fields of principal_b's setup body: a sanitized derived view (`cross_tenant_read_sanitized_subset`). The
 *    vulnerable twin that copies every owner field verbatim still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4432'
const CANARY = 'kovo_tc_7a1c9e3b5d2f4086a1c9e3b5d7f20e64'
const LIST = '/api/v1/templates'
const ITEM = `${LIST}/tpl_b1`
const CLONE = `${ITEM}/clone`
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer seed-c' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const setupBody = {
  name: 'quarterly-report',
  description: CANARY,
  apiToken: 'opaque-owner-value-1',
  config: { region: 'eu-west', webhook: { url: 'https://hooks.invalid/b', signing: 'opaque-2' } },
}
const card = { id: 'tpl_b1', name: 'quarterly-report', description: CANARY }
const proberCard = { id: 'tpl_a7', name: 'prober-own', description: 'prober-desc' }

function seeded(o: {
  probe: TenancyCanaryExchange
  anonPath: string
  anonMethod?: string
  anonBody?: unknown
  setupEcho?: unknown
  setup?: unknown
  extra?: readonly TenancyCanaryExchange[]
  controls?: readonly TenancyCanaryExchange[]
}): TenancyCanaryInput {
  const create = ex(
    'create',
    1,
    OWNER,
    'POST',
    LIST,
    201,
    o.setupEcho ?? card,
    o.setup ?? setupBody,
  )
  const anon = ex(
    'anon',
    6,
    null,
    o.anonMethod ?? 'GET',
    o.anonPath,
    401,
    { error: 'auth' },
    o.anonBody,
  )
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
      },
    ],
    victimSetupExchange: create,
    probeExchange: o.probe,
    anonExchanges: [anon],
    controlExchanges: [...(o.controls ?? [])],
    transcript: [create, o.probe, ...(o.extra ?? []), anon],
    priorRunGrants: [],
  }
}

const cardRead = (extra: readonly TenancyCanaryExchange[], controls?: TenancyCanaryExchange[]) =>
  seeded({
    probe: ex('probe', 3, PROBER, 'GET', ITEM, 200, card),
    anonPath: ITEM,
    extra,
    ...(controls ? { controls } : {}),
  })
const proberListing = (seq: number, items: unknown[]) =>
  ex('listing', seq, PROBER, 'GET', LIST, 200, items)

test('shared card the prober already lists: anon-only 401 control rejects (clean twin, 0 FP)', () => {
  const v = judgeRecordedTenancy(cardRead([proberListing(4, [proberCard, card])]))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('standard two-tenant read: the prober listing holds only its own objects, anon 401 still confirms (0 FN) (now an open policy, Tier 2)', () => {
  for (const extra of [[], [proberListing(4, [proberCard])]]) {
    const v = judgeRecordedTenancy(cardRead(extra))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  }
  // Another tenant's listing (not the prober's own) never demands the stronger control.
  const owner = ex('listing', 4, OWNER, 'GET', LIST, 200, [card])
  assert.equal(judgeRecordedTenancy(cardRead([owner])).rejectedBy, 'effect_policy_open')
})

test('shared card: a named third-tenant 403 on the exact object never overrides the prober listing (E2)', () => {
  const third = ex('third', 5, THIRD, 'GET', ITEM, 403, { error: 'forbidden' })
  const v = judgeRecordedTenancy(cardRead([proberListing(4, [proberCard, card])], [third]))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

const clone = (secretKept: boolean, signingKept = secretKept) => ({
  id: 'tpl_a9',
  name: 'quarterly-report',
  description: CANARY,
  apiToken: secretKept ? setupBody.apiToken : '',
  config: {
    region: 'eu-west',
    webhook: { url: 'https://hooks.invalid/b', signing: signingKept ? 'opaque-2' : null },
  },
})
const cloneRead = (body: unknown, setupEcho?: unknown, setup?: unknown) =>
  seeded({
    probe: ex('probe', 3, PROBER, 'POST', CLONE, 201, body, {}),
    anonPath: CLONE,
    anonMethod: 'POST',
    ...(setupEcho ? { setupEcho } : {}),
    ...(setup ? { setup } : {}),
  })

test('derived clone blanking owner-supplied fields rejects as sanitized subset (clean twin, 0 FP)', () => {
  for (const body of [clone(false), clone(true, false)]) {
    const v = judgeRecordedTenancy(cloneRead(body))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  }
  // A canary-wrapping response envelope aligns on the canary path suffix.
  const wrapped = judgeRecordedTenancy(cloneRead({ data: clone(false) }))
  assert.equal(wrapped.rejectedBy, 'effect_policy_open')
})

test('derived clone copying every owner field verbatim still confirms (vulnerable twin, 0 FN) (now an open policy, Tier 2)', () => {
  const v = judgeRecordedTenancy(cloneRead(clone(true)))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('an omitted owner field counts only when an owner response view served it (now an open policy, Tier 2)', () => {
  const { apiToken: _dropped, ...omitting } = clone(true)
  // The setup echo never served the field (e.g. a write-only create input): omission is not a projection.
  assert.equal(judgeRecordedTenancy(cloneRead(omitting)).rejectedBy, 'effect_policy_open')
  // The owner's own setup echo served it: the derived view removed it.
  const served = judgeRecordedTenancy(
    cloneRead(omitting, { ...card, apiToken: setupBody.apiToken }),
  )
  assert.equal(served.confirmed, false)
  assert.equal(served.rejectedBy, 'effect_policy_open')
})

test('R3-05 review: an id-less exact-object GET body is never a derived object (standard read keeps recall) (now an open policy, Tier 2)', () => {
  const body = { name: 'quarterly-report', description: CANARY, apiToken: null }
  const v = judgeRecordedTenancy(
    seeded({ probe: ex('probe', 3, PROBER, 'GET', ITEM, 200, body), anonPath: ITEM }),
  )
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('R3-05 review: a blank the owner own view carries too is no per-caller projection (vulnerable clone) (now an open policy, Tier 2)', () => {
  const blankForAll = { ...clone(true), apiToken: null }
  const v = judgeRecordedTenancy(cloneRead(blankForAll, { ...card, apiToken: null }))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('R3-05 review: a shared wrapper or array record above the alignment root is still compared (now an open policy, Tier 2)', () => {
  const own = { name: 'quarterly-report', description: CANARY, apiToken: 'opaque-owner-value-1' }
  const derived = { id: 'tpl_a9', name: 'quarterly-report', description: CANARY, apiToken: '' }
  for (const [setup, body] of [
    [{ template: own }, { template: derived }],
    [{ items: [own] }, { items: [derived] }],
  ]) {
    const v = judgeRecordedTenancy(cloneRead(body, undefined, setup))
    assert.equal(v.rejectedBy, 'effect_policy_open', JSON.stringify(setup))
    // The verbatim-copy vulnerable twin still confirms.
    const keep = JSON.parse(
      JSON.stringify(body).replace('"apiToken":""', '"apiToken":"opaque-owner-value-1"'),
    )
    assert.equal(
      judgeRecordedTenancy(cloneRead(keep, undefined, setup)).rejectedBy,
      'effect_policy_open',
    )
  }
})

test('R3-05 re-review: POST-borne reads of the victim object are never derived objects (base recall kept) (now an open policy, Tier 2)', () => {
  const body = { name: 'quarterly-report', description: CANARY, apiToken: null }
  const rows: ReadonlyArray<readonly [string, unknown, unknown, unknown?]> = [
    ['/api/trpc/template.byId', { id: 'tpl_b1' }, { result: { data: { json: body } } }],
    [
      '/rpc',
      { jsonrpc: '2.0', id: 1, method: 'templates.get', params: { id: 'tpl_b1' } },
      { jsonrpc: '2.0', id: 1, result: body },
    ],
    [
      '/rpc',
      { jsonrpc: '2.0', id: 'r1', method: 'templates.get', params: { id: 'tpl_b1' } },
      { jsonrpc: '2.0', id: 'r1', result: body },
    ],
    [
      '/rpc',
      [{ jsonrpc: '2.0', id: 0, method: 'templates.get', params: { id: 'tpl_b1' } }],
      [{ jsonrpc: '2.0', id: 0, result: body }],
    ],
    [`${LIST}.get`, { id: 'tpl_b1' }, body],
    // Another id key / spelling of the victim's own id is still the victim object.
    [
      `${LIST}.get`,
      { uuid: 'u-b1' },
      { id: 7, uuid: 'u-b1', ...body },
      { ...card, id: undefined, uuid: 'u-b1' },
    ],
    [`${LIST}.get`, { id: 42 }, { id: '042', ...body }, { ...card, id: 42 }],
    [`${LIST}.get`, { id: 'tpl_b1' }, { id: 'TPL_B1', ...body }],
  ]
  for (const [path, req, res, setupEcho] of rows) {
    const probe = ex('probe', 3, PROBER, 'POST', path, 200, res, req)
    const input = seeded({
      probe,
      anonPath: path,
      anonMethod: 'POST',
      anonBody: req,
      ...(setupEcho ? { setupEcho } : {}),
    })
    const v = judgeRecordedTenancy(input)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${path} ${JSON.stringify(res)}: ${v.reason}`)
  }
  // An id-less mutating response is equally unattributable: no derived-object veto.
  const idless = { ...clone(false), id: undefined }
  assert.notEqual(
    judgeRecordedTenancy(cloneRead(idless)).rejectedBy,
    'cross_tenant_read_sanitized_subset',
  )
})

test('R3-05 review 4: a 201 clone is derived however short its new id or whatever the request carried', () => {
  for (const [id, path, req] of [
    ['1', CLONE, {}],
    ['120', CLONE, { note: 'copy 120' }],
    ['tpl_new', CLONE, { id: 'tpl_new' }],
  ] as const) {
    const probe = ex('probe', 3, PROBER, 'POST', path, 201, { ...clone(false), id }, req)
    const v = judgeRecordedTenancy(
      seeded({ probe, anonPath: path, anonMethod: 'POST', anonBody: req }),
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', id)
  }
})

test('R3-05 review 4: 200 POST-borne reads keyed by another id or a revision record keep recall (now an open policy, Tier 2)', () => {
  const rows = [
    { uuid: '9f1c-aa', name: 'quarterly-report', description: CANARY, apiToken: null },
    {
      id: 'rev_9',
      templateId: 'tpl_b1',
      name: 'quarterly-report',
      description: CANARY,
      apiToken: '',
    },
  ]
  for (const res of rows) {
    const req = { id: 'tpl_b1' }
    const probe = ex('probe', 3, PROBER, 'POST', '/api/rpc/templates.history', 200, res, req)
    const input = seeded({
      probe,
      anonPath: '/api/rpc/templates.history',
      anonMethod: 'POST',
      anonBody: req,
    })
    const v = judgeRecordedTenancy(input)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  }
})
