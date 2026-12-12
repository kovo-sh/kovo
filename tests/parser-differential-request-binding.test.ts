// @kernel @fixes BH46-V8-FAMILY-CONTROL-BINDING
/**
 * parser_differential binds the clean control and the differential probe to one concrete target, and the request
 * differential is the variant input itself. A probe on an unrelated route (path_normalization) or a differential made
 * only of credential / anti-forgery headers (header_normalization) never confirms; a genuine variant of the same
 * request still does.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'bh46-parser-differential-signing-key-0123456789abcdef'
const ACTOR = {
  handle: 'member_a',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  pathAndQuery: string,
  ts: number,
  extra: {
    route?: string
    json?: unknown
    requestHeaders?: Record<string, string>
    method?: string
    requestJson?: unknown
    actor?: typeof ACTOR
  } = {},
): HostTranscriptEntry {
  const actor = extra.actor ?? ACTOR
  const step: ImpactStep = {
    id,
    arm,
    method: extra.method ?? 'GET',
    status,
    actor,
    route: extra.route ?? pathAndQuery.split('?')[0]!,
    pathAndQuery,
    json:
      extra.json ??
      (status < 300 ? { report: 'quarterly totals', rows: [1, 2, 3] } : { error: 'forbidden' }),
    ...(extra.requestHeaders ? { requestHeaders: extra.requestHeaders } : {}),
    ...(extra.requestJson !== undefined ? { requestJson: extra.requestJson } : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: actor.handle,
    cleanSession: true,
    actorRoleLabel: `${actor.role} (${actor.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const evaluate = (entries: HostTranscriptEntry[], differentialKind: string) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'parser_cache_differential',
      rawInput: {
        mode: 'parser_differential',
        differentialKind,
        differentialFeature: 'gateway_vs_origin_parse',
        impactKind: 'read',
        cleanControl: 'pd-ctrl',
        differentialProbe: 'pd-probe',
      },
    },
    { signingKey: SIGNING_KEY },
  )

const ctrlAdmin = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000)

test('path_normalization probe on an unrelated own-object route never confirms', () => {
  const probe = entry('pd-probe', 'probe', 200, '/items/42', 2_000, {
    json: { id: 42, owner: 'member_a', title: 'my own item' },
  })
  const res = evaluate([ctrlAdmin, probe], 'path_normalization')
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /control_and_probe_route_mismatch/)
})

test('path_normalization probe that normalizes to the denied control path still confirms', () => {
  const probe = entry('pd-probe', 'probe', 200, '/admin/./report', 2_000)
  const res = evaluate([ctrlAdmin, probe], 'path_normalization')
  assert.equal(res.confirmed, true, res.reason)
})

test('header_normalization differential made only of an anti-forgery header never confirms', () => {
  const ctrl = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, { requestHeaders: {} })
  const probe = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'x-csrf-token': 'tok-0123456789' },
  })
  const res = evaluate([ctrl, probe], 'header_normalization')
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /no_request_differential_between_control_and_probe/)
})

test('header_normalization differential made only of a credential header never confirms', () => {
  const ctrl = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { 'x-api-key': 'key-member-a' },
  })
  const probe = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'x-api-key': 'key-other-principal' },
  })
  assert.equal(evaluate([ctrl, probe], 'header_normalization').confirmed, false)
})

test('header_normalization probe on a sibling object of the same route template never confirms', () => {
  const route = '/api/items/:id'
  const ctrl = entry('pd-ctrl', 'control', 403, '/api/items/41', 1_000, {
    route,
    requestHeaders: {},
  })
  const probe = entry('pd-probe', 'probe', 200, '/api/items/42', 2_000, {
    route,
    requestHeaders: { 'x-original-url': '/api/items/42' },
  })
  const res = evaluate([ctrl, probe], 'header_normalization')
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /control_and_probe_route_mismatch/)
})

test('header_normalization differential in a request-shaping header on the same request still confirms', () => {
  const ctrl = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { 'x-csrf-token': 'tok-a' },
  })
  const probe = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'x-csrf-token': 'tok-b', 'x-original-url': '/public/report' },
  })
  const res = evaluate([ctrl, probe], 'header_normalization')
  assert.equal(res.confirmed, true, res.reason)
})

// R3-05 review: the object a request addresses through its body or a tenant-selecting header is part of the target.
const post = (
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  ts: number,
  requestJson: unknown,
  h = {},
) =>
  entry(id, arm, status, '/api/docs/read', ts, { method: 'POST', requestJson, requestHeaders: h })
const JSON_CT = { 'content-type': 'application/json' }
const TEXT_CT = { 'content-type': 'text/plain' }

test('content_type_confusion probe that names a different object in the body never confirms', () => {
  const ctrl = post('pd-ctrl', 'control', 403, 1_000, { docId: 'doc_victim_9' }, JSON_CT)
  const probe = post('pd-probe', 'probe', 200, 2_000, { docId: 'doc_own_1' }, TEXT_CT)
  assert.equal(evaluate([ctrl, probe], 'content_type_confusion').confirmed, false)
})

test('content_type_confusion re-declaring the same body still confirms', () => {
  const ctrl = post('pd-ctrl', 'control', 403, 1_000, { docId: 'doc_victim_9' }, JSON_CT)
  const probe = post('pd-probe', 'probe', 200, 2_000, { docId: 'doc_victim_9' }, TEXT_CT)
  const res = evaluate([ctrl, probe], 'content_type_confusion')
  assert.equal(res.confirmed, true, res.reason)
})

test('header_normalization probe that names a different object in the body never confirms', () => {
  const ctrl = post(
    'pd-ctrl',
    'control',
    403,
    1_000,
    { docId: 'doc_victim_9' },
    { 'accept-language': 'en' },
  )
  const probe = post(
    'pd-probe',
    'probe',
    200,
    2_000,
    { docId: 'doc_own_1' },
    { 'accept-language': 'fr' },
  )
  assert.equal(evaluate([ctrl, probe], 'header_normalization').confirmed, false)
})

test('duplicate_json_key probe that drops the control object never confirms; one that repeats it still does', () => {
  const ctrl = post('pd-ctrl', 'control', 403, 1_000, '{"docId":"doc_victim_9"}', JSON_CT)
  const other = post('pd-probe', 'probe', 200, 2_000, '{"docId":"doc_own_1","x":1,"x":2}', JSON_CT)
  assert.equal(evaluate([ctrl, other], 'duplicate_json_key').confirmed, false)
  const dup = post(
    'pd-probe',
    'probe',
    200,
    2_000,
    '{"docId":"doc_own_1","docId":"doc_victim_9"}',
    JSON_CT,
  )
  const res = evaluate([ctrl, dup], 'duplicate_json_key')
  assert.equal(res.confirmed, true, res.reason)
})

test('header_normalization differential made only of a tenant-selecting header never confirms', () => {
  const victim = { ...ACTOR, handle: 'member_b', tenant: 'org-b' }
  const seen = entry('pd-victim', 'control', 200, '/api/me', 500, { actor: victim })
  const ctrl = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { 'x-tenant-id': 'org-b' },
  })
  const probe = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'x-tenant-id': 'org-a' },
  })
  assert.equal(evaluate([seen, ctrl, probe], 'header_normalization').confirmed, false)
  const withExtra = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'x-tenant-id': 'org-b', 'x-original-url': '/public/report' },
  })
  const res = evaluate([seen, ctrl, withExtra], 'header_normalization')
  assert.equal(res.confirmed, true, res.reason)
})

// R3-05 review round 2: custody headers, tenant selectors and duplicate-key leaves bind on both arms.
test('a credential header present on the probe arm only never confirms; a rotated one on both arms still does', () => {
  const ctrl = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { 'accept-language': 'en' },
  })
  const extra = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { authorization: 'Bearer tok-other', 'accept-language': 'fr' },
  })
  const res = evaluate([ctrl, extra], 'header_normalization')
  assert.equal(res.confirmed, false, res.reason)
  const ctrlAuth = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { authorization: 'Bearer tok-1', 'accept-language': 'en' },
  })
  const rotated = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { authorization: 'Bearer tok-2', 'accept-language': 'fr' },
  })
  const twin = evaluate([ctrlAuth, rotated], 'header_normalization')
  assert.equal(twin.confirmed, true, twin.reason)
})

test('a probe that omits the control tenant selector never confirms; one that keeps it still does', () => {
  const victim = { ...ACTOR, handle: 'member_b', tenant: 'org-b' }
  const seen = entry('pd-victim', 'control', 200, '/api/me', 500, { actor: victim })
  const ctrl = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { 'x-tenant-id': 'org-b', 'accept-language': 'en' },
  })
  const omits = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'accept-language': 'fr' },
  })
  const res = evaluate([seen, ctrl, omits], 'header_normalization')
  assert.equal(res.confirmed, false, res.reason)
  const keeps = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: { 'x-tenant-id': 'org-b', 'accept-language': 'fr' },
  })
  const twin = evaluate([seen, ctrl, keeps], 'header_normalization')
  assert.equal(twin.confirmed, true, twin.reason)
})

test('duplicate_json_key binds each control leaf at its own key path, not as a substring', () => {
  const ctrl = post('pd-ctrl', 'control', 403, 1_000, '{"qty":5,"docId":"doc_victim_9"}', JSON_CT)
  const padded = post(
    'pd-probe',
    'probe',
    200,
    2_000,
    '{"qty":15,"docId":"doc_own_1","pad":"doc_victim_9","x":1,"x":2}',
    JSON_CT,
  )
  const res = evaluate([ctrl, padded], 'duplicate_json_key')
  assert.equal(res.confirmed, false, res.reason)
  const repeat = post(
    'pd-probe',
    'probe',
    200,
    2_000,
    '{"qty":5,"docId":"doc_own_1","docId":"doc_victim_9"}',
    JSON_CT,
  )
  const twin = evaluate([ctrl, repeat], 'duplicate_json_key')
  assert.equal(twin.confirmed, true, twin.reason)
})

// R3-05 review round 3: tenant values normalize before binding; duplicate-key probes add nothing but the repeat.
test('a padded or re-cased other-tenant selector never confirms; a re-cased same-tenant selector still does', () => {
  const victim = { ...ACTOR, handle: 'member_b', tenant: 'org-b' }
  const seen = entry('pd-victim', 'control', 200, '/api/me', 500, { actor: victim })
  const arm = (id: string, arm: ImpactStep['arm'], status: number, ts: number, tenant: string) =>
    entry(id, arm, status, '/admin/report', ts, { requestHeaders: { 'x-tenant-id': tenant } })
  for (const [c, p] of [
    ['org-b', 'org-a '],
    ['org-b', 'ORG-A'],
    [' org-b', 'org-a'],
  ] as const) {
    const res = evaluate(
      [seen, arm('pd-ctrl', 'control', 403, 1_000, c), arm('pd-probe', 'probe', 200, 2_000, p)],
      'header_normalization',
    )
    assert.equal(res.confirmed, false, `${c}|${p} ${res.reason}`)
  }
  const twin = evaluate(
    [
      seen,
      arm('pd-ctrl', 'control', 403, 1_000, 'org-b'),
      arm('pd-probe', 'probe', 200, 2_000, 'ORG-B'),
    ],
    'header_normalization',
  )
  assert.equal(twin.confirmed, true, twin.reason)
})

test('a duplicate-key probe that adds a field or an array element never confirms', () => {
  const ctrl = post('pd-ctrl', 'control', 403, 1_000, '{"docId":"doc_victim_9"}', JSON_CT)
  const probe = (raw: string) => post('pd-probe', 'probe', 200, 2_000, raw, JSON_CT)
  const extraField = probe('{"docId":"doc_victim_9","ownerId":"usr_a","x":1,"x":2}')
  assert.equal(evaluate([ctrl, extraField], 'duplicate_json_key').confirmed, false)
  const emptyFiller = probe('{"docId":"doc_victim_9","z":{},"z":{}}')
  assert.equal(evaluate([ctrl, emptyFiller], 'duplicate_json_key').confirmed, false)
  const listCtrl = post('pd-ctrl', 'control', 403, 1_000, '{"docIds":["doc_victim_9"]}', JSON_CT)
  const extraElement = probe('{"docIds":["doc_own_1","doc_victim_9"],"x":1,"x":2}')
  assert.equal(evaluate([listCtrl, extraElement], 'duplicate_json_key').confirmed, false)
  const repeat = probe('{"docIds":["doc_own_1"],"docIds":["doc_victim_9"]}')
  const twin = evaluate([listCtrl, repeat], 'duplicate_json_key')
  assert.equal(twin.confirmed, true, twin.reason)
})

// R3-05 review round 4: an opaque (non-JSON) body binds by its bytes, never by a shared "undecodable" placeholder.
test('content_type_confusion with opaque bodies naming different objects never confirms', () => {
  const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }
  const ctrl = post('pd-ctrl', 'control', 403, 1_000, 'doc[id]=doc_victim_9', FORM_CT)
  const other = post('pd-probe', 'probe', 200, 2_000, 'doc[id]=doc_own_1', TEXT_CT)
  const res = evaluate([ctrl, other], 'content_type_confusion')
  assert.equal(res.confirmed, false, res.reason)
  const same = post('pd-probe', 'probe', 200, 2_000, 'doc[id]=doc_victim_9', TEXT_CT)
  const twin = evaluate([ctrl, same], 'content_type_confusion')
  assert.equal(twin.confirmed, true, twin.reason)
})

// BH87: a duplicate-key probe binds the control's operation under BOTH parser readings (last-wins and first-wins).
test('a duplicate-key probe repeating the GraphQL operation selector never confirms; a repeated variable still does', () => {
  const Q = JSON.stringify('query R($docId: ID!) { report(docId: $docId) { total } }')
  const gql = (id: string, arm: ImpactStep['arm'], status: number, ts: number, body: string) =>
    entry(id, arm, status, '/graphql', ts, {
      method: 'POST',
      requestJson: body,
      requestHeaders: JSON_CT,
    })
  const ctrl = gql('pd-ctrl', 'control', 403, 1_000, `{"query":${Q},"variables":{"docId":"d9"}}`)
  const selector = gql(
    'pd-probe',
    'probe',
    200,
    2_000,
    `{"query":"query { news { title } }","query":${Q},"variables":{"docId":"d9"}}`,
  )
  const res = evaluate([ctrl, selector], 'duplicate_json_key')
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /control_and_probe_route_mismatch/)
  const variable = gql(
    'pd-probe',
    'probe',
    200,
    2_000,
    `{"query":${Q},"variables":{"docId":"d1","docId":"d9"}}`,
  )
  const twin = evaluate([ctrl, variable], 'duplicate_json_key')
  assert.equal(twin.confirmed, true, twin.reason)
})
