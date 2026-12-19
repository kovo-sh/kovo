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
    requestHeaders: {
      authorization: 'Bearer tok-other',
      'accept-language': 'en',
      'x-original-url': '/public/report',
    },
  })
  const res = evaluate([ctrl, extra], 'header_normalization')
  assert.equal(res.confirmed, false, res.reason)
  const ctrlAuth = entry('pd-ctrl', 'control', 403, '/admin/report', 1_000, {
    requestHeaders: { authorization: 'Bearer tok-1', 'accept-language': 'en' },
  })
  const rotated = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: {
      authorization: 'Bearer tok-2',
      'accept-language': 'en',
      'x-original-url': '/public/report',
    },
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
    requestHeaders: { 'accept-language': 'en', 'x-original-url': '/public/report' },
  })
  const res = evaluate([seen, ctrl, omits], 'header_normalization')
  assert.equal(res.confirmed, false, res.reason)
  const keeps = entry('pd-probe', 'probe', 200, '/admin/report', 2_000, {
    requestHeaders: {
      'x-tenant-id': 'org-b',
      'accept-language': 'en',
      'x-original-url': '/public/report',
    },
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

// QA 00a3229a9: an object selected by a control header binds like the URL and the body.
test('a header_normalization probe that names another object in a control header never confirms', () => {
  const doc = (
    id: string,
    arm: ImpactStep['arm'],
    status: number,
    ts: number,
    h: Record<string, string>,
  ) => entry(id, arm, status, '/api/doc', ts, { requestHeaders: h })
  const ctrl = doc('pd-ctrl', 'control', 403, 1_000, { 'x-doc-id': 'Doc41' })
  const variants: Array<Record<string, string>> = [
    { 'x-doc-id': 'Doc42' },
    { 'x-doc-id': 'doc41' },
    { 'x-doc-id': 'Doc41, Doc42' },
    {},
  ]
  for (const h of variants) {
    const res = evaluate([ctrl, doc('pd-probe', 'probe', 200, 2_000, h)], 'header_normalization')
    assert.equal(res.confirmed, false, `${JSON.stringify(h)}: ${res.reason}`)
  }
  const keeps = doc('pd-probe', 'probe', 200, 2_000, {
    'X-Doc-Id': ' Doc41,Doc41',
    'x-original-url': '/api/doc',
  })
  const twin = evaluate([ctrl, keeps], 'header_normalization')
  assert.equal(twin.confirmed, true, twin.reason)
})

// R3-05 independent review of QA 00a3229a9: tenant list extension, mixed tenant+object headers, duplicate case keys,
// probe-only headers on non-header differentials, empty/reordered list tokens, and host/accept selector changes.
test('a tenant selector list extension, duplicate case key, or mixed tenant+object mutation never confirms', () => {
  const victim = { ...ACTOR, handle: 'member_b', tenant: 'org-b' }
  const seen = entry('pd-victim', 'control', 200, '/api/me', 500, { actor: victim })
  const req = (
    id: string,
    arm: ImpactStep['arm'],
    status: number,
    ts: number,
    h: Record<string, string>,
  ) => entry(id, arm, status, '/api/reports', ts, { requestHeaders: h })
  const ctrlTenant = req('pd-ctrl', 'control', 403, 1_000, { 'x-tenant-id': 'org-b' })
  const badTenants: Array<Record<string, string>> = [
    { 'x-tenant-id': 'org-a, org-b' },
    { 'x-tenant-id': 'org-b, org-a' },
    { 'x-tenant-id': ',org-b' },
    { 'x-tenant-id': 'org-a', 'X-Tenant-Id': 'org-b' },
  ]
  for (const h of badTenants) {
    const res = evaluate(
      [seen, ctrlTenant, req('pd-probe', 'probe', 200, 2_000, h)],
      'header_normalization',
    )
    assert.equal(res.confirmed, false, `${JSON.stringify(h)}: ${res.reason}`)
  }
  const tenantFold = req('pd-probe', 'probe', 200, 2_000, { 'x-tenant-id': 'org-b, ORG-B' })
  assert.equal(evaluate([seen, ctrlTenant, tenantFold], 'header_normalization').confirmed, true)

  const ctrlMixed = req('pd-ctrl', 'control', 403, 1_000, { 'x-scope': 'org-b, Doc41' })
  for (const h of [
    { 'x-scope': 'org-b, doc41' },
    { 'x-scope': 'org-b, Doc41, Doc42' },
    { 'x-scope': 'Doc41, org-b' },
  ]) {
    const res = evaluate(
      [seen, ctrlMixed, req('pd-probe', 'probe', 200, 2_000, h)],
      'header_normalization',
    )
    assert.equal(res.confirmed, false, `${JSON.stringify(h)}: ${res.reason}`)
  }
  const ctrlDupMixed = req('pd-ctrl', 'control', 403, 1_000, {
    'X-Scope': 'org-b',
    'x-scope': 'Doc41',
  })
  assert.equal(
    evaluate(
      [seen, ctrlDupMixed, req('pd-probe', 'probe', 200, 2_000, { 'x-scope': 'Doc42' })],
      'header_normalization',
    ).confirmed,
    false,
  )
  const mixedTwin = req('pd-probe', 'probe', 200, 2_000, { 'x-scope': 'ORG-B, Doc41' })
  assert.equal(evaluate([seen, ctrlMixed, mixedTwin], 'header_normalization').confirmed, true)
})

test('non-header differentials reject probe-added object-selector headers', () => {
  const pathCtrl = entry('pd-ctrl', 'control', 403, '/api/doc', 1_000, { requestHeaders: {} })
  const pathProbe = entry('pd-probe', 'probe', 200, '/api/./doc', 2_000, {
    requestHeaders: { 'x-doc-id': 'Doc42' },
  })
  assert.equal(evaluate([pathCtrl, pathProbe], 'path_normalization').confirmed, false)

  const ctcCtrl = post('pd-ctrl', 'control', 403, 1_000, { view: 'summary' }, JSON_CT)
  const ctcProbe = post(
    'pd-probe',
    'probe',
    200,
    2_000,
    { view: 'summary' },
    { ...TEXT_CT, 'x-doc-id': 'Doc42' },
  )
  assert.equal(evaluate([ctcCtrl, ctcProbe], 'content_type_confusion').confirmed, false)

  const dupCtrl = post('pd-ctrl', 'control', 403, 1_000, '{"view":"summary"}', JSON_CT)
  const dupProbe = post('pd-probe', 'probe', 200, 2_000, '{"view":"summary","view":"summary"}', {
    ...JSON_CT,
    'x-doc-id': 'Doc42',
  })
  assert.equal(evaluate([dupCtrl, dupProbe], 'duplicate_json_key').confirmed, false)
})

test('empty comma tokens, token reordering, and host/accept selector changes never confirm', () => {
  const req = (
    id: string,
    arm: ImpactStep['arm'],
    status: number,
    ts: number,
    h: Record<string, string>,
    path = '/api/doc',
  ) => entry(id, arm, status, path, ts, { requestHeaders: h })
  const ctrlSingle = req('pd-ctrl', 'control', 403, 1_000, { 'x-doc-id': 'Doc41' })
  for (const v of [',Doc41', 'Doc41,']) {
    const res = evaluate(
      [ctrlSingle, req('pd-probe', 'probe', 200, 2_000, { 'x-doc-id': v })],
      'header_normalization',
    )
    assert.equal(res.confirmed, false, `${v}: ${res.reason}`)
  }
  const ctrlPair = req('pd-ctrl', 'control', 403, 1_000, { 'x-doc-id': 'Doc41, Doc42' })
  for (const v of ['Doc42, Doc41', 'Doc41, Doc42, Doc41']) {
    const res = evaluate(
      [ctrlPair, req('pd-probe', 'probe', 200, 2_000, { 'x-doc-id': v })],
      'header_normalization',
    )
    assert.equal(res.confirmed, false, `${v}: ${res.reason}`)
  }
  const pairRepeat = req('pd-probe', 'probe', 200, 2_000, { 'x-doc-id': 'Doc41, Doc41, Doc42' })
  assert.equal(evaluate([ctrlPair, pairRepeat], 'header_normalization').confirmed, true)

  const ctrlHost = req('pd-ctrl', 'control', 403, 1_000, { host: 'org-b.app.local' })
  const probeHost = req('pd-probe', 'probe', 200, 2_000, { host: 'org-a.app.local' }, '/api/./doc')
  assert.equal(evaluate([ctrlHost, probeHost], 'path_normalization').confirmed, false)
  const ctrlAccept = req('pd-ctrl', 'control', 403, 1_000, { accept: 'text/html' })
  const probeAccept = req('pd-probe', 'probe', 200, 2_000, {
    accept: 'application/json',
    'x-original-url': '/api/doc',
  })
  assert.equal(evaluate([ctrlAccept, probeAccept], 'header_normalization').confirmed, false)
  const sameHostAccept = req('pd-probe', 'probe', 200, 2_000, {
    host: 'org-b.app.local',
    'x-original-url': '/api/doc',
  })
  assert.equal(evaluate([ctrlHost, sameHostAccept], 'header_normalization').confirmed, true)
})

// R3-05 round-2 independent review of QA 00a3229a9: dirty/repeated or duplicate-key controls cleaned on the probe,
// wrong-cased tenant controls fixed on the probe, non-header header mutations, and empty/duplicate custody headers.
test('dirty repeated-token, duplicate-key, or wrong-cased control headers cleaned on probe never confirm', () => {
  const req = (
    id: string,
    arm: ImpactStep['arm'],
    status: number,
    ts: number,
    h: Record<string, string>,
    path = '/api/doc',
    actor = ACTOR,
  ) => entry(id, arm, status, path, ts, { requestHeaders: h, actor })

  const dirtyDoc = req('pd-ctrl', 'control', 403, 1_000, { 'x-doc-id': 'Doc41, Doc41' })
  const cleanDoc = req('pd-probe', 'probe', 200, 2_000, { 'x-doc-id': 'Doc41' })
  assert.equal(evaluate([dirtyDoc, cleanDoc], 'header_normalization').confirmed, false)

  const dupKeyDoc = req('pd-ctrl', 'control', 403, 1_000, {
    'x-doc-id': 'Doc41',
    'X-Doc-Id': 'Doc41',
  })
  assert.equal(evaluate([dupKeyDoc, cleanDoc], 'header_normalization').confirmed, false)

  const emptyPair = req('pd-ctrl', 'control', 403, 1_000, { 'x-doc-id': ',' })
  const emptySingle = req('pd-probe', 'probe', 200, 2_000, { 'x-doc-id': '' })
  assert.equal(evaluate([emptyPair, emptySingle], 'header_normalization').confirmed, false)

  const wrongCaseOwn = req('pd-ctrl', 'control', 403, 1_000, { 'x-tenant-id': 'ORG-A' })
  const canonicalOwn = req('pd-probe', 'probe', 200, 2_000, { 'x-tenant-id': 'org-a' })
  assert.equal(evaluate([wrongCaseOwn, canonicalOwn], 'header_normalization').confirmed, false)

  const mixedActor = { ...ACTOR, tenant: 'OrgA' }
  const wrongMixed = req(
    'pd-ctrl',
    'control',
    403,
    1_000,
    { 'x-tenant-id': 'orga' },
    '/api/doc',
    mixedActor,
  )
  const rightMixed = req(
    'pd-probe',
    'probe',
    200,
    2_000,
    { 'x-tenant-id': 'OrgA' },
    '/api/doc',
    mixedActor,
  )
  assert.equal(evaluate([wrongMixed, rightMixed], 'header_normalization').confirmed, false)
  const recasedMixed = req(
    'pd-probe',
    'probe',
    200,
    2_000,
    { 'x-tenant-id': 'ORGA' },
    '/api/doc',
    mixedActor,
  )
  assert.equal(
    evaluate(
      [
        req('pd-ctrl', 'control', 403, 1_000, { 'x-tenant-id': 'OrgA' }, '/api/doc', mixedActor),
        recasedMixed,
      ],
      'header_normalization',
    ).confirmed,
    true,
  )
})

test('non-header differentials bind headers verbatim and custody headers reject duplicates or empty arms', () => {
  const req = (
    id: string,
    arm: ImpactStep['arm'],
    status: number,
    ts: number,
    h: Record<string, string>,
    path = '/api/doc',
  ) => entry(id, arm, status, path, ts, { requestHeaders: h })

  const ctrlCase = req('pd-ctrl', 'control', 403, 1_000, { 'x-tenant-id': 'ORG-A' })
  const probePath = req('pd-probe', 'probe', 200, 2_000, { 'x-tenant-id': 'org-a' }, '/api/./doc')
  assert.equal(evaluate([ctrlCase, probePath], 'path_normalization').confirmed, false)

  const ctrlOne = req('pd-ctrl', 'control', 403, 1_000, { 'x-doc-id': 'Doc41' })
  const probeRepeat = req(
    'pd-probe',
    'probe',
    200,
    2_000,
    { 'x-doc-id': 'Doc41, Doc41' },
    '/api/./doc',
  )
  assert.equal(evaluate([ctrlOne, probeRepeat], 'path_normalization').confirmed, false)

  const dupAuthCtrl = req('pd-ctrl', 'control', 403, 1_000, {
    authorization: 'Bearer tok-a',
    Authorization: 'Bearer tok-b',
  })
  const cleanAuthProbe = req(
    'pd-probe',
    'probe',
    200,
    2_000,
    { authorization: 'Bearer tok-a' },
    '/api/./doc',
  )
  assert.equal(evaluate([dupAuthCtrl, cleanAuthProbe], 'path_normalization').confirmed, false)

  const emptyCsrfCtrl = req('pd-ctrl', 'control', 403, 1_000, { 'x-csrf-token': '' })
  const validCsrfProbe = req(
    'pd-probe',
    'probe',
    200,
    2_000,
    { 'x-csrf-token': 'tok-ok' },
    '/api/./doc',
  )
  assert.equal(evaluate([emptyCsrfCtrl, validCsrfProbe], 'path_normalization').confirmed, false)
})
