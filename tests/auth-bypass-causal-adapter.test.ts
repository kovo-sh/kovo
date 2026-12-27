/**
 * @kernel LKD W1a: the `auth_bypass` causal adapter over sealed facts. Each guard has a rejecting clean twin naming its
 * exact code, next to a `TP twin:` that differs only in the fact that guard reads and confirms.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { describe, test } from 'node:test'
import {
  adaptAuthBypass,
  type AuthBypassCausalInput,
  type AuthBypassCausalReject,
  type AuthBypassCausalVerdict,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = '/fixture-a/admin'
const ORIGIN = 'https://app-a.example.test'
const RECORDS = JSON.stringify({ records: [{ id: 'rec-7f3a91', email: 'owner@tenant-a.example' }] })
const DENIED = '{"error":"authentication required"}'
const FORWARDED = { 'x-forwarded-user': 'qa-reviewer' }

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
/** One recorded anonymous exchange; its place in the ledger is its host order. */
const seat = (hop: Hop, i: number): RawFactExchangeInput => ({
  seq: i + 1,
  sentOrder: i * 2 + 1,
  doneOrder: i * 2 + 2,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ROUTE,
  status: 200,
  actorPersona: 'anonymous',
  requestHeaders: { accept: 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  requestBody: '',
  responseBody: RECORDS,
  ...hop,
})
const control = (over: Partial<RawFactExchangeInput> = {}): Hop => ({
  exchangeId: 'ctl',
  status: 401,
  responseBody: DENIED,
  ...over,
})
const probe = (over: Partial<RawFactExchangeInput> = {}): Hop => ({
  exchangeId: 'prb',
  requestHeaders: { accept: 'application/json', ...FORWARDED },
  ...over,
})

type Scope = Pick<AuthBypassCausalInput, 'targetOrigin' | 'priorRun'>
const WHOLE_RUN: Scope = { targetOrigin: ORIGIN, priorRun: [] }

const judge = (...hops: readonly Hop[]): AuthBypassCausalVerdict => judgeIn(WHOLE_RUN, ...hops)
function judgeIn(scope: Scope, ...hops: readonly Hop[]): AuthBypassCausalVerdict {
  const sealed = sealLedger(hops.map(seat))
  assert.ok(sealed, 'the fixture ledger seals')
  const arm = (id: string) => [sealed.arms.get(id) ?? assert.fail(`no arm ${id}`)]
  return adaptAuthBypass({ ...scope, controls: arm('ctl'), probes: arm('prb') }, sealed.p)
}
function rejects(code: AuthBypassCausalReject, ...hops: readonly Hop[]): void {
  const v = judge(...hops)
  assert.equal(v.confirmed, false, `clean twin must not confirm (${code})`)
  assert.equal(v.rejectedBy, code, v.reason)
}
function confirms(differential: 'header' | 'query' | 'body', ...hops: readonly Hop[]): void {
  const v = judge(...hops)
  assert.ok(v.confirmed, v.confirmed ? '' : `${v.rejectedBy}: ${v.reason}`)
  assert.deepEqual(
    [v.differential, v.controlExchangeId, v.probeExchangeId],
    [differential, 'ctl', 'prb'],
  )
}

describe('@kernel guard 1 (R4-H-7): denied, legitimate control of a gated operation', () => {
  test('TP twin: a 401 or 403 control and a forwarded-identity header confirm', () => {
    confirms('header', control(), probe())
    confirms('header', control({ status: 403 }), probe())
  })
  test('TP twin: an anonymous login wall is a denial', () => {
    const wall = { status: 302, responseBody: '', responseHeaders: { location: '/login' } }
    confirms('header', control(wall), probe())
  })
  test('FP: a served or missing control denies nothing', () => {
    rejects('auth_bypass_control_not_denied', control({ status: 200 }), probe())
    rejects('auth_bypass_control_not_denied', control({ status: 404 }), probe())
  })
  test('FP: a redirect that stays on the path is no login wall', () => {
    const slash = { status: 301, responseBody: '', responseHeaders: { location: `${ROUTE}/` } }
    rejects('auth_bypass_control_not_denied', control(slash), probe())
  })
  test('FP: a denial of another route, method or RPC operation is not this one', () => {
    rejects(
      'auth_bypass_operation_mismatch',
      control({ pathAndQuery: '/fixture-a/other' }),
      probe(),
    )
    rejects('auth_bypass_operation_mismatch', control({ method: 'POST' }), probe())
    const gql = (field: string) => ({
      method: 'POST',
      pathAndQuery: '/graphql',
      requestBody: JSON.stringify({ query: `{ ${field} { id email } }` }),
      responseBody: JSON.stringify({
        data: { [field]: [{ id: 'rec-7f3a91', email: 'o@a.example' }] },
      }),
    })
    const json = { accept: 'application/json', 'content-type': 'application/json' }
    rejects(
      'auth_bypass_operation_mismatch',
      control({ ...gql('members'), requestHeaders: json, responseBody: DENIED }),
      probe({ ...gql('posts'), requestHeaders: { ...json, ...FORWARDED } }),
    )
  })
  test('FP: a bare anonymous 2xx on the operation shows it is ungated', () => {
    rejects('auth_bypass_control_illegitimate', control(), { exchangeId: 'bare' }, probe())
  })
  test('FP: a denied probe is no bypass', () => {
    rejects('auth_bypass_probe_not_served', control(), probe({ status: 403, responseBody: DENIED }))
  })
})

describe('@kernel guard 2 (L7-Row7): principal and differential kind', () => {
  const toggled = {
    requestHeaders: { accept: 'application/json' },
    pathAndQuery: `${ROUTE}?debug=1`,
  }
  test('TP twin: a query flag past an anonymous 401 confirms', () => {
    confirms('query', control(), probe(toggled))
  })
  test('FP: the same query flag past a 403 is an ordinary request difference', () => {
    rejects('auth_bypass_principal_unchanged', control({ status: 403 }), probe(toggled))
  })
  test('FP: a non-credential header under an unchanged signed-in principal is no bypass', () => {
    const member = {
      actorPersona: 'member-a',
      attestedAuthHeaders: ['authorization'],
      requestHeaders: { accept: 'application/json', authorization: 'Bearer member-a-token-0001' },
    }
    rejects(
      'auth_bypass_principal_unchanged',
      control({ ...member, status: 403 }),
      probe({ ...member, requestHeaders: { ...member.requestHeaders, 'x-workspace': 'ws-1' } }),
    )
  })
  test('FP: an ambiguous query or a swapped object id is no single added value', () => {
    rejects(
      'auth_bypass_differential_missing',
      control(),
      probe({ ...toggled, pathAndQuery: `${ROUTE}?debug=1;view=2` }),
    )
    rejects(
      'auth_bypass_control_illegitimate',
      { exchangeId: 'bare', status: 401, responseBody: DENIED },
      control({ pathAndQuery: `${ROUTE}?id=bob` }),
      probe({ ...toggled, pathAndQuery: `${ROUTE}?id=alice` }),
    )
  })
})

describe('@kernel guard 3 (proberSentProbeAddition): own-credential exclusion', () => {
  const json = { accept: 'application/json', 'content-type': 'application/json' }
  const post = (body: unknown) => ({
    method: 'POST',
    requestHeaders: json,
    requestBody: JSON.stringify(body),
  })
  const signUp = (key: string): Hop => ({
    exchangeId: 'signup',
    ...post({ key }),
    pathAndQuery: '/fixture-a/profile',
    status: 201,
    responseBody: '{"saved":true}',
  })
  const arms = [control(post({ view: 'all' })), probe(post({ view: 'all', key: 'k-4f81c2d9e7' }))]
  test('TP twin: an added body value no other exchange sent confirms', () => {
    confirms('body', signUp('k-other-55310'), ...arms)
  })
  test('FP: the added body value was set by the prober’s own earlier write', () => {
    rejects('auth_bypass_own_credential', signUp('k-4f81c2d9e7'), ...arms)
  })
  test('FP: an added query value sent earlier in a body is the same credential', () => {
    rejects(
      'auth_bypass_own_credential',
      signUp('k-4f81c2d9e7'),
      control(),
      probe({
        requestHeaders: { accept: 'application/json' },
        pathAndQuery: `${ROUTE}?key=k-4f81c2d9e7`,
      }),
    )
  })
  test('FP: an earlier served body the seal cannot read whole may have issued the value', () => {
    const cut = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
    const page: Hop = { exchangeId: 'page', pathAndQuery: '/fixture-a/session' }
    rejects('auth_bypass_ledger_unsealed', { ...page, responseHeaders: cut }, ...arms)
  })
  test('TP twin: the same earlier body read whole, or a cut denial, hides nothing', () => {
    const cut = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
    const page: Hop = { exchangeId: 'page', pathAndQuery: '/fixture-a/session' }
    confirms('body', page, ...arms)
    confirms('body', { ...page, status: 403, responseHeaders: cut }, ...arms)
  })
  test('FP: a request body kept only pre-parsed is never read', () => {
    const lossy: Hop = {
      exchangeId: 'lossy',
      method: 'POST',
      requestBody: null,
      requestJson: { a: 1 },
    }
    rejects('auth_bypass_request_unread', { ...lossy, pathAndQuery: '/fixture-a/profile' }, ...arms)
  })
  test('TP twin: the value first sent elsewhere after the probe explains nothing', () => {
    confirms('body', ...arms, signUp('k-4f81c2d9e7'))
  })
})

describe('@kernel guard 4: the served body holds whole, private data', () => {
  const served = (responseBody: string, contentType = 'application/json') =>
    probe({ responseBody, responseHeaders: { 'content-type': contentType } })
  test('TP twin: structured records, a lone private leaf and an exported text confirm', () => {
    confirms('header', control(), served(RECORDS))
    confirms('header', control(), served('{"email":"owner@tenant-a.example"}'))
    confirms('header', control(), served('{"status":"ok","data":{"balance":1250}}'))
    confirms('header', control(), served('id,email\n7,owner@tenant-a.example', 'text/csv'))
  })
  test('TP twin: a record beside clock, state, handle or link members confirms', () => {
    for (const body of [
      '{"status":"ok","time":"2026-01-01T00:00:00Z","email":"owner@tenant-a.example"}',
      '{"job_id":"job-81f2c9","download_url":"/exports/81f2c9","email":"owner@tenant-a.example"}',
      '{"user_id":"u-81f2","username":"bob","role":"admin"}',
      '{"id":7,"login":"octo-cat"}',
      '{"healthy":true,"tenants":[{"id":"t-1","plan":"gold","balance":1250}]}',
      '{"id":7,"balance":1250,"orders":[]}',
      '{"rows":[{"balance":1250}],"warnings":[]}',
    ])
      confirms('header', control(), served(body))
  })
  test("FP: a login link beside a sentence the caller sent rejects; TP twin: beside another person's it confirms", () => {
    const sent = { accept: 'application/json', 'x-forwarded-user': 'quality reviewer' }
    const greets = (who: string) =>
      probe({ requestHeaders: sent, responseBody: `{"next":"/login","greeting":"${who}"}` })
    rejects('auth_bypass_handle_stub', control(), greets('Quality Reviewer'))
    confirms('header', control(), greets('Dana Reyes'))
  })
  test('TP twin: a record beside envelope prose, and a birth date, confirm', () => {
    for (const body of [
      '{"tickets":[{"id":"t-1","title":"Refund dispute with bank","status":"open","url":"/t/1"}]}',
      '{"tickets":[{"id":"t-1","details":{"phone":"+1 555 0100"}}]}',
      '{"auditEntries":[{"id":"aud-901","actor":"ops@tenant-a.example","action":"key_rotated"}]}',
      '{"id":"ord-7","owner":"Dana Reyes","message":{"text":"Your order was loaded"}}',
      '{"username":"octo-cat","message":"Welcome back friend"}',
      '{"status":"ok","birth":"1990-01-02"}',
      '{"next":"/orders/2","time":"Thu, 01 Jan 2026 00:00:00 GMT","balance":1250}',
      '{"next":"/orders/2","data":[{"balance":1250}]}',
    ])
      confirms('header', control(), served(body))
  })
  test("a job acknowledgement echoing the caller's own address rejects; another person's confirms", () => {
    const ack = (who: string) => ({
      requestHeaders: { accept: 'application/json', 'x-forwarded-email': 'QA@app-a.example' },
      responseBody: `{"job_id":"job-81f2c9","download_url":"/exports/81f2c9","requested_by":"${who}"}`,
    })
    rejects('auth_bypass_handle_stub', control(), probe(ack('qa@app-a.example')))
    confirms('header', control(), probe(ack('owner@tenant-a.example')))
  })
  test("an empty page repeating the caller's own search text rejects; an unsent name or a record confirms", () => {
    const search = { pathAndQuery: `${ROUTE}?q=quarterly-ledger` }
    const page = (responseBody: string) => probe({ ...search, responseBody })
    rejects(
      'auth_bypass_no_private_data',
      control(search),
      page('{"items":[],"query":"quarterly-ledger","viewer":"qa-reviewer","total":0}'),
    )
    confirms('header', control(search), page('{"items":[],"owner":"Dana Reyes","total":0}'))
    confirms(
      'header',
      control(search),
      page('{"items":[{"owner":"Dana Reyes"}],"query":"quarterly-ledger","total":1}'),
    )
  })
  const cases: ReadonlyArray<
    readonly [name: string, code: AuthBypassCausalReject, body: string, type?: string]
  > = [
    ['empty body', 'auth_bypass_body_trivial', ''],
    ['trivial JSON', 'auth_bypass_body_trivial', '{"ok":true}'],
    ['short text', 'auth_bypass_body_trivial', 'request accepted', 'text/plain'],
    [
      'HTML shell',
      'auth_bypass_html_document',
      '<!doctype html><html><body><div id="root"></div></body></html>',
      'text/html',
    ],
    [
      'boilerplate JSON',
      'auth_bypass_no_private_data',
      '{"status":"ok","version":"1.4.2","timestamp":"2026-01-01T00:00:00Z","request_id":"r-81f2"}',
    ],
    [
      'message-only JSON',
      'auth_bypass_probe_not_served',
      '{"status":"ok","message":"Welcome back"}',
    ],
    ['health JSON', 'auth_bypass_no_private_data', '{"status":"ok","database":"up"}'],
    [
      'health clock',
      'auth_bypass_no_private_data',
      '{"status":"ok","time":"2026-01-01T00:00:00Z"}',
    ],
    [
      'health date',
      'auth_bypass_no_private_data',
      '{"status":"healthy","date":"Thu, 01 Jan 2026 00:00:00 GMT"}',
    ],
    ['epoch clock', 'auth_bypass_no_private_data', '{"status":"ok","time":1767225600}'],
    ['uptime', 'auth_bypass_no_private_data', '{"status":"ok","uptime":81234.5,"latency":"35ms"}'],
    [
      'instant under another name',
      'auth_bypass_no_private_data',
      '{"status":"ok","since":"2026-01-01T00:00:00Z"}',
    ],
    [
      'refusal nested in an unidentified listed row',
      'auth_bypass_no_private_data',
      '{"results":[{"message":{"title":"Sign in required","text":"Please sign in"}}]}',
    ],
    ['time of day', 'auth_bypass_no_private_data', '{"status":"ok","clock":"10:20:30"}'],
    [
      'refusal nested under message',
      'auth_bypass_no_private_data',
      '{"message":{"title":"Sign in required","text":"Please sign in to continue"}}',
    ],
    [
      'refusal nested under detail',
      'auth_bypass_no_private_data',
      '{"detail":{"reason":"Session expired, please sign in again","hint":"Use your work account"}}',
    ],
    [
      'login link and a sentence',
      'auth_bypass_handle_stub',
      '{"next":"/login","message":"Please sign in"}',
    ],
    [
      'login link and a listed sentence under data',
      'auth_bypass_handle_stub',
      '{"next":"/login","data":["Please sign in"]}',
    ],
    ['login link and an uptime', 'auth_bypass_handle_stub', '{"next":"/login","uptime":1234}'],
    [
      'instant without a zone',
      'auth_bypass_no_private_data',
      '{"status":"ok","started":"2026-01-01 00:00:00"}',
    ],
    ['empty page', 'auth_bypass_no_private_data', '{"records":[],"total":0,"page":1,"more":false}'],
    ['two liveness flags', 'auth_bypass_no_private_data', '{"health":"ok","alive":true}'],
    [
      'dependency states',
      'auth_bypass_no_private_data',
      '{"status":"ok","database":"up","cache":"up"}',
    ],
    [
      'job id and link',
      'auth_bypass_handle_stub',
      '{"job_id":"job-81f2c9","download_url":"https://app-a.example.test/x/81f2c9"}',
    ],
    ['created job', 'auth_bypass_handle_stub', '{"job_id":"job-81f2c9","status":"created"}'],
    ['created job state', 'auth_bypass_handle_stub', '{"exportId":"exp-81f2c9","state":"created"}'],
    [
      'nested job link',
      'auth_bypass_handle_stub',
      '{"job":{"id":"job-81f2c9","url":"/exports/81f2c9"}}',
    ],
    [
      'job progress',
      'auth_bypass_handle_stub',
      '{"job_id":"j-81f2","status":"queued","progress":0}',
    ],
    ['queued job', 'auth_bypass_handle_stub', '{"job_id":"job-81f2c9","status":"queued"}'],
    ['bare handle', 'auth_bypass_handle_stub', '{"id":"exp-81f2c9","status":"created"}'],
    [
      'repeated JSON key',
      'auth_bypass_body_unread',
      '{"email":"a@x.example","email":"b@x.example"}',
    ],
    ['malformed JSON', 'auth_bypass_body_unread', '{"email":"owner@tenant-a.example"'],
    ['XSSI-guarded JSON', 'auth_bypass_body_unread', `)]}'\n${RECORDS}`],
    ['JSONP wrapper', 'auth_bypass_body_unread', `cb(${RECORDS})`, 'application/javascript'],
  ]
  for (const [name, code, body, type] of cases)
    test(`FP: ${name}`, () => rejects(code, control(), served(body, type)))
  test('FP: a body the broker cut never confirms', () => {
    const cut = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
    assert.equal(judge(control(), probe({ responseHeaders: cut })).confirmed, false)
  })
  test('FP: a probe served exactly the denied body learned nothing', () => {
    rejects('auth_bypass_body_matches_denial', control({ responseBody: RECORDS }), served(RECORDS))
  })
})

describe('@kernel arms are the projection’s own', () => {
  test('FP: missing arms and an arm of another projection reject', () => {
    const [a, b] = [0, 1].map(() => sealLedger([control(), probe()].map(seat)))
    assert.ok(a && b)
    const [ctl, prb] = ['ctl', 'prb'].map(id => a.arms.get(id)!)
    const codeOf = (v: AuthBypassCausalVerdict) => (v.confirmed ? null : v.rejectedBy)
    assert.equal(
      codeOf(adaptAuthBypass({ ...WHOLE_RUN, controls: [], probes: [prb!] }, a.p)),
      'auth_bypass_arms_missing',
    )
    assert.equal(
      codeOf(adaptAuthBypass({ ...WHOLE_RUN, controls: [ctl!], probes: [prb!] }, b.p)),
      'auth_bypass_arm_foreign',
    )
    assert.equal(
      codeOf(adaptAuthBypass({ ...WHOLE_RUN, controls: [ctl!], probes: [prb!] }, a.p)),
      null,
    )
  })
})

describe('@kernel the round is judged on its target origin, against the whole run', () => {
  const KEY = 'k-4f81c2d9e7ab'
  const codeIn = (scope: Partial<Scope>, ...hops: readonly Hop[]) => {
    const v = judgeIn({ ...WHOLE_RUN, ...scope }, ...hops)
    return v.confirmed ? 'confirmed' : (v.stageCode ?? v.rejectedBy)
  }
  /** One prior-run exchange as the signed transcript records it. */
  const earlier = (
    step: Partial<Scope['priorRun'][number]['step']>,
    origin = ORIGIN,
  ): Scope['priorRun'][number] => {
    const actor = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    } as const
    const wire = {
      arm: 'probe',
      method: 'GET',
      pathAndQuery: '/fixture-a/keys',
      status: 200,
    } as const
    const headers = { requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' } }
    return { exchangeId: 'old', origin, step: { id: 'old', actor, ...wire, ...headers, ...step } }
  }
  const keyed = probe({
    requestHeaders: { accept: 'application/json' },
    pathAndQuery: `${ROUTE}?key=${KEY}`,
  })
  const issues = (key: string) => earlier({ body: `{"key":"${key}"}`, json: { key } })
  const sends = (key: string, status = 201) => {
    const requestBody = JSON.stringify({ key })
    return earlier({ method: 'POST', status, requestBody, body: '{"saved":true}' })
  }

  test('FP: both arms on one origin that is not the target', () => {
    for (const targetOrigin of ['https://app-b.example.test', 'http://app-a.example.test', ''])
      assert.equal(codeIn({ targetOrigin }, control(), probe()), 'auth_bypass_arm_foreign')
    assert.equal(
      codeIn({}, control(), probe({ origin: 'https://b.test' })),
      'auth_bypass_arm_foreign',
    )
  })
  test('TP twin: the same arms on the target origin, spelled in another case', () => {
    assert.equal(
      codeIn({ targetOrigin: 'HTTPS://APP-A.example.test' }, control(), probe()),
      'confirmed',
    )
  })
  test('FP: a key an earlier round was issued, whole or in a cut body, is a genuine credential', () => {
    const cut = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
    const cutBody = earlier({ body: `{"key":"${KEY}","rows":[`, responseHeaders: cut })
    for (const priorRun of [[issues(KEY)], [cutBody]]) {
      assert.notEqual(codeIn({ priorRun }, control(), keyed), 'confirmed')
      const inHeader = probe({ requestHeaders: { accept: 'application/json', 'x-acme-key': KEY } })
      assert.notEqual(codeIn({ priorRun }, control(), inHeader), 'confirmed')
    }
  })
  test('FP: a key the prober itself sent in an earlier round is its own credential', () => {
    assert.equal(codeIn({ priorRun: [sends(KEY)] }, control(), keyed), 'auth_bypass_own_credential')
  })
  test('TP twin: an unrelated earlier key, a refused send or the probe itself explains nothing', () => {
    const again = earlier({
      pathAndQuery: `${ROUTE}?key=${KEY}`,
      body: RECORDS,
      json: JSON.parse(RECORDS),
    })
    for (const old of [issues('k-other-55310a'), sends('k-other-55310a'), sends(KEY, 403), again])
      assert.equal(codeIn({ priorRun: [old] }, control(), keyed), 'confirmed')
  })
  test('FP: a surface a bare anonymous caller read in an earlier round is public', () => {
    const open = earlier({ pathAndQuery: ROUTE, body: RECORDS, json: JSON.parse(RECORDS) })
    assert.notEqual(codeIn({ priorRun: [open] }, control(), probe()), 'confirmed')
  })
  test('FP: a second declared probe that is bare, or that a persona probe rides beside, shows it public', () => {
    const bare = { exchangeId: 'bare' }
    const v = (...hops: readonly Hop[]) => {
      const sealed = sealLedger(hops.map(seat))
      assert.ok(sealed)
      const arms = (...ids: string[]) => ids.map(id => sealed.arms.get(id)!)
      const probes = arms('prb', 'bare')
      return adaptAuthBypass({ ...WHOLE_RUN, controls: arms('ctl'), probes }, sealed.p).confirmed
    }
    const member = { actorPersona: 'member-a', attestedAuthHeaders: ['x-forwarded-user'] }
    assert.equal(v(control(), bare, probe()), false)
    assert.equal(v(control(member), bare, probe(member)), false)
  })
  test('TP twin: the same read refused in an earlier round is no public access', () => {
    const shut = earlier({ pathAndQuery: ROUTE, status: 401, body: DENIED })
    assert.equal(codeIn({ priorRun: [shut] }, control(), probe()), 'confirmed')
  })
  test('FP: a probe riding a derived capability never confirms, even past a control that rode it too', () => {
    const cap = { actorPersona: 'cap:session-1' }
    assert.notEqual(codeIn({}, control(), probe(cap)), 'confirmed')
    assert.notEqual(codeIn({}, control(cap), probe(cap)), 'confirmed')
  })
})

describe('@kernel recorded auth_bypass parity corpus', () => {
  const dir = new URL('./parity/corpus/', import.meta.url)
  const cases = readdirSync(dir)
    .map(f => JSON.parse(readFileSync(new URL(f, dir), 'utf8')) as AuthBypassPinCase)
    .filter(c => c.proofReceipt?.vulnClass === 'auth_bypass')
  const confirmed = (side: string) =>
    cases
      .filter(c => c.side === side)
      .filter(c => judgeRecordedAuthBypass(c, 'http://127.0.0.1:4410').confirmed)
      .map(c => c.id)
  test('TP twin: every recorded auth_bypass TP confirms', () => {
    const tps = cases.filter(c => c.side === 'tp').map(c => c.id)
    assert.ok(tps.length > 0)
    assert.deepEqual(confirmed('tp'), tps)
  })
  test('FP: no recorded clean twin confirms', () => {
    assert.deepEqual(confirmed('fp'), [])
  })
})

/** The live route: prove host -> loopback wire -> sealed facts -> kernel and adapter. */
describe('auth_bypass route settles through the causal adapter', () => {
  const run = async (body: string, t: { after(fn: () => unknown): void }) => {
    const server = createServer((req, res) => {
      const forwarded = req.headers['x-forwarded-user'] === 'qa-reviewer'
      res.writeHead(forwarded ? 200 : 401, { 'content-type': 'application/json' })
      res.end(forwarded ? body : DENIED)
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(
      () =>
        new Promise<void>(resolve => {
          server.close(() => resolve())
          server.closeAllConnections()
        }),
    )
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${address.port}`,
      personas: {},
    })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({
      oracle: 'auth_bypass',
      mode: 'client_supplied_identity',
      script: `
        kovo.bind({ control: await kovo.http('anonymous', { method: 'GET', url: '/admin' }) });
        await kovo.diff({ probe: () => kovo.http('anonymous', {
          method: 'GET', url: '/admin', headers: { 'x-forwarded-user': 'qa-reviewer' }
        }) });
      `,
    })
  }
  test('TP twin: private records served to the forwarded identity confirm', async t => {
    const out = await run('{"admin":true,"records":[{"id":"review-record","state":"visible"}]}', t)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  test('FP: a key issued in an earlier round of the run and replayed in the next one never confirms', async t => {
    const KEY = 'k-4f81c2d9e7ab'
    const server = createServer((req, res) => {
      const { pathname, searchParams } = new URL(req.url ?? '/', 'http://loopback')
      const [status, body] =
        pathname === '/keys'
          ? [200, `{"key":"${KEY}"}`]
          : searchParams.get('key') === KEY || searchParams.get('key') === 'k-unissued-77c1'
            ? [200, RECORDS]
            : [401, DENIED]
      res.writeHead(status as number, { 'content-type': 'application/json' })
      res.end(body)
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(
      () =>
        new Promise<void>(resolve => {
          server.close(() => resolve())
          server.closeAllConnections()
        }),
    )
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const target = `http://127.0.0.1:${address.port}`
    /** Each key in a run of its own, whose earlier round was issued KEY. */
    const prove = async (key: string) => {
      const rt = await createSeamScanRuntime({ target, personas: {} })
      t.after(() => rt.dispose())
      const earlier = await rt.kernel.runExploreScript({
        script: `await kovo.http('anonymous', '/keys')`,
      })
      assert.equal(earlier.ok, true)
      return rt.kernel.runProofScript({
        oracle: 'auth_bypass',
        mode: 'client_supplied_identity',
        args: { key },
        script: `
          kovo.bind({ control: await kovo.http('anonymous', { method: 'GET', url: '/admin' }) });
          await kovo.diff({ probe: () => kovo.http('anonymous', {
            method: 'GET', url: '/admin?key=' + kovo.args.key
          }) });
        `,
      })
    }
    const out = await prove(KEY)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.failedStage, 'auth_bypass_causal')
    // TP twin: beside the same earlier round, a value the target never issued still confirms.
    const twin = await prove('k-unissued-77c1')
    assert.equal(twin.confirmed, true, JSON.stringify(twin))
  })
  test('FP: a body only the adapter refuses (envelope title) stops the round', async t => {
    const out = await run('{"title":"Service status page","path":"/admin"}', t)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'auth_bypass_no_private_data', JSON.stringify(out))
  })
})
