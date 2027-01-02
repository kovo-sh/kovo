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
  settleAuthBypassLedger,
  type AuthBypassCausalReject,
  type AuthBypassCausalVerdict,
  type AuthBypassRound,
} from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  answersOwner,
  LIVE_OWNER,
  OWNER_REFERENCE,
  ownerSteps,
} from './helpers/auth-bypass-owner-evidence.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = '/fixture-a/admin'
const ORIGIN = 'https://app-a.example.test'
/** The value the owner writes; every answer that shows it discloses the owner's data. */
const SEED = 'ledger-7f3a91c2'
const RECORDS = JSON.stringify({ records: [{ id: 'rec-7f3a91', title: SEED }] })
const DENIED = '{"error":"authentication required"}'
const FORWARDED = { 'x-forwarded-user': 'qa-reviewer' }
const UNPROVEN = 'auth_bypass_content_unproven'

type Hop = Partial<RawFactExchangeInput> & { readonly exchangeId: string }
/** One recorded anonymous exchange; its place in the ledger is its host order, after an earlier round's (`0`, `1`). */
const seat = (hop: Hop, i: number): RawFactExchangeInput => ({
  seq: i + 1,
  sentOrder: i * 2 + 2,
  doneOrder: i * 2 + 3,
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

type Scope = Omit<AuthBypassRound, 'ledger' | 'controls' | 'probes'>
const NONE_KEPT: Scope['keptAnswers'] = new Map()
const WHOLE_RUN = {
  ...{ targetOrigin: ORIGIN, priorRun: [], canaries: [], mintedReach: [] },
  keptAnswers: NONE_KEPT,
  keptRequests: new Map(),
  universes: new Map(),
} as const satisfies Scope

const judge = (...hops: readonly Hop[]): AuthBypassCausalVerdict => judgeIn(WHOLE_RUN, ...hops)
const OWNER = {
  actorPersona: 'owner-a',
  attestedAuthHeaders: ['authorization'],
  requestHeaders: { accept: 'application/json', authorization: 'Bearer owner-a-token-0001' },
}
/** The owner's seed write, and their read of the denied control's request, right before that control. */
const withOwner = (hops: readonly Hop[]): readonly Hop[] =>
  hops.flatMap((hop): readonly Hop[] => {
    if (hop.exchangeId !== 'ctl') return [hop]
    const { method = 'GET', pathAndQuery = ROUTE, requestBody = '' } = hop
    const reads = hops.find(h => h.exchangeId === 'prb')?.responseBody ?? RECORDS
    return [
      {
        ...{ exchangeId: 'seed', method: 'POST', pathAndQuery: '/fixture-a/records', ...OWNER },
        ...{ requestBody: `{"title":"${SEED}"}`, responseBody: '{"saved":true}' },
      },
      { exchangeId: 'own', method, pathAndQuery, requestBody, responseBody: reads, ...OWNER },
      hop,
    ]
  })
function judgeIn(scope: Scope, ...hops: readonly Hop[]): AuthBypassCausalVerdict {
  const ledger = withOwner(hops).map(seat)
  assert.ok(sealLedger([...scope.priorRun, ...ledger]), 'the fixture ledger seals')
  return settleAuthBypassLedger({ ...scope, ledger, controls: ['ctl'], probes: ['prb'] })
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
    const page: Hop = {
      exchangeId: 'page',
      pathAndQuery: '/fixture-a/session',
      responseBody: '{"session":"none"}',
    }
    rejects('auth_bypass_ledger_unsealed', { ...page, responseHeaders: cut }, ...arms)
  })
  test('TP twin: the same earlier body read whole, or a cut denial, hides nothing', () => {
    const cut = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
    const page: Hop = {
      exchangeId: 'page',
      pathAndQuery: '/fixture-a/session',
      responseBody: '{"session":"none"}',
    }
    confirms('body', page, ...arms)
    // The cut denial issued no key. Only a value the host drew after it is provably absent from it, so a mint confirms.
    const denial = { ...page, status: 403, responseHeaders: cut }
    const canaries = [{ value: SEED, persona: 'owner-a', mintExchangeId: 'seed' }]
    assert.equal(judgeIn({ ...WHOLE_RUN, canaries }, denial, ...arms).confirmed, true)
    rejects(UNPROVEN, denial, ...arms)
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

describe('@kernel guard 4: the served body is whole and shows what its owner wrote', () => {
  const served = (responseBody: string, contentType = 'application/json') =>
    probe({ responseBody, responseHeaders: { 'content-type': contentType } })
  test('TP twin: the owner’s value confirms in a record, a lone leaf and an exported text', () => {
    confirms('header', control(), served(RECORDS))
    confirms('header', control(), served(`{"title":"${SEED}"}`))
    confirms('header', control(), served(`{"status":"ok","data":{"title":"${SEED}"}}`))
    confirms('header', control(), served(`id,title\n7,${SEED}`, 'text/csv'))
  })
  test('no body shape decides: each body proves nothing, and confirms once it shows the owner’s value', () => {
    for (const body of [
      '{"status":"ok","time":"2026-01-01T00:00:00Z","email":"owner@tenant-a.example"}',
      '{"job_id":"job-81f2c9","download_url":"/exports/81f2c9","email":"owner@tenant-a.example"}',
      '{"user_id":"u-81f2","username":"bob","role":"admin"}',
      '{"healthy":true,"tenants":[{"id":"t-1","plan":"gold","balance":1250}]}',
      '{"id":7,"balance":1250,"orders":[]}',
      '{"tickets":[{"id":"t-1","title":"Refund dispute with bank","status":"open","url":"/t/1"}]}',
      '{"id":"ord-7","owner":"Dana Reyes","message":{"text":"Your order was loaded"}}',
      '{"next":"/orders/2","time":"Thu, 01 Jan 2026 00:00:00 GMT","balance":1250}',
      '{"next":"/login","greeting":"Quality Reviewer"}',
      '{"job_id":"job-81f2c9","download_url":"/exports/81f2c9","requested_by":"qa@app-a.example"}',
      '{"items":[],"query":"quarterly-ledger","viewer":"qa-reviewer","total":0}',
    ]) {
      rejects(UNPROVEN, control(), served(body))
      confirms('header', control(), served(body.replace('{', `{"title":"${SEED}",`)))
    }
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
      UNPROVEN,
      '{"status":"ok","version":"1.4.2","timestamp":"2026-01-01T00:00:00Z","request_id":"r-81f2"}',
    ],
    [
      'message-only JSON',
      'auth_bypass_probe_not_served',
      '{"status":"ok","message":"Welcome back"}',
    ],
    ['health JSON', UNPROVEN, '{"status":"ok","database":"up"}'],
    ['health clock', UNPROVEN, '{"status":"ok","time":"2026-01-01T00:00:00Z"}'],
    ['health date', UNPROVEN, '{"status":"healthy","date":"Thu, 01 Jan 2026 00:00:00 GMT"}'],
    ['epoch clock', UNPROVEN, '{"status":"ok","time":1767225600}'],
    ['uptime', UNPROVEN, '{"status":"ok","uptime":81234.5,"latency":"35ms"}'],
    ['instant under another name', UNPROVEN, '{"status":"ok","since":"2026-01-01T00:00:00Z"}'],
    [
      'refusal nested in an unidentified listed row',
      UNPROVEN,
      '{"results":[{"message":{"title":"Sign in required","text":"Please sign in"}}]}',
    ],
    ['time of day', UNPROVEN, '{"status":"ok","clock":"10:20:30"}'],
    [
      'refusal nested under message',
      UNPROVEN,
      '{"message":{"title":"Sign in required","text":"Please sign in to continue"}}',
    ],
    [
      'refusal nested under detail',
      UNPROVEN,
      '{"detail":{"reason":"Session expired, please sign in again","hint":"Use your work account"}}',
    ],
    ['login link and a sentence', UNPROVEN, '{"next":"/login","message":"Please sign in"}'],
    [
      'login link and a listed sentence under data',
      UNPROVEN,
      '{"next":"/login","data":["Please sign in"]}',
    ],
    ['login link and an uptime', UNPROVEN, '{"next":"/login","uptime":1234}'],
    ['instant without a zone', UNPROVEN, '{"status":"ok","started":"2026-01-01 00:00:00"}'],
    ['empty page', UNPROVEN, '{"records":[],"total":0,"page":1,"more":false}'],
    ['two liveness flags', UNPROVEN, '{"health":"ok","alive":true}'],
    ['dependency states', UNPROVEN, '{"status":"ok","database":"up","cache":"up"}'],
    [
      'job id and link',
      UNPROVEN,
      '{"job_id":"job-81f2c9","download_url":"https://app-a.example.test/x/81f2c9"}',
    ],
    ['created job', UNPROVEN, '{"job_id":"job-81f2c9","status":"created"}'],
    ['created job state', UNPROVEN, '{"exportId":"exp-81f2c9","state":"created"}'],
    ['nested job link', UNPROVEN, '{"job":{"id":"job-81f2c9","url":"/exports/81f2c9"}}'],
    ['job progress', UNPROVEN, '{"job_id":"j-81f2","status":"queued","progress":0}'],
    ['queued job', UNPROVEN, '{"job_id":"job-81f2c9","status":"queued"}'],
    ['bare handle', UNPROVEN, '{"id":"exp-81f2c9","status":"created"}'],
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
    const [a, b] = [0, 1].map(() => sealLedger(withOwner([control(), probe()]).map(seat)))
    assert.ok(a && b)
    const [ctl, prb] = ['ctl', 'prb'].map(id => a.arms.get(id)!)
    const codeOf = (v: AuthBypassCausalVerdict) => (v.confirmed ? null : v.rejectedBy)
    const everyId = new Set(a.arms.keys())
    const whole = { ...WHOLE_RUN, roundIds: everyId, unansweredIds: new Set<string>() }
    assert.equal(
      codeOf(adaptAuthBypass({ ...whole, controls: [], probes: [prb!] }, a.p)),
      'auth_bypass_arms_missing',
    )
    assert.equal(
      codeOf(adaptAuthBypass({ ...whole, controls: [ctl!], probes: [prb!] }, b.p)),
      'auth_bypass_arm_foreign',
    )
    assert.equal(codeOf(adaptAuthBypass({ ...whole, controls: [ctl!], probes: [prb!] }, a.p)), null)
    // An arm the round does not hold is no arm of the proof, however well it sealed.
    const roundIds = new Set(['seed', 'own', 'prb'])
    assert.equal(
      codeOf(adaptAuthBypass({ ...whole, roundIds, controls: [ctl!], probes: [prb!] }, a.p)),
      'auth_bypass_arms_missing',
    )
  })
})

describe('@kernel the round is judged on its target origin, against the whole run', () => {
  const KEY = 'k-4f81c2d9e7ab'
  const codeIn = (scope: Partial<Scope>, ...hops: readonly Hop[]) => {
    const v = judgeIn({ ...WHOLE_RUN, ...scope }, ...hops)
    return v.confirmed ? 'confirmed' : (v.stageCode ?? v.rejectedBy)
  }
  /** One exchange of an earlier round, answered before this one was sent. */
  const earlier = (over: Partial<RawFactExchangeInput>): RawFactExchangeInput => ({
    ...{ exchangeId: 'old', seq: 0, sentOrder: 0, doneOrder: 1, origin: ORIGIN },
    ...{ method: 'GET', pathAndQuery: '/fixture-a/keys', status: 200, actorPersona: 'anonymous' },
    ...{ requestHeaders: {}, requestBody: '' },
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  })
  const keyed = probe({
    requestHeaders: { accept: 'application/json' },
    pathAndQuery: `${ROUTE}?key=${KEY}`,
  })
  const issues = (key: string) => earlier({ responseBody: `{"key":"${key}"}` })
  const sends = (key: string, status = 201) => {
    const requestBody = JSON.stringify({ key })
    return earlier({ method: 'POST', status, requestBody, responseBody: '{"saved":true}' })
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
    const cutBody = earlier({ responseBody: `{"key":"${KEY}","rows":[`, responseHeaders: cut })
    for (const priorRun of [[issues(KEY)], [cutBody]]) {
      assert.notEqual(codeIn({ priorRun }, control(), keyed), 'confirmed')
      const inHeader = probe({ requestHeaders: { accept: 'application/json', 'x-acme-key': KEY } })
      assert.notEqual(codeIn({ priorRun }, control(), inHeader), 'confirmed')
    }
  })
  test('FP: a key in the kept text of a cut page the owner read was issued; past the kept part it may have been', () => {
    const cut = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
    const owned = { actorPersona: 'owner-a', attestedAuthHeaders: ['authorization'] }
    const pageOf = (key: string) =>
      earlier({ ...owned, responseBody: `{"key":"${key}","rows":[`, responseHeaders: cut })
    const kept = (key: string): Partial<Scope> => {
      const old = pageOf(key)
      return { priorRun: [old], keptAnswers: new Map([[old.exchangeId, old.responseBody ?? null]]) }
    }
    const inHeader = probe({ requestHeaders: { accept: 'application/json', 'x-acme-key': KEY } })
    for (const arm of [keyed, inHeader]) {
      assert.notEqual(codeIn(kept(KEY), control(), arm), 'confirmed')
      const unsearched = { priorRun: [pageOf('k-other-55310a')] }
      assert.equal(codeIn(unsearched, control(), arm), 'auth_bypass_ledger_unsealed')
      // The kept part shows another key, but the list goes on past the cut (c60-97d47c6b65).
      const otherKey = kept('k-other-55310a')
      assert.equal(codeIn(otherKey, control(), arm), 'auth_bypass_ledger_unsealed')
      // TP twins: the page is read whole, or the probe adds a plain name no answer issues.
      const whole = earlier({ ...owned, responseBody: '{"key":"k-other-55310a","rows":[]}' })
      assert.equal(codeIn({ priorRun: [whole] }, control(), arm), 'confirmed')
      assert.equal(codeIn(unsearched, control(), probe()), 'confirmed')
    }
  })
  test('FP: a key the prober itself sent in an earlier round is its own credential', () => {
    assert.equal(codeIn({ priorRun: [sends(KEY)] }, control(), keyed), 'auth_bypass_own_credential')
    const inHeader = earlier({ requestHeaders: { 'x-acme-key': KEY }, responseBody: '{}' })
    assert.equal(codeIn({ priorRun: [inHeader] }, control(), keyed), 'auth_bypass_own_credential')
  })
  test('TP twin: an unrelated earlier key, a refused send or the probe itself explains nothing', () => {
    const again = earlier({
      pathAndQuery: `${ROUTE}?key=${KEY}`,
      responseBody: RECORDS,
    })
    for (const old of [issues('k-other-55310a'), sends('k-other-55310a'), sends(KEY, 403), again])
      assert.equal(codeIn({ priorRun: [old] }, control(), keyed), 'confirmed')
  })
  test('FP: a surface a bare anonymous caller read in an earlier round is public', () => {
    const open = earlier({ pathAndQuery: ROUTE, responseBody: RECORDS })
    assert.notEqual(codeIn({ priorRun: [open] }, control(), probe()), 'confirmed')
  })
  test('FP: a second declared probe that is bare, or that a persona probe rides beside, shows it public', () => {
    const bare = { exchangeId: 'bare' }
    const v = (...hops: readonly Hop[]) => {
      const ledger = withOwner(hops).map(seat)
      const arms = { controls: ['ctl'], probes: ['prb', 'bare'] }
      return settleAuthBypassLedger({ ...WHOLE_RUN, ...arms, ledger }).confirmed
    }
    const member = { actorPersona: 'member-a', attestedAuthHeaders: ['x-forwarded-user'] }
    assert.equal(v(control(), bare, probe()), false)
    assert.equal(v(control(member), bare, probe(member)), false)
  })
  test('TP twin: the same read refused in an earlier round is no public access', () => {
    const shut = earlier({ pathAndQuery: ROUTE, status: 401, responseBody: DENIED })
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
      if (answersOwner(req, res, { reference: OWNER_REFERENCE })) return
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
      personas: LIVE_OWNER,
    })
    t.after(() => rt.dispose())
    return rt.kernel.runProofScript({
      oracle: 'auth_bypass',
      mode: 'client_supplied_identity',
      script: `${ownerSteps('/admin')}
        await kovo.control(() => kovo.users.anon.fetch('/admin'));
        await kovo.probe(() => kovo.users.anon.fetch('/admin', { headers: { 'x-forwarded-user': 'qa-reviewer' } }));
      `,
    })
  }
  test('TP twin: the owner’s value served to the forwarded identity confirms', async t => {
    const out = await run(`{"admin":true,"records":[{"reference":"${OWNER_REFERENCE}"}]}`, t)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  test('FP: a key issued in an earlier round of the run and replayed in the next one never confirms', async t => {
    const KEY = 'k-4f81c2d9e7ab'
    const server = createServer((req, res) => {
      if (answersOwner(req, res, { reference: OWNER_REFERENCE })) return
      const { pathname, searchParams } = new URL(req.url ?? '/', 'http://loopback')
      const [status, body] =
        pathname === '/keys'
          ? [200, `{"key":"${KEY}"}`]
          : searchParams.get('key') === KEY || searchParams.get('key') === 'k-unissued-77c1'
            ? [200, `{"reference":"${OWNER_REFERENCE}"}`]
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
      const rt = await createSeamScanRuntime({ target, personas: LIVE_OWNER })
      t.after(() => rt.dispose())
      const earlier = await rt.kernel.runExploreScript({
        script: `await kovo.users.anon.fetch('/keys')`,
      })
      assert.equal(earlier.ok, true)
      return rt.kernel.runProofScript({
        oracle: 'auth_bypass',
        mode: 'client_supplied_identity',
        args: { key },
        script: `${ownerSteps('/admin')}
          await kovo.control(() => kovo.users.anon.fetch('/admin'));
          await kovo.probe(() => kovo.users.anon.fetch('/admin?key=' + kovo.args.key));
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
  test('FP: a body that shows nothing its owner wrote stops the round', async t => {
    const out = await run('{"title":"Service status page","path":"/admin"}', t)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, UNPROVEN, JSON.stringify(out))
  })
})
