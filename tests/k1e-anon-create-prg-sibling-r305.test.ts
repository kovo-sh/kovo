/**
 * K1E (R3-05): the sibling guard premise of `missing_authentication` (CWE-306) credits an authenticated Post-Redirect-Get
 * create as the served twin of an anonymous login bounce, only when two ordered follow-up reads prove the create
 * persisted (<3s, pure, no I/O). Each clean twin starts from the confirming round and breaks one condition: a planted
 * canary, a caller-chosen target, one-shot flash, an error-reference page, or a read in flight during the create.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { asJson } from '../src/server/kernel/support/json-leaves.ts'
import { withRefusedVisitorEntries } from './helpers/refused-visitor-reads.ts'

const ORIGIN = 'https://app.example.invalid'
const ROUTE = '/app/shop/uploads'
const SIBLING = '/app/shop/items'
const CREATED = '/items/123'
const CANARY = 'kovo_tc_3f9a1c7e5b2d48a6c0e9f1b7d3a5c8e2'
const FORM = 'application/x-www-form-urlencoded'
const SENT = `name=${CANARY}`
const PAGE = `<h1>Item</h1><p>${CANARY}</p>`

type Extra = Record<string, unknown>
const entry = (id: string, arm: string, status: number, body: string, step: Extra = {}) => ({
  exchangeId: id,
  origin: ORIGIN,
  step: {
    id,
    arm,
    method: 'POST',
    pathAndQuery: ROUTE,
    status,
    body,
    ...(asJson(body) === undefined ? {} : { json: asJson(body) }),
    actor: { handle: null as string | null, role: null, tenant: null, auth: 'unknown' },
    requestHeaders: { 'content-type': FORM },
    ...step,
  },
})
type Entry = ReturnType<typeof entry>
const authed = (id: string, status: number, body: string, step: Extra = {}, handle = 'alice') =>
  ({
    ...entry(id, 'setup', status, body, {
      actor: { handle, role: 'owner', tenant: null, auth: 'bearer' },
      requestHeaders: { 'content-type': FORM, authorization: `Bearer tok-${handle}-0123456789` },
      ...step,
    }),
    wireCredentialProvenance: {
      authenticated: true,
      authMutated: false,
      headerNames: ['authorization'],
      vaultHeaderNames: ['authorization'],
      callerAuthHeaderNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
    },
  }) as Entry
const sibling = (location: string, requestBody = SENT) => ({
  pathAndQuery: SIBLING,
  requestBody,
  responseHeaders: { location },
})
const bounce = (location = '/login', body = SENT) =>
  entry('g', 'setup', 302, '', sibling(location, body))
const create = (location = CREATED, body = SENT) => authed('a', 302, '', sibling(location, body))
const follow = (
  status = 200,
  body = PAGE,
  pathAndQuery = CREATED,
  step: Extra = {},
  who = 'alice',
) => authed('f', status, body, { method: 'GET', pathAndQuery, ...step }, who)

/** The second read of the same page: session flash is spent by the first one. */
const again = (...args: Parameters<typeof follow>): Entry => ({
  ...follow(...args),
  exchangeId: 'f2',
})
const reads = (body = PAGE, path = CREATED): Entry[] => [
  follow(200, body, path),
  again(200, body, path),
]

const assess = (entries: Entry[], after: Entry[] = []) =>
  assessMissingAuthenticationDifferential({
    entries: withRefusedVisitorEntries([
      ...entries,
      authed('c', 200, '{"id":"doc_1"}', { arm: 'control' }),
      entry('p', 'probe', 200, '{"id":"doc_2"}'),
      ...after,
    ]) as never,
    controlId: 'c',
    probeId: 'p',
    hostMints: [],
  })
const rejects = (name: string, entries: Entry[], after: Entry[] = []) => {
  const r = assess(entries, after)
  assert.equal(r.confirmed, false, name)
  assert.equal(r.rejectedBy, 'missing_non_public_premise', `${name}: ${r.reason}`)
}

const confirms = (name: string, entries: Entry[]) => {
  const r = assess(entries)
  assert.equal(r.confirmed, true, `${name}: ${r.reason}`)
  assert.equal(r.evidence.siblingGuardExchangeId, 'g', name)
}
const denied401 = (step: Extra = {}) =>
  entry('g', 'setup', 401, 'sign in', { pathAndQuery: SIBLING, requestBody: SENT, ...step })
const at = (e: Entry, startedAt: number, endedAt: number): Entry =>
  ({ ...e, startedAt, endedAt }) as Entry

describe('K1E: authenticated PRG create as the sibling guard witness', () => {
  test('TP: a created item that two ordered reads show -> CONFIRMED', () => {
    for (const status of [302, 303]) {
      const a = create()
      a.step.status = status
      confirms(`PRG ${status}`, [bounce(), a, ...reads()])
    }
    const g401 = entry('g', 'setup', 401, 'no', { pathAndQuery: SIBLING, requestBody: SENT })
    confirms('anonymous 401', [g401, create(), ...reads()])
    confirms('JSON item', [bounce(), create(), ...reads(JSON.stringify({ id: 123, name: CANARY }))])
    confirms('trailing slash', [bounce(), create('/items/123/'), ...reads(PAGE, '/items/123/')])
  })

  test('R3-05 FP 5: an anonymous 403 (a CSRF refusal on an open form) proves no sign-in -> REJECTED', () => {
    for (const text of ['<p>CSRF verification failed. CSRF cookie not set.</p>', 'Forbidden', '']) {
      const g = denied401()
      Object.assign(g.step, { status: 403, body: text })
      rejects(`403 ${text}`, [g, create(), ...reads()])
    }
    confirms('the same round with a 401', [denied401(), create(), ...reads()])
  })

  test('TP: an unrelated earlier list, other canary and unrelated Referer -> CONFIRMED', () => {
    const list = authed('list', 200, '<a href="/items/122">Old</a>', {
      method: 'GET',
      pathAndQuery: '/items',
    })
    const referer = { 'content-type': FORM, referer: `${ORIGIN}/app/shop` }
    const g = bounce()
    const a = create()
    Object.assign(g.step.requestHeaders, referer)
    Object.assign(a.step.requestHeaders, referer)
    const other = authed('o', 200, '{"ok":true}', {
      pathAndQuery: '/app/notes',
      requestBody: 'name=kovo_tc_9b1d7f3e5a2c4806b8e0d6f4a1c3972d',
    })
    confirms('noisy round', [list, other, g, a, ...reads()])
  })

  test('R3-05 FP 1: a canary another exchange sent proves nothing -> REJECTED', () => {
    const plant = (requestBody: string, step: Extra = {}) =>
      authed('plant', 200, '{"id":"doc_9"}', { requestBody, ...step })
    for (const [name, e] of [
      ['verbatim', plant(SENT)],
      ['percent-encoded', plant(`name=${CANARY.replaceAll('_', '%5F')}`)],
      ['upper case', plant(SENT.toUpperCase())],
      ['split across fields', plant(`a=${CANARY.slice(0, 24)}&b=${CANARY.slice(24)}`)],
      ['query', plant('', { pathAndQuery: `${ROUTE}?name=${CANARY}` })],
      ['header', plant('', { requestHeaders: { 'x-name': CANARY } })],
      ['repeated JSON key', plant('{"name":"a","name":"b"}')],
    ] as const) {
      rejects(`planted before: ${name}`, [e, denied401(), create(), ...reads()])
      rejects(`planted after: ${name}`, [denied401(), create(), ...reads()], [e])
    }
    // The reviewer's shape: the public control planted it on a page of another collection.
    const w = '/workspaces/w42'
    rejects('existing workspace', [plant(SENT), denied401(), create(w), ...reads(PAGE, w)])
  })

  test('R3-05 FP 2: a caller-chosen redirect target is no new object -> REJECTED', () => {
    const headers = { 'content-type': FORM, referer: `${ORIGIN}${CREATED}` }
    const g = denied401({ requestHeaders: headers })
    const a = create()
    Object.assign(a.step.requestHeaders, headers)
    rejects('Referer', [g, a, ...reads()])
    for (const chosen of [
      'return_to=%2Fitems%2F123',
      'return_to=%252Fitems%252F123',
      'return_to=/items/123',
      'id=123',
    ]) {
      const body = `${chosen}&${SENT}`
      rejects(chosen, [bounce('/login', body), create(CREATED, body), ...reads()])
    }
    rejects('named by the bounce', [bounce('/login?next=/items/123'), create(), ...reads()])
    // The denied twin may be recorded after the create: its answer and the shared request still count.
    const body = `id=123&${SENT}`
    confirms('denied twin recorded last', [create(), ...reads(), bounce()])
    rejects('chosen, twin last', [create(CREATED, body), ...reads(), bounce('/login', body)])
    rejects('bounce names it, twin last', [create(), ...reads(), bounce('/login?next=/items/123')])
  })

  test('R3-05 FP 3: one-shot flash and error-reference pages -> REJECTED', () => {
    rejects('single read', [bounce(), create(), follow()])
    rejects('flash gone on the second read', [
      bounce(),
      create(),
      follow(),
      again(200, '<h1>Item 123</h1>'),
    ])
    for (const path of ['/errors/err-403', '/errors/403', '/errors/ref-8842', '/items/err-403'])
      rejects(`persistent ${path}`, [denied401(), create(path), ...reads(PAGE, path)])
    rejects('denial page', [bounce(), create('/forbidden'), ...reads(PAGE, '/forbidden')])
    const query = `${CREATED}?error=1`
    rejects('error query', [bounce(), create(query), ...reads(PAGE, query)])
  })

  test('R3-05 FP 4: an exchange in flight during the create is not after it -> REJECTED', () => {
    const list = (body: string) => authed('l', 200, body, { method: 'GET', pathAndQuery: '/items' })
    const round = (listed: Entry): Entry[] => [
      at(denied401(), 1, 5),
      at(create(), 10, 20),
      listed,
      at(follow(), 30, 40),
      at(again(), 41, 50),
    ]
    const timed = (entries: Entry[]) =>
      assessMissingAuthenticationDifferential({
        entries: withRefusedVisitorEntries([
          ...entries,
          at(authed('c', 200, '{"id":"doc_1"}', { arm: 'control' }), 60, 70),
          at(entry('p', 'probe', 200, '{"id":"doc_2"}'), 80, 90),
        ]) as never,
        controlId: 'c',
        probeId: 'p',
        hostMints: [],
      })
    for (const body of [
      `<a href="${CREATED}">${CANARY}</a>`,
      `<a href="${CREATED}">x</a>`,
      CANARY,
    ]) {
      assert.equal(timed(round(at(list(body), 6, 25))).rejectedBy, 'missing_non_public_premise')
      assert.equal(timed(round(at(list(body), 20, 25))).rejectedBy, 'missing_non_public_premise')
      assert.equal(timed(round(at(list(body), 21, 25))).confirmed, true, 'sent after the create')
    }
    const base = round(at(list('none'), 21, 25))
    assert.equal(timed(base).confirmed, true)
    const swap = (i: number, e: Entry) => timed(base.map((x, j) => (j === i ? e : x))).confirmed
    assert.equal(swap(3, at(follow(), 15, 40)), false, 'read sent before the create answered')
    assert.equal(swap(4, at(again(), 35, 50)), false, 'two overlapping reads are one flash window')
    assert.equal(swap(4, again()), false, 'unstamped read')
  })

  test('clean twin: denied, foreign or missing follow-up reads -> REJECTED', () => {
    rejects('none recorded', [bounce(), create()])
    for (const status of [302, 403, 404, 500])
      rejects(`follow-up ${status}`, [bounce(), create(), follow(), again(status)])
    const soft = JSON.stringify({ error: 'forbidden', name: CANARY })
    rejects('soft-denied reads', [bounce(), create(), ...reads(soft)])
    rejects('read before the create', [bounce(), follow(), create(), again()])
    rejects('reads of another page', [bounce(), create(), ...reads(PAGE, '/items/124')])
    const bob = [follow(200, PAGE, CREATED, {}, 'bob'), again(200, PAGE, CREATED, {}, 'bob')]
    rejects('reads by another persona', [bounce(), create(), ...bob])
    rejects('one read by another persona', [bounce(), create(), follow(), bob[1]!])
    rejects('page without the canary', [bounce(), create(), ...reads('<h1>Item 123</h1>')])
    const plain = 'name=Ada'
    rejects('no canary submitted', [
      bounce('/login', plain),
      create(CREATED, plain),
      ...reads('<h1>Ada</h1>'),
    ])
    const unattested = { ...again(), wireCredentialProvenance: undefined } as Entry
    rejects('unattested reader', [bounce(), create(), follow(), unattested])
  })

  test('clean twin: the anonymous target, or one seen before the create -> REJECTED', () => {
    rejects('both to login', [bounce(), create('/login'), ...reads(PAGE, '/login')])
    rejects('both to the same item', [bounce(CREATED), create(), ...reads()])
    const earlier = (pathAndQuery: string, body: string) =>
      authed('old', 200, body, { method: 'GET', pathAndQuery })
    rejects('existing item', [earlier(CREATED, '<h1>Old</h1>'), bounce(), create(), ...reads()])
    rejects('stale canary', [earlier('/items', PAGE), bounce(), create(), ...reads()])
  })
})
