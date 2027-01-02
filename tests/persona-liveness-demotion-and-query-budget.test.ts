/**
 * Liveness witnesses across routes and queries (in-process, no network). A superseded liveness template stays a death
 * witness and is restored while it still answers; many queries of one route neither starve other routes out of the
 * candidate budget nor hide a private query: every candidate is asked before a death stands without a witness.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { credentialGeneration } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { CustodyExchange } from '../src/server/boundary/transport/persona-auth-custody-types.ts'
import type { CustodyHost } from '../src/server/boundary/transport/persona-custody-host.ts'
import { PersonaLivenessGate } from '../src/server/boundary/transport/persona-liveness-gate.ts'
import { PersonaWitnessStore } from '../src/server/boundary/transport/persona-ok-gets.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { LAB_ORIGIN, labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

/** Pages in `open` answer anyone; the rest need the cookie and are refused to everyone while `refuses` says so. */
function pagesApp(t: TestContext, open: (pathAndQuery: string) => boolean = () => false) {
  const state = { refuses: (_pathAndQuery: string): boolean => false }
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', 'sid=live')],
    route: req => {
      if (open(req.pathAndQuery)) return { status: 200 }
      return { status: req.cookie !== 'sid=live' || state.refuses(req.pathAndQuery) ? 401 : 200 }
    },
  })
  const send = async (method: 'GET' | 'POST', pathAndQuery: string) => {
    const { status } = await lab.send('member', method, pathAndQuery)
    await tick()
    return status
  }
  const anonymous = () => lab.wire.filter(r => r.cookie === '').map(r => r.pathAndQuery)
  return { ...lab, state, send, anonymous }
}

for (const dead of [false, true])
  test(`distinct routes: /report answers 401, /home ${dead ? 'too: dead' : 'still answers: alive'}`, async t => {
    const app = pagesApp(t)
    await app.send('GET', '/home')
    await app.send('GET', '/report')
    await app.send('POST', '/save')
    app.state.refuses = path => dead || path === '/report'
    const mark = app.mark()
    assert.equal(await app.send('GET', '/report'), 401)
    assert.deepEqual(app.credentialedSince(mark), ['/report', '/home'])
    assert.equal(app.count('broker.persona_dead'), dead ? 1 : 0)
    assert.equal(app.count('broker.session_self_brick_quarantined'), dead ? 1 : 0)
  })

test('the restored template still detects a later real death', async t => {
  const app = pagesApp(t)
  await app.send('GET', '/home')
  await app.send('GET', '/report')
  app.state.refuses = path => path === '/report'
  await app.send('GET', '/report')
  await app.send('GET', '/report')
  assert.equal(app.count('broker.persona_dead'), 0, 'a repeated refusal never kills it either')
  app.state.refuses = () => true
  app.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs)
  const mark = app.mark()
  await app.send('GET', '/never-seen')
  assert.equal(app.credentialedSince(mark)[1], '/home', 'the restored template is the one probed')
  assert.equal(app.count('broker.persona_dead'), 1)
})

test('a public script page newer than a private one never hides the private witness', async t => {
  const app = pagesApp(t, path => path === '/index.php?q=about')
  for (const path of ['/me', '/index.php?q=home', '/index.php?q=about']) await app.send('GET', path)
  app.state.refuses = path => path === '/me'
  assert.equal(await app.send('GET', '/me'), 401)
  assert.deepEqual(app.anonymous(), ['/me', '/index.php?q=about', '/index.php?q=home'])
  assert.equal(app.count('broker.persona_dead'), 0)
})

const X = { personaKey: 'run\0m', handle: 'm' }
const page = (template: string, search = '') => ({
  ...{ origin: LAB_ORIGIN, pathAndQuery: `${template}${search}`, template },
})
const list = (n: number) => Array.from({ length: n }, (_, i) => page('/list', `?page=${i}`))

/** A gate host whose anonymous controls answer 401 on `gated` requests and 200 on every other. */
function controls(gated: (pathAndQuery: string) => boolean) {
  const asked: string[] = []
  const host: CustodyHost = {
    probe: async () => 'alive',
    probeAnonymous: async t => {
      asked.push(t.pathAndQuery)
      return { status: gated(t.pathAndQuery) ? 401 : 200, redirect: null, expiry: null }
    },
    registerSecret: () => assert.fail('no credential is adopted here'),
    event: () => {},
    reauthSignal: () => new AbortController().signal,
    callerAborted: () => false,
    now: () => 100,
  }
  return { host, asked }
}

test('another route is asked before a second query of a public list, and a proven witness costs nothing', async () => {
  const { host, asked } = controls(path => path === '/account')
  const gate = new PersonaLivenessGate()
  const candidates = [...list(500), page('/account')]
  assert.deepEqual(await gate.firstGated(X, candidates, host), page('/account'))
  assert.deepEqual(asked, ['/list?page=0', '/account'])
  const newer = [page('/list', '?page=new'), ...candidates]
  assert.deepEqual(await gate.firstGated(X, newer, host), page('/account'))
  assert.equal(asked.length, 2, 'no new control')
})

test('no witness is reported only once every query proved public, each asked once per run', async () => {
  const { host, asked } = controls(() => false)
  const gate = new PersonaLivenessGate()
  const all = list(20)
  assert.equal(await gate.firstGated(X, all, host), undefined)
  assert.deepEqual(
    asked,
    all.map(t => t.pathAndQuery),
  )
  assert.equal(await gate.firstGated(X, all, host), undefined)
  assert.equal(asked.length, all.length, 'a public verdict is never asked again')
})

test('a private query is found at every rank of a route with no known gated query', async () => {
  for (const { pathAndQuery } of list(20)) {
    const { host } = controls(path => path === pathAndQuery)
    const found = await new PersonaLivenessGate().firstGated(X, list(20), host)
    assert.equal(found?.pathAndQuery, pathAndQuery)
  }
})

for (const dead of [false, true])
  test(`one private query among public ones ${dead ? 'is refused too: dead' : 'still answers: alive'}`, async t => {
    const mine = '/index.php?q=mine'
    const app = pagesApp(t, path => path.startsWith('/index.php') && path !== mine)
    // Newest first, the private query is the third of five.
    for (const q of ['a', 'b', 'mine', 'c', 'd']) await app.send('GET', `/index.php?q=${q}`)
    await app.send('GET', '/me')
    await app.send('POST', '/save')
    app.state.refuses = path => dead || path === '/me'
    assert.equal(await app.send('GET', '/me'), 401)
    assert.ok(app.anonymous().includes(mine))
    assert.equal(app.count('broker.persona_dead'), dead ? 1 : 0)
    assert.equal(app.count('broker.session_self_brick_quarantined'), dead ? 1 : 0)
  })

test('a route known to serve one private page is asked in full', async () => {
  const { host } = controls(path => path === '/list?page=5' || path === '/list?page=me')
  const gate = new PersonaLivenessGate()
  assert.equal(await gate.gated(X, page('/list', '?page=me'), host), true)
  assert.deepEqual(await gate.firstGated(X, list(20), host), page('/list', '?page=5'))
})

for (const sessionEnds of [false, true])
  test(`a refused list of many queries is asked once before another route; ${sessionEnds ? 'dead' : 'alive'}`, async t => {
    const app = pagesApp(t)
    await app.send('GET', '/home')
    for (let i = 0; i < 6; i += 1) await app.send('GET', `/list?page=${i}`)
    await app.send('GET', '/report')
    app.state.refuses = path => sessionEnds || path === '/report' || path.startsWith('/list')
    const mark = app.mark()
    assert.equal(await app.send('GET', '/report'), 401)
    const asked = app.credentialedSince(mark)
    assert.deepEqual(asked.slice(0, 3), ['/report', '/list?page=5', '/home'])
    // A live page ends the walk; a session that ended is asked on every page, each exactly once.
    const rest = [4, 3, 2, 1, 0].map(i => `/list?page=${i}`)
    assert.deepEqual(asked.slice(3), sessionEnds ? rest : [])
    assert.equal(app.count('broker.persona_dead'), sessionEnds ? 1 : 0)
  })

const get = (
  template: string,
  search = '',
  cookies: readonly [string, string][] = [],
): CustodyExchange => ({
  ...{ runKey: 'run', ...X, persona: labPersona('m', 'bearer', 'tok_mmmmmmmmmmmm') },
  ...page(template, search),
  ...{ method: 'GET', mutating: false, status: 200, startedAt: 50 },
  ...{
    servedGeneration: credentialGeneration(0),
    callerAuthHeaders: [],
    withheldAuthHeaders: [],
    declared: false,
  },
  wireCookies: { sent: new Map(cookies), jarAdopts: false },
})
const keyOf = (pathAndQuery: string) => `run\0m\0${pathAndQuery}`
/** The store's pages with `status`, in the order of their last `2xx`. */
const held = (store: PersonaWitnessStore, status: 'ok' | 'refused') =>
  store
    .candidatesFor(X.personaKey)
    .filter(w => w.status === status)
    .map(w => w.template.pathAndQuery)
    .reverse()

test('many queries of one route never starve another route of the candidate budget', () => {
  const { maxTemplates } = PERSONA_SESSION_KEEPER_LIMITS
  const lists = new PersonaWitnessStore()
  for (let i = 0; i < maxTemplates; i += 1)
    assert.equal(lists.recordOk(get('/list', `?page=${i}`)), true)
  assert.equal(lists.recordOk(get('/list', '?page=more')), false, 'its own surplus is omitted')
  assert.equal(held(lists, 'ok').includes('/list?page=more'), false)
  assert.equal(lists.recordOk(get('/account')), false, 'the displaced query is reported')
  assert.equal(lists.recordOk(get('/index.php', '?q=home')), false)
  assert.equal(lists.recordOk(get('/index.php', '?q=report')), false)
  assert.equal(lists.recordOk(get('/account')), true, 'a known request loses nothing')
  const kept = new Set(held(lists, 'ok'))
  assert.ok(
    ['/account', '/index.php?q=home', '/index.php?q=report', '/list?page=0'].every(p =>
      kept.has(p),
    ),
  )
  assert.equal(
    kept.has(`/list?page=${maxTemplates - 1}`),
    false,
    'the crowded route gave up its newest',
  )
  assert.equal(kept.size, maxTemplates)

  // A budget full of distinct routes keeps them all.
  const routes = new PersonaWitnessStore()
  for (let i = 0; i < maxTemplates; i += 1) routes.recordOk(get(`/r${i}`))
  assert.equal(routes.recordOk(get('/late')), false)
  const all = new Set(held(routes, 'ok'))
  assert.equal(all.has('/late'), false)
  assert.ok(all.has('/r0') && all.has(`/r${maxTemplates - 1}`))

  // Refused pages share the budget: the oldest one makes room, and a new `2xx` takes its own page back.
  for (const path of ['/r1', '/r2']) assert.equal(routes.markRefused(keyOf(path)), true)
  assert.equal(routes.recordOk(get('/late')), false, 'the given-up refused page is reported')
  assert.deepEqual(held(routes, 'refused'), ['/r2'])
  assert.equal(routes.recordOk(get('/r2')), true)
  assert.deepEqual(held(routes, 'refused'), [])
  const last = new Set(held(routes, 'ok'))
  assert.ok(last.has('/late') && last.has('/r2') && last.has('/r0'))
  assert.equal(last.size, maxTemplates)
})

test('a witnessed page has one status, and only `ok -> refused` is a refusal', () => {
  const store = new PersonaWitnessStore()
  assert.equal(store.markRefused(keyOf('/never')), false, 'never witnessed')
  store.recordOk(get('/me'))
  store.recordOk(get('/feed', '', [['sid', 's1']]))
  assert.equal(store.markRefused(keyOf('/me')), true)
  assert.equal(store.markRefused(keyOf('/me')), false, 'refused already')
  assert.deepEqual([held(store, 'ok'), held(store, 'refused')], [['/feed'], ['/me']])
  store.markOk(keyOf('/me'))
  store.markOk(keyOf('/never'))
  const now = store.candidatesFor(X.personaKey)
  assert.deepEqual(
    now.map(w => [w.template.template, w.carrier, w.status]),
    [
      ['/me', 'header', 'ok'],
      ['/feed', 'header+cookies', 'ok'],
    ],
    'the carrier each page was witnessed with is kept',
  )
  store.disposeRun('other')
  assert.equal(store.candidatesFor(X.personaKey).length, 2)
  store.disposeRun('run')
  assert.deepEqual(store.candidatesFor(X.personaKey), [])
})
