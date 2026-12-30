/**
 * Persona liveness identity is template AND exact query (Rung-1, real in-process `RequestBroker` + real custody, a
 * table-driven app transport, no network). A cookie persona whose `2xx` on `/issues.json?key=abc` rode a
 * query-carried credential must never have liveness migrated onto the bare `/issues.json` (template-equal, query
 * stripped): that bare `401` is a restricted route, not the session dying, so it yields 0 `death_uncorroborated` /
 * 0 `degraded`. Exact-request deaths still confirm (true-positive control).
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { CustodyHost } from '../src/server/boundary/transport/persona-custody-host.ts'
import {
  type LivenessStores,
  PersonaLivenessGate,
} from '../src/server/boundary/transport/persona-liveness-gate.ts'
import { sameLivenessRequest } from '../src/server/boundary/transport/persona-liveness-request.ts'
import type { WitnessedGet } from '../src/server/boundary/transport/persona-ok-gets.ts'
import {
  LAB_ORIGIN,
  type LabWireRequest,
  type LabWireReply,
  labPersona,
  personaBrokerLab,
  tick,
} from './helpers/persona-broker-lab.ts'

/**
 * The app: the cookie session authenticates every route while `alive`, and `/issues.json` additionally demands its
 * exact query key (path + exact query is the rule, never the template alone).
 */
function queryKeyApp(t: TestContext) {
  const state = { alive: true }
  const route = (req: LabWireRequest): LabWireReply => {
    if (req.cookie !== 'sid=live' || !state.alive) return { status: 401 }
    if (req.pathname === '/issues.json' && req.pathAndQuery !== '/issues.json?key=abc')
      return { status: 401 }
    return { status: 200 }
  }
  const lab = personaBrokerLab(t, { personas: [labPersona('member', 'cookie', 'sid=live')], route })
  const get = async (pathAndQuery: string) => {
    const res = await lab.send('member', 'GET', pathAndQuery)
    await tick()
    return res.status
  }
  return { ...lab, state, get }
}

test('liveness request identity: same template with a different query is a different request', () => {
  const recorded = { origin: LAB_ORIGIN, pathAndQuery: '/issues.json?key=abc', template: 't' }
  assert.equal(
    sameLivenessRequest(recorded, { pathAndQuery: '/issues.json', template: 't' }),
    false,
  )
  assert.equal(
    sameLivenessRequest(recorded, { pathAndQuery: '/issues.json?key=abc', template: 't' }),
    true,
  )
  assert.equal(
    sameLivenessRequest(recorded, { pathAndQuery: '/issues.json?key=abc', template: 'u' }),
    false,
  )
  assert.equal(
    sameLivenessRequest(undefined, { pathAndQuery: '/issues.json', template: 't' }),
    false,
  )
})

test('cookie session + query-credential 2xx: bare-path 401 never migrates liveness nor signals death', async t => {
  const app = queryKeyApp(t)
  assert.equal(await app.get('/dashboard'), 200)
  assert.equal(await app.get('/issues.json?key=abc'), 200)
  const mark = app.mark()
  assert.equal(await app.get('/issues.json'), 401, 'never recovered into a retry')
  assert.equal(app.count('broker.persona_liveness_template_promoted'), 0)
  assert.deepEqual(
    app.credentialedSince(mark),
    ['/issues.json', '/dashboard'],
    'liveness stays on the cookie-authenticated request',
  )
  assert.equal(app.count('broker.persona_auth.death_uncorroborated'), 0)
  assert.equal(app.count('broker.persona_auth.degraded'), 0)
})

test('query-credential route as first liveness: bare 401 re-probes the exact query, session stays alive', async t => {
  const app = queryKeyApp(t)
  assert.equal(await app.get('/issues.json?key=abc'), 200)
  const mark = app.mark()
  assert.equal(await app.get('/issues.json'), 401)
  assert.deepEqual(
    app.credentialedSince(mark),
    ['/issues.json', '/issues.json?key=abc'],
    'the credential-carrying query is preserved',
  )
  assert.equal(app.count('broker.persona_auth.death_uncorroborated'), 0)
  assert.equal(app.count('broker.persona_auth.degraded'), 0)
})

test('true positive: the exact recorded request answering 401 on a dead session still confirms death', async t => {
  const app = queryKeyApp(t)
  assert.equal(await app.get('/dashboard'), 200)
  assert.equal(await app.get('/issues.json?key=abc'), 200)
  app.state.alive = false
  const mark = app.mark()
  assert.equal(await app.get('/issues.json?key=abc'), 401)
  assert.equal(app.count('broker.persona_liveness_template_promoted'), 1)
  // Own verdict on the exact request, confirmed by the superseded (never refused) liveness template.
  assert.deepEqual(app.credentialedSince(mark), ['/issues.json?key=abc', '/dashboard'])
  assert.equal(app.count('broker.persona_auth.degraded'), 1)
})

const page = (pathAndQuery: string) => ({
  ...{ origin: LAB_ORIGIN, pathAndQuery, template: '/index.php' },
})

test('one script, two pages: a public /index.php never answers for /index.php?q=private', async () => {
  const [open, gated] = [page('/index.php'), page('/index.php?q=private')]
  const asked: string[] = []
  const host: CustodyHost = {
    probe: async () => 'alive',
    probeAnonymous: async t => {
      asked.push(t.pathAndQuery)
      return { status: t.pathAndQuery === '/index.php' ? 200 : 401, redirect: null, expiry: null }
    },
    registerSecret: () => assert.fail('no credential is adopted here'),
    event: () => {},
    reauthSignal: () => new AbortController().signal,
    callerAborted: () => false,
    now: () => 100,
  }
  const x = { personaKey: 'run\0m', handle: 'm' }
  const gate = new PersonaLivenessGate()
  const witnessed = (['ok', 'refused'] as const).map((status, i): WitnessedGet => ({
    ...{ template: i === 0 ? open : gated, carrier: 'cookie', status },
  }))
  const stores: LivenessStores = {
    liveness: new Map([[x.personaKey, open]]),
    witnesses: { candidatesFor: () => witnessed },
  }
  // The public page is given up alone, and the private page of the same script takes over, although last refused.
  assert.deepEqual(await gate.liveness(x, stores, host), gated)
  assert.deepEqual(stores.liveness.get(x.personaKey), gated)
  assert.deepEqual(
    [gate.isPublic(x.personaKey, open), gate.isPublic(x.personaKey, gated)],
    [true, false],
  )
  assert.equal(await gate.probe(x, open, null, host), 'inconclusive')
  assert.equal(await gate.probe(x, gated, null, host), 'alive')
  assert.deepEqual(asked, ['/index.php', '/index.php?q=private'], 'one control per exact request')

  // A disposed run forgets both, and asks again to the same end.
  gate.disposeRun('run')
  assert.equal(gate.isPublic(x.personaKey, open), false)
  assert.deepEqual(
    [await gate.gated(x, gated, host), await gate.gated(x, open, host)],
    [true, false],
  )
  assert.equal(asked.length, 4)
})

/** One script, `/index.php`: its bare page is public, its `q` pages forward a signed-out visitor by a refresh. */
function scriptApp(t: TestContext) {
  const state = { alive: true, refused: new Set<string>() }
  const html = (body: string): LabWireReply => ({
    ...{ status: 200, headers: { 'content-type': 'text/html' }, body },
  })
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', 'sid=live')],
    route: req => {
      if (req.pathAndQuery === '/index.php') return html('<p>Welcome</p>')
      if (req.cookie !== 'sid=live' || !state.alive)
        return html('<meta http-equiv="refresh" content="0;url=/index.php?q=login">')
      if (req.pathAndQuery === '/index.php?q=start')
        return html('<meta http-equiv="refresh" content="0;url=/index.php?q=home">')
      const refused =
        req.pathAndQuery === '/index.php?q=admin' || state.refused.has(req.pathAndQuery)
      return refused ? { status: 401 } : html('<p>Hello</p>')
    },
  })
  const get = async (pathAndQuery: string) => {
    await lab.send('member', 'GET', pathAndQuery)
    await tick()
  }
  return { ...lab, state, get }
}

test('query-routed app: a dead session is found by its refresh, with no login page configured', async t => {
  const app = scriptApp(t)
  await app.get('/index.php')
  await app.get('/index.php?q=private')
  app.state.alive = false
  await app.get('/index.php?q=private')
  assert.equal(app.count('broker.persona_dead'), 1)
})

test('query-routed app: a live session that is refused or forwarded elsewhere is never dead', async t => {
  const app = scriptApp(t)
  await app.get('/index.php')
  await app.get('/index.php?q=private')
  const mark = app.mark()
  await app.get('/index.php?q=start')
  await app.get('/index.php?q=admin')
  assert.equal(app.count('broker.persona_dead'), 0)
  assert.equal(app.count('broker.persona_auth.degraded'), 0)
  assert.ok(
    app.credentialedSince(mark).includes('/index.php?q=private'),
    'the private page vouched',
  )
})

for (const sessionEnds of [false, true])
  test(`query-routed app: two queries refused together, ${sessionEnds ? 'the session too: dead' : 'a third still answers: alive'}`, async t => {
    const app = scriptApp(t)
    for (const q of ['home', 'reports', 'billing']) await app.get(`/index.php?q=${q}`)
    app.state.refused.add('/index.php?q=reports').add('/index.php?q=billing')
    app.state.alive = !sessionEnds
    const mark = app.mark()
    await app.get('/index.php?q=reports')
    // A signed-out answer is a refresh here: the page is asked once more to compare it with its anonymous control.
    const settled = sessionEnds ? ['reports'] : []
    assert.deepEqual(
      app.credentialedSince(mark),
      ['reports', ...settled, 'billing', 'home'].map(q => `/index.php?q=${q}`),
    )
    assert.equal(app.count('broker.persona_dead'), sessionEnds ? 1 : 0)
    assert.equal(app.count('broker.persona_auth.death_uncorroborated'), sessionEnds ? 0 : 1)
  })
