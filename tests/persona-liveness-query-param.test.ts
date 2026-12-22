/**
 * Persona liveness identity is template AND exact query (Rung-1, real in-process `RequestBroker` + real custody, a
 * table-driven app transport, no network). A cookie persona whose `2xx` on `/issues.json?key=abc` rode a
 * query-carried credential must never have liveness migrated onto the bare `/issues.json` (template-equal, query
 * stripped): that bare `401` is a restricted route, not the session dying, so it yields 0 `death_uncorroborated` /
 * 0 `degraded`. Exact-request deaths still confirm (true-positive control).
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { sameLivenessRequest } from '../src/server/boundary/transport/persona-liveness-request.ts'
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
  // Own verdict on the exact request; a superseded liveness template is never a corroboration witness.
  assert.deepEqual(app.credentialedSince(mark), ['/issues.json?key=abc'])
  assert.equal(app.count('broker.persona_auth.degraded'), 1)
})
