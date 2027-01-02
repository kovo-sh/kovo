/**
 * Death corroboration across queries of one endpoint (real in-process `RequestBroker` + real custody, a table-driven
 * app transport, no network): two `2xx` queries of a route that later refuses the persona never confirm each other's
 * `401` while another private page still answers; when that page refuses too, the session is dead. An app that serves
 * every page from one script still has its other queries as witnesses.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

/** Every route needs the cookie; `refuses` decides which requests also refuse the signed-in persona. */
function refusingApp(t: TestContext) {
  const state = { refuses: (_pathAndQuery: string): boolean => false }
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', 'sid=live')],
    route: req => ({
      status: req.cookie !== 'sid=live' || state.refuses(req.pathAndQuery) ? 401 : 200,
    }),
  })
  const get = async (pathAndQuery: string) => {
    const { status } = await lab.send('member', 'GET', pathAndQuery)
    await tick()
    return status
  }
  return { ...lab, state, get }
}

const REPORT_PAGES = ['/dashboard', '/profile', '/report?page=a', '/report?page=b']

test('a route that starts refusing the persona never kills it through its own other query', async t => {
  const app = refusingApp(t)
  for (const path of REPORT_PAGES) assert.equal(await app.get(path), 200)
  app.state.refuses = path => path.startsWith('/report')
  const mark = app.mark()
  assert.equal(await app.get('/report?page=b'), 401)
  assert.ok(app.credentialedSince(mark).includes('/profile'), 'another endpoint is the witness')
  assert.equal(app.count('broker.persona_auth.death_uncorroborated'), 1)
  assert.equal(app.count('broker.persona_dead'), 0)
  assert.equal(app.count('broker.persona_auth.degraded'), 0)
  assert.equal(await app.get('/profile'), 200, 'the live persona is not fenced')
})

test('true positive: a session refused on every endpoint is still confirmed dead', async t => {
  const app = refusingApp(t)
  for (const path of REPORT_PAGES) assert.equal(await app.get(path), 200)
  app.state.refuses = () => true
  assert.equal(await app.get('/report?page=b'), 401)
  assert.equal(app.count('broker.persona_dead'), 1)
  assert.equal(app.count('broker.persona_auth.degraded'), 1)
})

const SCRIPT_PAGES = ['/index.php?q=home', '/index.php?q=profile', '/index.php?q=report']

test('one-script app: another query keeps a live session, and confirms a dead one', async t => {
  for (const alive of [true, false]) {
    const app = refusingApp(t)
    for (const path of SCRIPT_PAGES) assert.equal(await app.get(path), 200)
    app.state.refuses = path => !alive || path === '/index.php?q=report'
    const mark = app.mark()
    assert.equal(await app.get('/index.php?q=report'), 401)
    assert.ok(app.credentialedSince(mark).includes('/index.php?q=profile'))
    assert.equal(app.count('broker.persona_dead'), alive ? 0 : 1)
  }
})
