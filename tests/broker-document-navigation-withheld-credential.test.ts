/**
 * A document load leaves a persona's bearer token out, as a browser does. Its `401` answers for that omission, so it is no
 * evidence about the persona's session, even when the session jar added an incidental (locale) cookie to the load.
 * Real broker, custody and jar over an in-process app; the twins pin that real session deaths still recover.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { LabWireReply, LabWireRequest } from './helpers/persona-broker-lab.ts'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const TOKEN = 'tok_documentload01'
const DOCUMENT = {
  egress: {
    ...({ plane: 'page_http', roundId: null, load: 'document' } as const),
    admitRepeatedWrite: async () => {},
  },
}
const SESSION_EVENTS = ['broker.persona_dead', 'broker.persona_auth.death_uncorroborated']

/** `/page` opens with the persona's credential alone; every answer sets a locale cookie, which signs nobody in. */
function lab(
  t: TestContext,
  authKind: 'bearer' | 'cookie',
  reauth?: Parameters<typeof personaBrokerLab>[1]['reauth'],
) {
  const app = { alive: true }
  const secret = authKind === 'bearer' ? TOKEN : `sid=${TOKEN}`
  const admits = (req: LabWireRequest) =>
    app.alive && (req.authorization === `Bearer ${TOKEN}` || req.cookie.includes(`sid=${TOKEN}`))
  const route = (req: LabWireRequest): LabWireReply => ({
    status: admits(req) || req.pathname === '/open' ? 200 : 401,
    headers: { 'set-cookie': 'locale=en; Path=/' },
  })
  const personas = [labPersona('m', authKind, secret)]
  return { app, ...personaBrokerLab(t, { personas, route, ...(reauth ? { reauth } : {}) }) }
}

test('a 401 document sent without the bearer token never degrades the live persona', async t => {
  const l = lab(t, 'bearer')
  assert.equal((await l.send('m', 'GET', '/page')).status, 200)
  await tick()
  const mark = l.mark()
  assert.equal((await l.send('m', 'GET', '/page', DOCUMENT)).status, 401)
  assert.deepEqual(
    l.wire.slice(mark).map(r => [r.pathname, r.authorization, r.cookie]),
    [['/page', '', 'locale=en']],
    'the document carries the incidental cookie alone, and nothing is probed or retried',
  )
  for (const kind of SESSION_EVENTS) assert.equal(l.count(kind), 0, kind)
  assert.equal(l.count('broker.persona_auth.withheld_carrier_rejected'), 1)
  await tick()
  assert.equal((await l.send('m', 'GET', '/page')).status, 200, 'the persona is not fenced')
})

test('a 401 document sent without the bearer token never asks for a new sign-in', async t => {
  let logins = 0
  const l = lab(t, 'bearer', async () => {
    logins += 1
    return { kind: 'refreshed' }
  })
  await l.send('m', 'GET', '/page')
  await tick()
  assert.equal((await l.send('m', 'GET', '/page', DOCUMENT)).status, 401)
  assert.equal(logins, 0)
  // Twin: the same refusal of a request that carried the token does ask.
  l.app.alive = false
  assert.equal((await l.send('m', 'GET', '/page')).status, 401)
  assert.equal(logins, 1)
})

test('a 200 document sent without the bearer token is no proof that its session lives', async t => {
  const l = lab(t, 'bearer')
  await l.send('m', 'GET', '/page')
  await tick()
  await l.send('m', 'GET', '/open', DOCUMENT)
  await tick()
  l.app.alive = false
  const mark = l.mark()
  assert.equal((await l.send('m', 'GET', '/page')).status, 401)
  assert.equal(l.count('broker.persona_dead'), 1, 'the dead token is still found dead')
  assert.ok(!l.wire.slice(mark).some(r => r.pathname === '/open'), 'the open page is no witness')
})

test('TP twin: a 401 document that carried the vault cookie is still session evidence', async t => {
  const l = lab(t, 'cookie')
  assert.equal((await l.send('m', 'GET', '/page')).status, 200)
  await tick()
  l.app.alive = false
  assert.equal((await l.send('m', 'GET', '/page', DOCUMENT)).status, 401)
  assert.equal(l.count('broker.persona_dead'), 1)
  assert.equal(l.count('broker.persona_auth.withheld_carrier_rejected'), 0)
})
