/**
 * What a page that answers the persona exactly as it answers a signed-out caller proves about the session (in-process,
 * no network). When the page is gone, throttled or down for everyone, the two answers match while the session lives, so
 * the match alone must not end it. Twin: a session that did end is still found dead when one page answers that way.
 *
 * And a long walk must end: a caller that gives up mid-walk leaves the death undecided, so the next refusals have to
 * finish the walk instead of starting it again. A page asked before the caller gave up may have healed since, so it must
 * refuse once more: 150 pages take five refusals, and no walk ever restarts from nothing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { type LabWireRequest, labPersona, personaBrokerLab } from './helpers/persona-broker-lab.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const LIVE = 'sid=live'
const PAGES = ['/home', '/profile', '/settings', '/billing']

const memberLab = (
  t: Parameters<typeof personaBrokerLab>[0],
  answer: (req: LabWireRequest, signedIn: boolean) => number,
) =>
  personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', LIVE)],
    route: req => ({ status: answer(req, req.cookie === LIVE) }),
    clock: virtualHostRuntime(),
  })

for (const outage of [404, 429, 500, 503])
  test(`the session lives, /billing refuses it and every other page answers ${outage} to everyone: alive`, async t => {
    let down = false
    const lab = memberLab(t, ({ pathAndQuery }, signedIn) => {
      if (!down) return signedIn ? 200 : 401
      return pathAndQuery === '/billing' ? 401 : outage
    })
    for (const path of PAGES) {
      assert.equal((await lab.send('member', 'GET', path)).status, 200)
      lab.advance(2)
    }
    down = true
    assert.equal((await lab.send('member', 'GET', '/billing')).status, 401)
    assert.equal(lab.count('broker.persona_dead'), 0)
    down = false
    assert.equal((await lab.send('member', 'GET', '/home')).status, 200, 'the session still works')
  })

test('the member deleted the only record it had read, then a page refuses it: alive, and DELETE is not blamed', async t => {
  let deleted = false
  const lab = memberLab(t, ({ method, pathAndQuery }, signedIn) => {
    if (pathAndQuery === '/items/7' && deleted) return 404
    if (!signedIn || pathAndQuery === '/admin') return 401
    if (method === 'DELETE') deleted = true
    return method === 'DELETE' ? 204 : 200
  })
  assert.equal((await lab.send('member', 'GET', '/items/7')).status, 200)
  lab.advance(2)
  assert.equal((await lab.send('member', 'DELETE', '/items/7')).status, 204)
  lab.advance(2)
  assert.equal((await lab.send('member', 'GET', '/admin')).status, 401)
  assert.equal(lab.count('broker.persona_dead'), 0)
  assert.equal(lab.count('broker.session_self_brick_quarantined'), 0)
})

test('twin: the session ended, one page answers 503 to everyone and the others refuse it: dead', async t => {
  let ended = false
  const lab = memberLab(t, ({ pathAndQuery }, signedIn) => {
    if (signedIn && !ended) return 200
    return ended && pathAndQuery === '/home' ? 503 : 401
  })
  for (const path of PAGES) {
    assert.equal((await lab.send('member', 'GET', path)).status, 200)
    lab.advance(2)
  }
  ended = true
  assert.equal((await lab.send('member', 'GET', '/billing')).status, 401)
  assert.equal(lab.count('broker.persona_dead'), 1)
})

test('the session ended after 150 pages: five refusals, each cut short at the request rate, find it dead', async t => {
  let ended = false
  const lab = memberLab(t, (_req, signedIn) => (signedIn && !ended ? 200 : 401))
  for (let i = 0; i < 150; i++) {
    lab.advance(1_000)
    assert.equal((await lab.send('member', 'GET', `/p${i}`)).status, 200)
  }
  ended = true
  for (let i = 0; i < 5 && lab.count('broker.persona_dead') === 0; i++)
    assert.equal((await lab.send('member', 'GET', `/p${i}`)).status, 401)
  assert.equal(lab.count('broker.persona_dead'), 1)
})
