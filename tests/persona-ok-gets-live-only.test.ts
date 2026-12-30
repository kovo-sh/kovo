/**
 * The persona's known-good GET store holds only pages whose latest known answer is `2xx` (real in-process broker and
 * custody, no network). Whichever way a page is found refused, it never confirms a later death while a live page is
 * left; a new `2xx` makes it a witness again, and with no live page left it is asked once more. Every case has a twin where the session really ends, and that death is still confirmed.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

function app(t: TestContext) {
  const refused = new Set<string>()
  const state = { alive: true }
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', 'sid=live')],
    // `/list` bounces whoever it refuses to the public `/welcome`; every other page answers 401.
    route: ({ cookie, pathname, pathAndQuery }) => {
      if (pathname === '/welcome') return { status: 200 }
      if (cookie === 'sid=live' && state.alive && !refused.has(pathAndQuery)) return { status: 200 }
      return pathname === '/list'
        ? { status: 302, headers: { location: '/welcome' } }
        : { status: 401 }
    },
  })
  const get = async (path: string) => {
    const { status } = await lab.send('member', 'GET', path)
    await tick()
    return status
  }
  const cooldown = () => lab.advance(PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs + 1)
  const deaths = () => lab.count('broker.persona_dead')
  return { ...lab, refused, state, get, cooldown, deaths }
}

for (const sessionEnds of [false, true]) {
  const outcome = sessionEnds ? 'the session ends: dead' : 'the session lives: alive'

  test(`a liveness page refused while probed for another request is no witness; ${outcome}`, async t => {
    const a = app(t)
    for (const page of ['/home', '/reports', '/profile']) assert.equal(await a.get(page), 200)
    a.refused.add('/home').add('/secret')
    const first = a.mark()
    assert.equal(await a.get('/secret'), 401)
    assert.deepEqual(a.credentialedSince(first), ['/secret', '/home', '/profile'])
    assert.equal(a.deaths(), 0)

    a.refused.add('/profile')
    a.state.alive = !sessionEnds
    const second = a.mark()
    assert.equal(await a.get('/profile'), 401)
    assert.deepEqual(a.credentialedSince(second), ['/profile', '/reports'])
    assert.equal(a.deaths(), sessionEnds ? 1 : 0)
  })

  test(`a refused page that answers 2xx again is a witness again; ${outcome}`, async t => {
    const a = app(t)
    for (const page of ['/home', '/reports']) assert.equal(await a.get(page), 200)
    a.refused.add('/reports')
    assert.equal(await a.get('/reports'), 401)
    a.refused.delete('/reports')
    assert.equal(await a.get('/reports'), 200)

    a.refused.add('/home')
    a.state.alive = !sessionEnds
    const mark = a.mark()
    assert.equal(await a.get('/home'), 401)
    assert.deepEqual(a.credentialedSince(mark), ['/home', '/reports'])
    assert.equal(a.deaths(), sessionEnds ? 1 : 0)
  })

  test(`the page that healed a degraded persona is a witness again; ${outcome}`, async t => {
    const a = app(t)
    for (const page of ['/home', '/reports']) assert.equal(await a.get(page), 200)
    a.state.alive = false
    assert.equal(await a.get('/home'), 401)
    assert.equal(a.deaths(), 1, 'both pages answered dead')
    a.state.alive = true
    a.refused.add('/secret')
    a.cooldown()
    await a.get('/secret')
    assert.equal(await a.get('/reports'), 200, 'the re-probe of /home healed the persona')

    a.refused.add('/reports')
    a.state.alive = !sessionEnds
    a.cooldown()
    const mark = a.mark()
    assert.equal(await a.get('/reports'), 401)
    assert.deepEqual(a.credentialedSince(mark), ['/reports', '/home'])
    assert.equal(a.deaths(), sessionEnds ? 2 : 1)
  })

  test(`a witness refused by an outage that healed is asked before the next death; ${outcome}`, async t => {
    const a = app(t)
    for (const page of ['/home', '/reports']) assert.equal(await a.get(page), 200)
    a.state.alive = false
    assert.equal(await a.get('/home'), 401)
    assert.equal(a.deaths(), 1, 'both pages answered dead')
    a.state.alive = true
    a.refused.add('/secret')
    a.cooldown()
    await a.get('/secret')

    // Nobody asked for `/reports` since the heal: its dead answer came from the outage.
    a.refused.add('/home')
    a.state.alive = !sessionEnds
    a.cooldown()
    const mark = a.mark()
    assert.equal(await a.get('/home'), 401)
    assert.deepEqual(a.credentialedSince(mark), ['/home', '/reports'])
    assert.equal(a.deaths(), sessionEnds ? 2 : 1)
    if (sessionEnds) return

    // `/reports` answered `2xx`, so it is a live witness again and the refused `/home` is not asked.
    assert.equal(await a.get('/profile'), 200)
    a.refused.add('/profile')
    const next = a.mark()
    assert.equal(await a.get('/profile'), 401)
    assert.deepEqual(a.credentialedSince(next), ['/profile', '/reports'])
    assert.equal(a.deaths(), 1)
  })

  test(`a page still refused never hides one an outage refused; ${outcome}`, async t => {
    const a = app(t)
    for (const page of ['/home', '/reports']) assert.equal(await a.get(page), 200)
    a.state.alive = false
    assert.equal(await a.get('/home'), 401)
    a.state.alive = true
    a.refused.add('/secret')
    a.cooldown()
    await a.get('/secret')

    // `/profile` is refused on its own while `/home` vouches for the session, then `/home` is refused too.
    assert.equal(await a.get('/profile'), 200)
    a.refused.add('/profile')
    assert.equal(await a.get('/profile'), 401)
    assert.equal(a.deaths(), 1)
    a.refused.add('/home')
    a.state.alive = !sessionEnds
    const mark = a.mark()
    assert.equal(await a.get('/home'), 401)
    assert.deepEqual(a.credentialedSince(mark), ['/home', '/profile', '/reports'])
    assert.equal(a.deaths(), sessionEnds ? 2 : 1)
  })

  test(`a sibling query bounced like a signed-out visitor is no witness; ${outcome}`, async t => {
    const a = app(t)
    for (const page of ['/home', '/reports', '/list?q=1']) assert.equal(await a.get(page), 200)
    a.refused.add('/list?q=1').add('/list?q=2')
    const first = a.mark()
    await a.get('/list?q=2')
    assert.deepEqual(a.credentialedSince(first).slice(0, 2), ['/list?q=2', '/list?q=1'])
    assert.equal(a.deaths(), 0)

    a.refused.add('/home')
    a.state.alive = !sessionEnds
    a.cooldown()
    const second = a.mark()
    assert.equal(await a.get('/home'), 401)
    const asked = a.credentialedSince(second)
    assert.ok(!asked.includes('/list?q=1'), `asked: ${asked.join(' ')}`)
    assert.ok(asked.includes('/reports'), `asked: ${asked.join(' ')}`)
    assert.equal(a.deaths(), sessionEnds ? 1 : 0)
  })
}
