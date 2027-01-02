/**
 * A page that hides from signed-out callers (403, 404 or 500 instead of 401) is among the pages a persona has read
 * (in-process, no network). Once the session ends, that page answers the persona exactly as it answers a caller without
 * credentials. That answer is no sign of a live session, so it must not keep the dead persona alive.
 *
 * Nor is it a sign of a dead one: a page deleted or failing for everyone answers a live session the same way.
 *
 * Twins that must stay alive: the hidden page still answers 2xx, it refuses the persona (403) in another way than it
 * refuses a signed-out caller (401), or every other page fails for everyone.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { labPersona, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const LIVE = 'sid=live'

async function deathsAfter(
  t: Parameters<typeof personaBrokerLab>[0],
  answer: (path: string, signedIn: boolean) => number,
): Promise<{ deaths: number; asked: string }> {
  let changed = false
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', LIVE)],
    route: ({ cookie, pathAndQuery }) => {
      const signedIn = cookie === LIVE
      return { status: signedIn && !changed ? 200 : answer(pathAndQuery, signedIn) }
    },
  })
  for (const path of ['/hidden', '/home', '/profile', '/billing']) {
    assert.equal((await lab.send('member', 'GET', path)).status, 200)
    await tick()
  }
  changed = true
  const mark = lab.mark()
  assert.equal((await lab.send('member', 'GET', '/billing')).status, 401)
  await tick()
  return {
    deaths: lab.count('broker.persona_dead'),
    asked: lab.credentialedSince(mark).join(' '),
  }
}

for (const hidden of [403, 404, 500])
  test(`the session ended and /hidden answers ${hidden} to everyone signed out: dead`, async t => {
    const { deaths, asked } = await deathsAfter(t, path => (path === '/hidden' ? hidden : 401))
    assert.equal(deaths, 1, `persona_dead; asked: ${asked}`)
  })

test('twin: the session lives, only /hidden still answers 2xx: alive', async t => {
  const { deaths, asked } = await deathsAfter(t, (path, signedIn) =>
    path !== '/hidden' ? 401 : signedIn ? 200 : 404,
  )
  assert.equal(deaths, 0, `persona_dead; asked: ${asked}`)
})

test('twin: /hidden refuses the persona 403 but a signed-out caller 401: alive', async t => {
  const { deaths, asked } = await deathsAfter(t, (path, signedIn) =>
    path === '/hidden' && signedIn ? 403 : 401,
  )
  assert.equal(deaths, 0, `persona_dead; asked: ${asked}`)
})

for (const broken of [403, 404, 500])
  test(`twin: one page refuses a live session while the others answer ${broken} to everyone: alive`, async t => {
    const { deaths, asked } = await deathsAfter(t, path => (path === '/billing' ? 401 : broken))
    assert.equal(deaths, 0, `persona_dead; asked: ${asked}`)
  })

/** The shared session read `/item`; an isolated sibling then logs in and `/item` answers `after(signedIn)`. */
async function concurrencyAfterSiblingLogin(
  t: Parameters<typeof personaBrokerLab>[0],
  after: (signedIn: boolean) => number,
): Promise<{ mode: unknown; asked: string }> {
  let siblingLoggedIn = false
  const lab = personaBrokerLab(t, {
    personas: [labPersona('member', 'cookie', LIVE)],
    route: ({ cookie, pathname }) => ({
      status: pathname !== '/item' || !siblingLoggedIn ? 200 : after(cookie === LIVE),
    }),
    mintIsolatedSession: async () => {
      siblingLoggedIn = true
      return mintedLogin({ headers: { Cookie: 'sid=sibling' } })
    },
  })
  assert.equal((await lab.send('member', 'GET', '/item')).status, 200)
  await tick()
  const mark = lab.mark()
  await lab.send('member', 'GET', '/other', { session: brokerSessionHandle('r1:1') })
  return {
    mode: lab.find('broker.persona_session_concurrency_classified')?.detail.mode,
    asked: lab.credentialedSince(mark).join(' '),
  }
}

for (const broken of [403, 404, 500])
  test(`a sibling login while /item answers ${broken} to everyone: concurrency stays unknown`, async t => {
    const { mode, asked } = await concurrencyAfterSiblingLogin(t, () => broken)
    assert.match(asked, /\/item/, 'the shared session was asked')
    assert.equal(mode, undefined)
  })

test('a sibling login that evicts the shared session (401) is single-session; one that does not is concurrent', async t => {
  assert.equal((await concurrencyAfterSiblingLogin(t, () => 401)).mode, 'single_session')
  const kept = await concurrencyAfterSiblingLogin(t, signedIn => (signedIn ? 200 : 401))
  assert.equal(kept.mode, 'concurrent')
})
