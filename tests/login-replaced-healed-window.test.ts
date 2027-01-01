/**
 * The app answers for a while as if nobody were signed in, and lets nobody sign in. Once the page the session was found
 * dead on serves it again, the account is healed and its answers count, with one account as with two. Twins: a session
 * that is over stays refused, and what it is answered never counts.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { CHECK_PAGE, signedInRunLab } from './helpers/signed-in-run-lab.ts'

const HEALED = 'broker.persona_auth.healed'
const DEGRADED = 'broker.persona_auth.degraded'
const FENCED = 'refused persona_degraded'
const STALE = '200 stale_generation'

/** `/api/notes` is the account's first page; `/api/closed` turns everybody away; `/open` serves whoever sends a credential. */
async function troubledApp(t: TestContext, handles: readonly string[]) {
  const outage = { on: false }
  const lab = await signedInRunLab(t, {
    handles,
    route: ({ pathname, isLive, hasCredential }) => {
      if (pathname === '/api/closed') return { status: 401 }
      if (pathname === '/open') return { status: hasCredential ? 200 : 401 }
      return isLive && !outage.on ? { status: 200, body: '{"ok":true}' } : { status: 401 }
    },
  })
  for (const handle of handles) assert.equal(await lab.get(handle, '/api/notes'), '200')
  lab.app.letsIn = false
  outage.on = true
  assert.match(await lab.get('alice', '/api/notes'), /^401/)
  assert.equal(lab.count(DEGRADED), 1)
  lab.later()
  return { lab, outage }
}

for (const handles of [['alice'], ['alice', 'bob']])
  for (const [how, page] of [
    ['the page itself', '/api/notes'],
    ['the host asking it after a refusal', '/api/closed'],
  ] as const)
    test(`${handles.length} account(s), healed by ${how}: its answers count`, async t => {
      const { lab, outage } = await troubledApp(t, handles)
      outage.on = false
      await lab.get('alice', page)
      assert.equal(lab.count(HEALED), 1)
      const reads = ['/api/board', CHECK_PAGE, '/api/notes', '/open']
      const answers = []
      for (const path of reads) answers.push(await lab.get('alice', path))
      assert.deepEqual(answers, ['200', '200', '200', '200'])
    })

test('twin: a session that is over stays refused, and a page open to any credential heals nothing', async t => {
  const { lab, outage } = await troubledApp(t, ['alice'])
  outage.on = false
  lab.live.clear()
  for (const path of ['/open', '/api/closed', '/api/notes']) {
    assert.notEqual(await lab.get('alice', path), '200', path)
    assert.equal(await lab.get('alice', path), FENCED)
    lab.later()
  }
  assert.equal(lab.count(HEALED), 0)
})

test('twin: an answer sent before the session died heals nothing when it arrives afterwards', async t => {
  let answer: () => void = () => {}
  let sent: () => void = () => {}
  const answered = new Promise<void>(resolve => (answer = resolve))
  const departed = new Promise<void>(resolve => (sent = resolve))
  let isSlow = false
  const lab = await signedInRunLab(t, {
    handles: ['alice'],
    route: async ({ isLive }) => {
      if (isSlow) {
        isSlow = false
        sent()
        await answered
      }
      return { status: isLive ? 200 : 401 }
    },
  })
  assert.equal(await lab.get('alice', '/api/notes'), '200')
  isSlow = true
  const slow = lab.get('alice', '/api/notes')
  await departed
  lab.later(1_000)
  lab.live.clear()
  lab.app.letsIn = false
  assert.match(await lab.get('alice', '/api/board'), /^401/)
  assert.equal(lab.count(DEGRADED), 1)
  answer()
  assert.equal(await slow, STALE)
  assert.equal(lab.count(HEALED), 0)
  assert.equal(await lab.get('alice', '/api/board'), FENCED)
})

test('twin: a page that never refused the dead session does not make its answers count', async t => {
  let mints = 0
  const lab = await signedInRunLab(t, {
    handles: ['alice'],
    route: ({ pathname, isLive, hasCredential }) => ({
      status: pathname === '/open' ? (hasCredential ? 200 : 401) : isLive ? 200 : 401,
    }),
    mintIsolatedSession: async () => {
      if ((mints += 1) > 1) throw new Error('the app lets nobody sign in')
      return mintedLogin({ headers: { Authorization: 'Bearer opaque-isolated-0123456789' } })
    },
  })
  assert.equal(await lab.get('alice', '/open'), '200')
  lab.live.clear()
  lab.app.letsIn = false
  // The check page says the session is over; `/open` still serves it, so no death is confirmed.
  assert.match(await lab.get('alice', '/api/notes'), /^401/)
  assert.equal(lab.count(DEGRADED), 0)
  assert.equal(await lab.get('alice', '/open'), STALE)
  // An isolated login of the account dies too and cannot be renewed: that alone degrades the account.
  await lab.get('alice', '/api/notes', { session: brokerSessionHandle('r1:1') })
  assert.equal(lab.count(DEGRADED), 1)
  lab.later()
  assert.equal(await lab.get('alice', '/open'), STALE)
  assert.equal(await lab.get('alice', '/open'), STALE)
})
