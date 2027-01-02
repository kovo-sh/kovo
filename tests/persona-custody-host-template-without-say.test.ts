/**
 * The persona's liveness template may be a page that hides from signed-out callers with a plain 403, 404 or 500
 * (in-process, no network). Its refusal cannot tell a dead session from a live one, so the other pages decide; when none
 * can, a persona that can log in again does so, and one that cannot is kept.
 *
 * Twins: a live session whose template was deleted, or whose pages all fail for everyone, never dies or logs in again
 * while a page still answers it.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import type { PersonaReauth } from '../src/server/boundary/transport/persona-auth-custody-types.ts'
import { labPersona, labTemplate, personaBrokerLab, tick } from './helpers/persona-broker-lab.ts'

const FIRST = 'tok_first_login_1'
const SECOND = 'tok_second_login_2'

interface Refusal {
  /** Pages read while the session lived; the first one is the liveness template. */
  readonly read: readonly string[]
  readonly refused: readonly ['GET' | 'POST', string]
  readonly canLogin: boolean
  /** The app's answer to one request after the change. */
  readonly after: (path: string, signedIn: boolean) => number
  /** Whether the change also ended the session. */
  readonly sessionEnds: boolean
}

async function refusedOnce(t: TestContext, c: Refusal) {
  let changed = false
  let logins = 0
  const live = new Set([FIRST])
  const lab = personaBrokerLab(t, {
    personas: [labPersona('m', 'bearer', FIRST)],
    route: ({ authorization, pathname }) => {
      const signedIn = live.has(authorization.replace('Bearer ', ''))
      return { status: changed ? c.after(pathname, signedIn) : signedIn ? 200 : 401 }
    },
  })
  const mint = async () => {
    logins += 1
    live.add(SECOND)
    return { secret: SECOND }
  }
  const reauth: PersonaReauth = c.canLogin
    ? { kind: 'remint', mint }
    : { kind: 'static_unrecoverable', reason: 'no login' }
  t.after(
    lab.broker.bindRunPersonaCustody(lab.runId, {
      reauth: new Map([['m', reauth]]),
      pool: new PersonaSessionPool(),
    }),
  )
  for (const path of c.read) {
    assert.equal((await lab.send('m', 'GET', path)).status, 200)
    await tick()
  }
  changed = true
  if (c.sessionEnds) live.delete(FIRST)
  await lab.send('m', ...c.refused)
  return {
    logins,
    deaths: lab.count('broker.persona_dead'),
    template: lab.find('broker.persona_dead')?.detail.livenessTemplate,
    unconfirmed: lab.count('broker.persona_auth.death_uncorroborated'),
  }
}

/** Signed-out callers get `hidden` on `/hidden` and 401 elsewhere. */
const hiding = (hidden: number) => (path: string, signedIn: boolean) =>
  signedIn ? 200 : path === '/hidden' ? hidden : 401
const NEVER_READ = [
  ['POST', '/act'],
  ['GET', '/unread'],
] as const

for (const hidden of [403, 404, 500])
  for (const refused of NEVER_READ)
    for (const read of [['/hidden'], ['/hidden', '/home']])
      test(`session ended, template hides with ${hidden}, read ${read.join(' ')}, ${refused[0]} refused: logs in again`, async t => {
        const c = { read, refused, after: hiding(hidden), sessionEnds: true }
        const { logins, deaths } = await refusedOnce(t, { ...c, canLogin: true })
        assert.deepEqual({ logins, deaths }, { logins: 1, deaths: 0 })
      })

for (const read of [
  ['/hidden', '/home'],
  ['/home', '/hidden'],
])
  test(`session ended and no login, read ${read.join(' ')}: dead on the page that can tell`, async t => {
    const c = { read, refused: ['POST', '/act'], after: hiding(404), sessionEnds: true } as const
    const { deaths, template } = await refusedOnce(t, { ...c, canLogin: false })
    assert.deepEqual({ deaths, template }, { deaths: 1, template: labTemplate('/home') })
  })

for (const canLogin of [true, false])
  test(`twin: live session, template deleted, /home answers (${canLogin ? 'can' : 'cannot'} log in): kept`, async t => {
    const after = (path: string, signedIn: boolean) =>
      path === '/item' ? 404 : path === '/home' && signedIn ? 200 : 401
    const c = { read: ['/item', '/home'], refused: ['POST', '/act'], after } as const
    const { logins, deaths } = await refusedOnce(t, { ...c, canLogin, sessionEnds: false })
    assert.deepEqual({ logins, deaths }, { logins: 0, deaths: 0 })
  })

for (const broken of [403, 404, 500])
  for (const refused of [['POST', '/act'] as const, ['GET', '/billing'] as const])
    test(`twin: live session without login, ${refused.join(' ')} refused, every other page ${broken} for everyone: kept`, async t => {
      const after = (path: string) => (path === refused[1] ? 401 : broken)
      const c = { read: ['/home', '/profile', '/billing'], refused, after, canLogin: false }
      const { deaths, unconfirmed } = await refusedOnce(t, { ...c, sessionEnds: false })
      assert.deepEqual({ deaths, unconfirmed }, { deaths: 0, unconfirmed: 1 })
    })
