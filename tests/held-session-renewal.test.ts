/**
 * Kovo never opens the check page of a captured session while an active run has changed it. That says nothing about the
 * account: its renewals wait a moment each, its circuit never opens, and the first one after the other run ended reaches the
 * browser. The real store, auth manager and session pool, with a scripted browser and the clock of the test.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { personaRevocationEpoch } from '../src/server/boundary/custody/vault.ts'
import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import { placeRun } from './helpers/place-run.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'
import { refresherInputsStore } from './helpers/refresher-inputs-store.ts'

/** The pool's first pause after a renewal that failed. */
const PAUSE_MS = 2_000
/** One more than the failures that open the pool's circuit. */
const TRIES = 4
const WORDS =
  'Refusing automated browser session refresh on "/settings": path was modified by the active run.'

/** Two active runs of one project, and the account's manager; its browser shows a signed-in page. */
function twoRuns(t: TestContext) {
  const stored = refresherInputsStore(t)
  const { store, projectId, personaId, startRun } = stored
  const older = startRun(1_000)
  const newer = startRun(2_000)
  let launches = 0
  let offsetMs = 0
  const manager = new PersonaAuthManager({
    resolveHost: async () => ['127.0.0.1'],
    sessionPoolOptions: { now: () => Date.now() + offsetMs },
    launchBrowserSession: async () => {
      launches += 1
      let at = 'about:blank'
      const cookie = {
        ...{
          name: 'sid',
          value: `sess_renewed_${launches}_5678`,
          domain: 'app.northstar.localhost',
        },
        ...{ path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const },
      }
      return asAuthBrowserDriver({
        newContext: async () => ({
          browser: idleBrowserCdp,
          addInitScript: async () => undefined,
          route: async () => undefined,
          routeWebSocket: async () => undefined,
          newPage: async () => ({
            goto: async (url: string) => {
              at = url
              return {
                ...{ url: () => url, status: () => 200 },
                headers: () => ({ 'content-type': 'text/html' }),
                text: async () => '<html><main>Account home</main></html>',
              }
            },
            url: () => at,
            on: () => undefined,
            close: async () => undefined,
          }),
          storageState: async () => ({ cookies: [cookie], origins: [] }),
          close: async () => undefined,
        }),
        close: async () => undefined,
      })
    },
  })
  t.after(() => manager.stopAll())
  const eventsOf = (kind: string) => {
    store.flushNow()
    return store.eventsAfter(newer, 0, 10_000).filter(event => event.kind === kind)
  }
  return {
    ...{ ...stored, older, newer, eventsOf },
    start: () => manager.startRunRefreshers(store, newer, projectId, [personaId]),
    renew: () =>
      manager.sessions.refresh(
        'alice',
        expiredAt(manager.sessions.generation('alice', newer)),
        newer,
      ),
    session: () => manager.sessions.session('alice', newer),
    revocations: () => personaRevocationEpoch(newer, personaId),
    launches: () => launches,
    later: (ms: number) => void (offsetMs += ms),
  }
}

test('renewals held back by the write of another run never close the account, and the first one after it works', async t => {
  const lab = twoRuns(t)
  await lab.start()
  assert.equal(lab.launches(), 1)
  const held = lab.session()
  const revocations = lab.revocations()
  lab.write(lab.older, '/settings')
  for (let i = 0; i < TRIES; i += 1) {
    assert.deepEqual([await lab.renew(), await lab.renew()], ['failed', 'paced'])
    lab.later(PAUSE_MS)
  }
  assert.equal(lab.launches(), 1, 'a browser opened while the check page was changed')
  assert.equal(lab.session(), held, 'a held renewal hands out no other session')
  assert.equal(lab.revocations(), revocations, 'nobody showed the session to be over')
  const warnings = lab.eventsOf('persona.refresh_failed').map(({ message }) => message)
  assert.deepEqual(warnings, [`Session refresh warning for persona alice: ${WORDS}`])

  placeRun(lab.store, lab.older, { status: 'stopped' })
  assert.equal(await lab.renew(), 'refreshed')
  assert.equal(lab.launches(), 2)
  assert.notEqual(lab.session()?.value, held?.value)

  // After a renewal that worked, the next time it is held back is told again.
  lab.later(60_000)
  lab.write(lab.newer, '/settings')
  assert.equal(
    await lab.renew(),
    'paced',
    'the renewed session was refused before it was ever served',
  )
  lab.later(PAUSE_MS)
  assert.equal(await lab.renew(), 'failed')
  assert.equal(lab.eventsOf('persona.refresh_failed').length, 2)
})

test('a run whose first sign-in is held back ends with the same sentence, and opens no browser', async t => {
  const lab = twoRuns(t)
  lab.write(lab.older, '/settings')
  await assert.rejects(lab.start(), (error: unknown) => {
    assert.ok(error instanceof Error)
    assert.equal(error.message, WORDS)
    return true
  })
  assert.equal(lab.launches(), 0)
  assert.equal(lab.session(), null)
  const ended = lab.eventsOf('timeline.step_ended').at(-1)?.detail as
    | { outcome?: { error?: unknown } }
    | undefined
  assert.deepEqual(ended?.outcome?.error, {
    ...{ name: 'PersonaAuthError', code: 'AUTH_FAILED', message: WORDS },
  })
})
