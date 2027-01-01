/**
 * A refresh token belongs to the runs that are still going: an answer that arrives after a run has ended does not make
 * that run its owner again. Twin: a run that still goes on finds the token the answer brought.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  joinRunRefreshFlight,
  latestPersonaRefreshToken,
  personaRefreshFlightKey,
  recordPersonaRefreshToken,
} from '../src/server/boundary/auth/persona-refresh-flight.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const APP = 'https://app-a.example'
const settled = () => new Promise<void>(resolve => void setImmediate(resolve))

/** Accounts of `runs` signed in with one refresh token; the app holds its answer to a renewal until `answer`. */
async function renewingRuns(t: TestContext, runs: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-finished-run-'))
  const storage = new Store(dir)
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Finished run', seeds: [APP], environment: 'public' },
  })
  const { id } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'alice', roleLabel: 'Member' },
    ...{
      originAllowlist: [APP],
      authKind: 'login',
      secret: 'MemberPassword!42',
      canaryMarkers: [],
    },
    loginConfig: {
      ...{ adapter: 'json', email: 'alice@app-a.example', loginUrl: `${APP}/api/login` },
      ...{ tokenJsonPath: 'access_token', refreshUrl: `${APP}/api/refresh` },
    },
  })
  const asked = Promise.withResolvers<void>()
  const held = Promise.withResolvers<void>()
  const manager = new PersonaAuthManager({
    fetchImpl: async input => {
      const isLogin = String(input instanceof Request ? input.url : input).endsWith('/api/login')
      if (!isLogin) {
        asked.resolve()
        await held.promise
      }
      const n = isLogin ? 1 : 2
      return Response.json({
        access_token: `opaque-access-${n}`,
        refresh_token: `opaque-refresh-${n}`,
      })
    },
  })
  t.after(() => {
    manager.stopAll()
    for (const run of runs) runAllRunDisposers(run)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const logins = []
  for (const run of runs)
    logins.push(
      succeeded(await manager.authenticatePersona(storage, projectId, id, undefined, run)),
    )
  const persona = resolveRunPersonas(storage, projectId, [id]).get('alice') ?? assert.fail()
  const key = personaRefreshFlightKey('json', persona)
  const renewal = logins[0]?.refresh?.() ?? assert.fail('the login can be renewed')
  await asked.promise
  return {
    token: () => latestPersonaRefreshToken(key, null),
    answer: async () => {
      held.resolve()
      await renewal
      await settled()
    },
  }
}

test('a renewal answered after its run has ended leaves no token behind', async t => {
  const run = `run-${randomUUID()}`
  const { token, answer } = await renewingRuns(t, [run])
  assert.equal(token(), 'opaque-refresh-1')
  runAllRunDisposers(run)
  await answer()
  assert.equal(token(), null)
})

test('twin: a run that still goes on gets the token of that answer, and takes it along when it ends', async t => {
  const [ended, going] = [`run-${randomUUID()}`, `run-${randomUUID()}`]
  const { token, answer } = await renewingRuns(t, [ended, going])
  runAllRunDisposers(ended)
  await answer()
  assert.equal(token(), 'opaque-refresh-2')
  runAllRunDisposers(going)
  assert.equal(token(), null)
})

test('a run that ended while it waited for the renewal of another run owns nothing afterwards', async () => {
  const key = personaRefreshFlightKey('json', {
    id: 'p',
    secretPath: `/vault/${randomUUID()}.json`,
  })
  const [first, second] = [`run-${randomUUID()}`, `run-${randomUUID()}`]
  const held = Promise.withResolvers<void>()
  const join = (runId: string, task: () => Promise<void>) =>
    joinRunRefreshFlight(key, task, { persist: true, runId, signal: undefined })
  recordPersonaRefreshToken(key, 'opaque-refresh-1', first)
  const one = join(first, () => held.promise)
  const two = join(second, async () => {})
  runAllRunDisposers(second)
  held.resolve()
  await Promise.all([one, two])
  await settled()
  assert.equal(
    latestPersonaRefreshToken(key, null),
    'opaque-refresh-1',
    'the first run still owns it',
  )
  runAllRunDisposers(first)
  assert.equal(latestPersonaRefreshToken(key, null), null)
})
