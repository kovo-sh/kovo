/**
 * What an unattended browser session refresh is told about its project's runs (`browser-refresher-inputs.ts`): with
 * several runs active, a write of any of them bars the path it modified, and no run's scope stands in for the others'.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { eq } from 'drizzle-orm'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { brokerExchanges, runs } from '../src/server/storage/schema.ts'
import { isHeldFor } from './helpers/browser-session-test-factory.ts'
import { placeRun } from './helpers/place-run.ts'
import { APP, refresherInputsStore as setup } from './helpers/refresher-inputs-store.ts'
import { succeeded } from './helpers/sign-in-result.ts'

test('a write of an older active run bars its path from every refresh, before any browser opens', async t => {
  const { store, projectId, personaId, startRun, write, inputs } = setup(t)
  const older = startRun(1_000)
  const newer = startRun(2_000)
  write(older, '/settings')
  write(newer, '/profile')
  for (const runId of [undefined, older, newer])
    assert.deepEqual(inputs(runId).modifiedPaths.sort(), [`${APP}/profile`, `${APP}/settings`])

  const manager = new PersonaAuthManager({
    launchBrowserSession: async () => assert.fail('a browser opened on a modified path'),
    resolveHost: async () => ['93.184.216.34'],
  })
  for (const runId of [undefined, newer])
    await assert.rejects(
      manager.authenticatePersona(store, projectId, personaId, undefined, runId).then(succeeded),
      isHeldFor('check_page_changed'),
    )
})

test('a finished run, a refused write and a write elsewhere bar no refresh', async t => {
  const { store, projectId, personaId, startRun, write, inputs } = setup(t)
  const finished = startRun(1_000)
  const older = startRun(2_000)
  const newer = startRun(3_000)
  write(finished, '/settings')
  placeRun(store, finished, { status: 'stopped' })
  write(older, '/settings', 403)
  write(older, '/profile')
  assert.deepEqual(inputs(newer).modifiedPaths, [`${APP}/profile`])
  assert.deepEqual(inputs(finished).modifiedPaths.sort(), [`${APP}/profile`, `${APP}/settings`])

  let launches = 0
  const manager = new PersonaAuthManager({
    launchBrowserSession: async () => {
      launches += 1
      throw new Error('launch reached')
    },
    resolveHost: async () => ['93.184.216.34'],
  })
  await assert.rejects(
    manager.authenticatePersona(store, projectId, personaId, undefined, newer).then(succeeded),
    /launch reached/,
  )
  assert.equal(launches, 1)
})

test('a refresh for no run takes every active run’s scope; a refresh for one run keeps to its own', t => {
  const { store, startRun, inputs } = setup(t)
  const older = startRun(1_000)
  const newer = startRun(2_000)
  const authOrigins = (id: string, origins: string[]) =>
    store.db.update(runs).set({ authOrigins: origins }).where(eq(runs.id, id)).run()
  authOrigins(older, ['https://idp-a.example'])
  authOrigins(newer, ['https://idp-b.example'])

  const { scopePolicy: all } = inputs()
  assert.deepEqual([...all.targetOrigins], [APP])
  assert.deepEqual([...all.authOrigins!].sort(), ['https://idp-a.example', 'https://idp-b.example'])

  const { scopePolicy: own } = inputs(newer)
  assert.equal(own.runId, newer)
  assert.deepEqual([...own.authOrigins!], ['https://idp-b.example'])
})

test('the stored writes of the asked runs come back, however the method is spelled; reads and other runs do not', t => {
  const { store, startRun, write } = setup(t)
  const asked = startRun(1_000)
  const other = startRun(2_000)
  const spelled = {
    [asked]: ['POST', 'patch', ' Delete ', 'PURGE', '', 'GET', 'get', ' HEAD ', 'OPTIONS', 'QUERY'],
    [other]: ['PUT', 'GET'],
  }
  for (const [runId, methods] of Object.entries(spelled))
    for (const [i, method] of methods.entries()) {
      const pathAndQuery = `/${runId}/${i}`
      write(runId, pathAndQuery)
      const row = eq(brokerExchanges.pathAndQuery, pathAndQuery)
      store.db.update(brokerExchanges).set({ method }).where(row).run()
    }
  const writesOf = (...runIds: string[]) =>
    store.boundaryRows.runWriteExchanges(runIds).map(row => row.method)
  assert.deepEqual(writesOf(asked).sort(), ['', ' Delete ', 'POST', 'PURGE', 'patch'])
  assert.deepEqual(writesOf(other), ['PUT'])
  assert.equal(writesOf(asked, other).length, 6)
  assert.deepEqual(writesOf(), [])
})
