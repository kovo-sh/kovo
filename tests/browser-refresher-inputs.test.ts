/**
 * What an unattended browser session refresh is told about its project's runs (`browser-refresher-inputs.ts`): with
 * several runs active, a write of any of them bars the path it modified, and no run's scope stands in for the others'.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { assignments, brokerExchanges, runs } from '../src/server/storage/schema.ts'
import { newRun } from '../src/domain.ts'
import { resolveBrowserRefresherHostInputs } from '../src/server/boundary/auth/browser-refresher-inputs.ts'
import { BrowserSessionRefreshBlockedError } from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { registerBrowserSessionPersonaFromAction } from '../src/server/boundary/auth/browser-session-auth-persona.ts'
import { Store } from '../src/server/store.ts'

const APP = 'https://app.northstar.example'

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-refresher-inputs-'))
  const store = new Store(dir, { ftsMode: 'preview' })
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Refresher inputs',
    seeds: [APP],
    environment: 'public',
  })
  const { id: personaId } = registerBrowserSessionPersonaFromAction(store, {
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'alice',
    roleLabel: 'member',
    originAllowlist: [APP],
    verifyPath: '/settings',
    storageState: {
      cookies: [
        {
          ...{ name: 'sid', value: 'sess_refresher_inputs_1234', domain: 'app.northstar.example' },
          ...{ path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' as const },
        },
      ],
      origins: [],
    },
  })
  const startRun = (createdAt: number): string => {
    const { id } = store.createRun(
      newRun.parse({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'Refresher inputs',
        capabilityTier: 2,
        approvedPersonaIds: [personaId],
      }),
    )
    store.db.update(runs).set({ createdAt }).where(eq(runs.id, id)).run()
    return id
  }
  const write = (runId: string, pathAndQuery: string, status = 200): void => {
    const run = store.run(runId)
    const assignmentId = randomUUID()
    const common = { runId, scopeRevision: run.scopeRevision, createdAt: Date.now() }
    store.db
      .insert(assignments)
      .values({
        ...common,
        ...{ id: assignmentId, phase: 'investigation', status: 'running' },
        ...{ goalRevision: run.goalRevision, sessionId: 's', attempt: 1, maxTurns: 1 },
        ...{ turnsUsed: 1, requestsUsed: 1, parentFactIds: [], sourceOrigins: [APP] },
        ...{ title: 'write', objective: 'write' },
      })
      .run()
    store.db
      .insert(brokerExchanges)
      .values({
        ...common,
        ...{ id: randomUUID(), assignmentId, origin: APP, finalOrigin: APP, redirectOrigins: [] },
        ...{ method: 'POST', pathAndQuery, personaHandle: 'alice', status },
        ...{ mediaType: 'application/json', reqHeaders: {}, respHeaders: {}, bodyPreview: '{}' },
        ...{ bodySha256: '0'.repeat(64), secretMatches: [], durationMs: 1 },
      })
      .run()
  }
  const persona = resolveRunPersonas(store, project.id, [personaId]).get('alice')
  assert.ok(persona)
  const inputs = (runId?: string) =>
    resolveBrowserRefresherHostInputs(store, project.id, persona, undefined, runId)
  return { store, projectId: project.id, personaId, startRun, write, inputs }
}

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
      manager.authenticatePersona(store, projectId, personaId, undefined, runId),
      err =>
        err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED',
    )
})

test('a finished run, a refused write and a write elsewhere bar no refresh', async t => {
  const { store, projectId, personaId, startRun, write, inputs } = setup(t)
  const finished = startRun(1_000)
  const older = startRun(2_000)
  const newer = startRun(3_000)
  write(finished, '/settings')
  store.db.update(runs).set({ status: 'stopped' }).where(eq(runs.id, finished)).run()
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
    manager.authenticatePersona(store, projectId, personaId, undefined, newer),
    /launch reached/,
  )
  assert.equal(launches, 1)
})

test('a refresh for no run takes every active run’s scope; a refresh for one run keeps to its own', t => {
  const { store, startRun, inputs } = setup(t)
  const older = startRun(1_000)
  const newer = startRun(2_000)
  store.setRouteDenylist(store.setEnvironmentMode(store.run(older), 'prod_readonly'), ['/billing'])
  store.setRouteDenylist(store.setEnvironmentMode(store.run(newer), 'staging_isolated'), ['/admin'])
  const authOrigins = (id: string, origins: string[]) =>
    store.db.update(runs).set({ authOrigins: origins }).where(eq(runs.id, id)).run()
  authOrigins(older, ['https://idp-a.example'])
  authOrigins(newer, ['https://idp-b.example'])

  const { scopePolicy: all } = inputs()
  assert.equal(all.mode, 'prod_readonly')
  assert.deepEqual([...all.targetOrigins], [APP])
  assert.deepEqual([...all.authOrigins!].sort(), ['https://idp-a.example', 'https://idp-b.example'])
  assert.deepEqual([...all.routeDenylist!].sort(), ['/admin', '/billing'])

  const { scopePolicy: own } = inputs(newer)
  assert.equal(own.runId, newer)
  assert.equal(own.mode, 'staging_isolated')
  assert.deepEqual([...own.authOrigins!], ['https://idp-b.example'])
  assert.deepEqual([...own.routeDenylist!], ['/admin'])
})
