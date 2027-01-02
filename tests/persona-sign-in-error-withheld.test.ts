/**
 * A failed sign-in pauses the run and says why. The reason may quote the password, so it is shown only when the run's
 * credentials can be read to redact it; when they cannot, the reason is withheld whole.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, rmSync, writeFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { createPersona, newProject } from '../src/domain.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import { ensureRunPersonasAuthenticated } from '../src/server/orchestration/execution-lanes.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'

const ORIGIN = 'https://app-a.example.test'
// No pattern names it a secret: only the run's own credentials can.
const PASSWORD = 'plum orchard seventeen'
const SESSION = 'quiet harbor'

/**
 * Runs the production sign-in lane until it pauses the run; returns all the run then shows. `damaged_session` stands in
 * for nothing: the real sign-in fails on the session file. In the other two the login fails quoting the password.
 */
async function failedSignIn(
  t: TestContext,
  fault: 'damaged_session' | 'quoted_then_readable' | 'quoted_then_unreadable',
) {
  const dir = storeScratchDir('kovo-sign-in-withheld-')
  const store = new Store(dir)
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject(
    newProject.parse({ requestId: randomUUID(), name: 'Withheld', seeds: [ORIGIN] }),
  )
  const { id: personaId } = createProjectPersona(
    store,
    createPersona.parse({
      ...{ requestId: randomUUID(), projectId, handle: 'member', roleLabel: 'Member' },
      ...{ originAllowlist: [ORIGIN], authKind: 'login', secret: PASSWORD },
      loginConfig: { adapter: 'json', email: 'member@app-a.example', loginUrl: `${ORIGIN}/login` },
    }),
  )
  const approvedPersonaIds = [personaId]
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Withheld sign-in error' },
    ...{ capabilityTier: 2, approvedPersonaIds },
  } as Parameters<Store['createRun']>[0])
  placeRun(store, runId, { phase: 'investigation', status: 'running', approvedPersonaIds })
  const member = resolveRunPersonas(store, projectId, approvedPersonaIds).get('member')!
  const { secretPath, sessionPath } = member
  assert.ok(secretPath && sessionPath)

  if (fault === 'damaged_session') writeFileSync(sessionPath, SESSION, { mode: 0o600 })
  else
    execution.personaAuth.startRunRefreshers = () => {
      if (fault === 'quoted_then_unreadable') chmodSync(secretPath, 0o644)
      return Promise.reject(new Error(`The app answered 401 to ${PASSWORD}`))
    }
  ensureRunPersonasAuthenticated(execution, store.run(runId))
  const signIn = execution.runAuthInFlight.get(runId)
  assert.ok(signIn)
  while (execution.runAuthInFlight.get(runId) === signIn)
    await new Promise(resolve => setTimeout(resolve, 5))

  assert.equal(store.run(runId).status, 'paused')
  store.flushNow()
  const failures = store.eventsAfter(runId, 0, 1_000).filter(e => e.kind === 'persona.auth_failed')
  assert.equal(failures.length, 1)
  const messages = store
    .runDetail(runId)
    .messages.filter(m => JSON.stringify(m).includes('persona authentication failed'))
  assert.equal(messages.length, 1)
  // The sign-in's own timeline events are read by the same people.
  const events = JSON.stringify(store.eventsAfter(runId, 0, 1_000))
  for (const secret of [PASSWORD, SESSION.trim()]) assert.ok(!events.includes(secret), events)
  return [JSON.stringify(failures[0]), JSON.stringify(messages[0])]
}

test('a sign-in that fails on a damaged session file shows nothing of that file', async t => {
  for (const shown of await failedSignIn(t, 'damaged_session')) {
    assert.ok(!shown.includes(SESSION.trim()), shown)
    assert.match(shown, /withheld.*could not be read/)
  }
})

test('a sign-in error is withheld when the credentials to redact it cannot be read', async t => {
  for (const shown of await failedSignIn(t, 'quoted_then_unreadable')) {
    assert.ok(!shown.includes(PASSWORD), shown)
    assert.ok(!shown.includes('The app answered'), shown)
    assert.match(shown, /withheld.*could not be read/)
  }
})

test('a sign-in error is shown without the password when the credentials can be read', async t => {
  for (const shown of await failedSignIn(t, 'quoted_then_readable')) {
    assert.ok(!shown.includes(PASSWORD), shown)
    assert.ok(shown.includes('The app answered 401 to [persona:member:secret]'), shown)
  }
})
