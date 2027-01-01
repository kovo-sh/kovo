/**
 * Rung-1 (<5s, no network): persona run refreshers are owner-scoped. A `startRunRefreshers` call superseded by a
 * run-scoped stop (disposal) whose login ignores abort must, when it finally settles, leave the successor call's
 * controller, session pool entries and timers alone — whether its login rejects or resolves late.
 *
 * Clean twins: a lone failing start still releases its own sessions, and a run-scoped stop still tears down the
 * live refreshers.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import {
  PersonaAuthManager,
  type AuthenticateResult,
} from '../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/auth/browser-session-auth.ts'
import { createBrowserSessionPersona } from '../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { ok } from '../src/server/core/fx/result.ts'

const ORIGIN = 'https://app.refresher-owner.example'

type PendingLogin = { signal: AbortSignal | undefined; resolve: () => void; reject: () => void }

/** Each login waits for the test to settle it and ignores abort, like a hung upstream login endpoint. */
class HeldLoginManager extends PersonaAuthManager {
  readonly logins: PendingLogin[] = []
  override authenticatePersona(
    _storage: Store,
    _projectId: string,
    personaId: string,
    signal?: AbortSignal,
  ): ReturnType<PersonaAuthManager['authenticatePersona']> {
    return new Promise<AuthenticateResult>((resolve, reject) => {
      this.logins.push({
        signal,
        resolve: () =>
          resolve({
            personaId,
            handle: 'user-a',
            adapterUsed: 'browser_session',
            headerType: 'cookie',
            pageGets: [],
            accountAnswers: [],
            heldBack: [],
            unopenedPage: null,
          }),
        reject: () => reject(new Error('persona login endpoint returned 401')),
      })
    }).then(ok)
  }
}

function storageState(value: string): PlaywrightStorageState {
  return {
    cookies: [
      {
        name: 'app_session',
        value,
        domain: 'app.refresher-owner.example',
        path: '/',
        expires: -1,
        httpOnly: true,
        secure: true,
        sameSite: 'Lax',
      },
    ],
    origins: [],
  }
}

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-refresher-owner-'))
  const store = new Store(dir)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Owner App',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const persona = createBrowserSessionPersona(store, {
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'user-a',
    roleLabel: 'Member',
    originAllowlist: [ORIGIN],
    storageState: storageState('owner_scoped_cookie_value_0123456789'),
    verifyPath: '/dashboard',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Owner-scoped refresher QA',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [persona.id],
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  const mgr = new HeldLoginManager({
    resolveHost: async () => ['93.184.216.34'],
    killSwitch: new GlobalKillSwitch(),
  })
  t.after(() => {
    for (const l of mgr.logins) l.resolve()
    mgr.stopAll()
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return { store, mgr, runId, projectId: project.id, personaIds: [persona.id] }
}

const waitFor = async (cond: () => boolean): Promise<void> => {
  const deadline = Date.now() + 2_000
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('waitFor timed out')
    await new Promise(resolve => setTimeout(resolve, 2))
  }
}

async function supersededPredecessor(t: TestContext) {
  const ctx = setup(t)
  const { store, mgr, runId, projectId, personaIds } = ctx
  const predecessor = mgr.startRunRefreshers(
    store,
    runId,
    projectId,
    personaIds,
    new AbortController().signal,
  )
  await waitFor(() => mgr.logins.length === 1)
  mgr.stopRunRefreshers(runId, 'run') // disposal: the predecessor's login ignores the abort and keeps hanging
  assert.equal(mgr.logins[0]!.signal?.aborted, true, 'disposal aborts the predecessor login')

  const successorSignal = new AbortController().signal
  const successor = mgr.startRunRefreshers(store, runId, projectId, personaIds, successorSignal)
  await waitFor(() => mgr.logins.length === 2)
  mgr.logins[1]!.resolve()
  await successor
  assert.equal(mgr.sessions.has('user-a', runId), true, 'the successor seeded its persona session')
  return { ...ctx, predecessor }
}

test('a superseded refresher start whose login rejects late leaves the successor refreshers running', async t => {
  const { mgr, runId, predecessor } = await supersededPredecessor(t)
  mgr.logins[0]!.reject()
  await assert.rejects(predecessor, /401/)
  assert.equal(mgr.logins[1]!.signal?.aborted, false, 'the successor refresh controller stays live')
  assert.equal(
    mgr.sessions.has('user-a', runId),
    true,
    'the successor persona session stays registered',
  )
})

test('a superseded refresher start whose login resolves late does not register over the successor', async t => {
  const { mgr, runId, predecessor } = await supersededPredecessor(t)
  mgr.logins[0]!.resolve()
  await assert.rejects(predecessor)
  assert.equal(mgr.logins[1]!.signal?.aborted, false, 'the successor refresh controller stays live')
  assert.equal(
    mgr.sessions.has('user-a', runId),
    true,
    'the successor persona session stays registered',
  )
})

test('clean twin: a lone failing start releases its own sessions; a run-scoped stop tears down live refreshers', async t => {
  const { store, mgr, runId, projectId, personaIds } = setup(t)
  const failing = mgr.startRunRefreshers(store, runId, projectId, personaIds)
  await waitFor(() => mgr.logins.length === 1)
  mgr.logins[0]!.reject()
  await assert.rejects(failing, /401/)
  assert.equal(mgr.sessions.has('user-a', runId), false)

  const live = mgr.startRunRefreshers(
    store,
    runId,
    projectId,
    personaIds,
    new AbortController().signal,
  )
  await waitFor(() => mgr.logins.length === 2)
  mgr.logins[1]!.resolve()
  await live
  assert.equal(mgr.sessions.has('user-a', runId), true)
  mgr.stopRunRefreshers(runId, 'run')
  assert.equal(mgr.logins[1]!.signal?.aborted, true)
  assert.equal(mgr.sessions.has('user-a', runId), false)
})
