/**
 * A write that ran only in a lab fork never touched the live target, so it bars no live browser session refresh, whichever
 * run sent it. A live or unattested write still does, and no captured session is ever refreshed inside a fork.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { BrowserSessionRefreshBlockedError } from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { APP, refresherInputsStore } from './helpers/refresher-inputs-store.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const FORK = 'kovo-pgfork-00000000000000a1'

function lab(t: TestContext) {
  const stored = refresherInputsStore(t)
  let launches = 0
  const manager = new PersonaAuthManager({
    launchBrowserSession: async () => {
      launches += 1
      throw new Error('launch reached')
    },
    resolveHost: async () => ['93.184.216.34'],
  })
  const { store, projectId, personaId } = stored
  const refresh = (runId?: string) =>
    manager.authenticatePersona(store, projectId, personaId, undefined, runId).then(succeeded)
  return { ...stored, manager, refresh, launches: () => launches }
}

const blocked = (err: unknown): boolean =>
  err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED'

test('a write confined to a lab fork bars no live refresh, of its own run or any other', async t => {
  const { startRun, write, inputs, refresh, launches } = lab(t)
  const older = startRun(1_000)
  const newer = startRun(2_000)
  write(older, '/settings', 200, FORK)
  for (const runId of [undefined, older, newer]) {
    assert.deepEqual(inputs(runId).modifiedPaths, [])
    await assert.rejects(refresh(runId), /launch reached/)
  }
  assert.equal(launches(), 3)
})

for (const [name, universe] of [
  ['live', CANONICAL_UNIVERSE],
  ['unattested', null],
] as const)
  test(`a ${name} write bars every refresh, a fork write of the same path beside it`, async t => {
    const { startRun, write, inputs, refresh, launches } = lab(t)
    const older = startRun(1_000)
    const newer = startRun(2_000)
    write(older, '/settings', 200, universe)
    write(newer, '/settings', 200, FORK)
    for (const runId of [undefined, older, newer]) {
      assert.deepEqual(inputs(runId).modifiedPaths, [`${APP}/settings`])
      await assert.rejects(refresh(runId), blocked)
    }
    assert.equal(launches(), 0)
  })

test('a captured session is never refreshed inside the fork whose writes the live refresh ignores', async t => {
  const { store, projectId, personaId, startRun, write, manager, launches } = lab(t)
  const run = startRun(1_000)
  write(run, '/settings', 200, FORK)
  const dial = {
    forkId: FORK,
    loopbackOrigin: 'http://127.0.0.1:41932',
    canonicalOrigin: 'http://127.0.0.1:41931',
    s0Epoch: null,
    templateId: null,
  }
  const minted = await manager.mintIsolatedPersonaSession('alice', run, {
    ...{ storage: store, projectId, personaId },
    universe: { kind: 'fork', dial },
    waiting: new AbortController().signal,
  })
  // It rides the fork's own copy of the session.
  assert.deepEqual(minted, { kind: 'unisolatable', why: 'captured_session' })
  assert.equal(launches(), 0)
})
