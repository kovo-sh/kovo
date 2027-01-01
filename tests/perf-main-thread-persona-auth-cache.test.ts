/**
 * The scheduler asks on every wake whether a run's personas sign in. It resolves and registers them once per persona
 * state: a repeated wake does neither again, and a changed approval, persona or credential is seen by the next wake.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createPersona, updatePersona } from '../src/domain.ts'
import {
  disposePrincipalCustodyStore,
  getPrincipalCustodyStore,
} from '../src/server/boundary/custody/principal.ts'
import {
  commitPersonaSessionSnapshot,
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecutionContext } from '../src/server/orchestration/execution-contract.ts'
import { needsLoginPersonaAuth } from '../src/server/orchestration/execution-lanes.ts'
import { Store } from '../src/server/store.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { placeRun } from './helpers/place-run.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SECRET = 'fixture-bearer-value-91c4e7a0d35b'
const NEXT_SECRET = 'fixture-bearer-value-2b7f0e9c46a1'
const SESSION = 'fixture-minted-session-6a2f9c0e1b7d'

function setup(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-auth-cache-'))
  const store = new Store(dir)
  const projectId = store.createProject({
    ...{ requestId: randomUUID(), name: 'Persona auth cache' },
    ...{ seeds: [ORIGIN], environment: 'local-lab' },
  }).id
  mountSourceRepo(dir, projectId) // a wake starts no run without readable source
  const persona = (handle: string, signIn: 'bearer' | 'login') =>
    createProjectPersona(
      store,
      createPersona.parse({
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member' },
        ...{ originAllowlist: [ORIGIN], authKind: signIn, secret: SECRET },
        ...(signIn === 'login'
          ? {
              loginConfig: {
                ...{ adapter: 'json', email: `${handle}@app-a.example` },
                loginUrl: `${ORIGIN}/login`,
              },
            }
          : {}),
      }),
    ).id
  const edit = (personaId: string, change: Record<string, unknown>) =>
    updateProjectPersona(
      store,
      updatePersona.parse({
        ...{ requestId: randomUUID(), projectId, personaId, roleLabel: 'Member' },
        ...{ originAllowlist: [ORIGIN], authKind: 'bearer', ...change },
      }),
    )
  const createRun = (approvedPersonaIds: string[]) => {
    const { id } = store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'Persona auth cache', sourceMode: 'public' },
      ...{ capabilityTier: 2, approvedPersonaIds },
    } as Parameters<Store['createRun']>[0])
    placeRun(store, id, { phase: 'threat_model', status: 'running', approvedPersonaIds })
    return id
  }
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const runAuthStarted = new Map<string, string>()
  const ctx = { storage: store, runAuthStarted } as unknown as ExecutionContext
  const ask = (runId: string) => needsLoginPersonaAuth(ctx, store.run(runId))
  const scrubs = (runId: string, value: string) =>
    getPrincipalCustodyStore(runId)!
      .scrubDescriptors()
      .some(secret => secret.value === value)
  return {
    ...{ store, projectId, persona, edit, createRun, ask, scrubs },
    /** The store moves a persona that holds no session to its next generation each time it is registered. */
    registrations: (runId: string) =>
      getPrincipalCustodyStore(runId)?.getPrincipal('member')?.sessionGeneration ?? 0,
  }
}

test('repeated scheduler wakes register a run whose personas never sign in once', async t => {
  const { store, persona, createRun, registrations } = setup(t)
  const runId = createRun([persona('member', 'bearer')])
  store.runnable = () => [store.run(runId)]
  const execution = new Execution(store, { deterministicOnly: true })
  const started: string[] = []
  // Only the supervised spawn is stood in for: the session would otherwise start.
  const spawn = (_run: string, label: string) => {
    started.push(label)
    return { started: false, promise: Promise.resolve() }
  }
  ;(execution as unknown as { spawnRunTask: typeof spawn }).spawnRunTask = spawn
  try {
    for (let wake = 0; wake < 4; wake++) execution.wake()
    assert.equal(execution.runAuthStarted.has(runId), false)
    assert.equal(registrations(runId), 1)
    assert.ok(started.length >= 4, 'every wake still goes on past the sign-in check')
    assert.ok(!started.includes('persona-auth'))
  } finally {
    await execution.stop()
  }
})

test('a changed approval or scope revision is resolved on the next wake', t => {
  const { store, persona, createRun, ask, registrations } = setup(t)
  const member = persona('member', 'bearer')
  const runId = createRun([member])
  assert.deepEqual([ask(runId), ask(runId), registrations(runId)], [false, false, 1])

  store.updateRun(runId, { approvedPersonaIds: [member, persona('owner', 'login')] })
  assert.deepEqual([ask(runId), ask(runId), registrations(runId)], [true, true, 2])
  assert.ok(getPrincipalCustodyStore(runId)!.getPrincipal('owner'))

  store.updateRun(runId, { scopeRevision: store.run(runId).scopeRevision + 1 })
  assert.deepEqual([ask(runId), ask(runId), registrations(runId)], [true, true, 3])
})

test('an edited persona is resolved on the next wake though the approval is the same', t => {
  const { persona, edit, createRun, ask, scrubs, registrations } = setup(t)
  const member = persona('member', 'bearer')
  const runId = createRun([member])
  assert.equal(ask(runId), false)

  edit(member, { secret: NEXT_SECRET })
  assert.equal(ask(runId), false)
  assert.ok(scrubs(runId, NEXT_SECRET), 'the rotated credential is redacted at once')
  assert.ok(scrubs(runId, SECRET))
  assert.equal(registrations(runId), 2)

  edit(member, {
    ...{ authKind: 'login', secret: NEXT_SECRET },
    loginConfig: { adapter: 'json', email: 'member@app-a.example', loginUrl: `${ORIGIN}/login` },
  })
  assert.equal(ask(runId), true, 'the persona now signs in')
})

test('a session written beside an unchanged persona row is resolved on the next wake', t => {
  const { store, projectId, persona, createRun, ask, scrubs } = setup(t)
  const member = persona('member', 'login')
  const runId = createRun([member])
  assert.equal(ask(runId), true)
  const { sessionPath } = resolveRunPersonas(store, projectId, [member]).get('member')!
  assert.ok(sessionPath)
  commitPersonaSessionSnapshot(sessionPath, {
    ...{ headerType: 'bearer', value: SESSION, adapterUsed: 'json' },
  })
  assert.equal(scrubs(runId, SESSION), false)
  assert.equal(ask(runId), true)
  assert.ok(scrubs(runId, SESSION))
})

test('a failed resolution is never kept, and a disposed custody store is filled again', t => {
  const { store, projectId, persona, createRun, ask, registrations } = setup(t)
  const member = persona('member', 'login')
  const runId = createRun([member])
  const { secretPath } = resolveRunPersonas(store, projectId, [member]).get('member')!
  assert.ok(secretPath)
  assert.equal(ask(runId), true)

  chmodSync(secretPath, 0o644)
  assert.deepEqual([ask(runId), ask(runId)], [false, false], 'a readable-by-others file is refused')
  assert.equal(registrations(runId), 1)
  chmodSync(secretPath, 0o600)
  assert.equal(ask(runId), true)
  assert.equal(registrations(runId), 2)

  disposePrincipalCustodyStore(runId, store.directory)
  assert.equal(registrations(runId), 0)
  assert.equal(ask(runId), true)
  assert.equal(registrations(runId), 1)
})
