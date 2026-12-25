/**
 * An operator-imported cookie whose app issues a second, shorter-lived session under the same name: the session jar
 * supersedes the imported cookie, and when that second session lapses the still-valid import must be used again. The
 * composed broker, `PersonaAuthManager`, run pool and custody are real; only the app's wire answers are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { ExecutionPersonaCustody } from '../src/server/orchestration/execution-persona-custody.ts'
import { Store } from '../src/server/store.ts'
import {
  LAB_ORIGIN,
  type LabWireReply,
  personaBrokerLab,
  tick,
} from './helpers/persona-broker-lab.ts'

const DEGRADED = 'broker.persona_auth.degraded'
const IMPORTED = 'sid=imported-session-one'
const SECOND = 'sid=second-session-two'

/** One run whose persona `alice` holds an imported cookie; `live` is the app's session table. */
async function importedLab(t: TestContext, denied: Record<string, string> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-imported-superseded-'))
  const vault = new Store(dir)
  const { id: projectId } = vault.createProject({
    ...{ requestId: randomUUID(), name: 'Imported', seeds: [LAB_ORIGIN], environment: 'public' },
  })
  const { id: personaId } = createProjectPersona(vault, {
    ...{ projectId, requestId: randomUUID(), handle: 'alice', roleLabel: 'Member' },
    ...{ originAllowlist: [LAB_ORIGIN], authKind: 'login', canaryMarkers: [] },
    ...{ secret: IMPORTED, loginConfig: { adapter: 'imported' } as never },
  })
  const { id: vaultRunId } = vault.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'imported', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [personaId], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const manager = new PersonaAuthManager({
    fetchImpl: () => assert.fail('an imported credential never contacts the app to sign in'),
  })
  await manager.startRunRefreshers(vault, vaultRunId, projectId, [personaId])
  const alice = resolveRunPersonas(vault, projectId, [personaId]).get('alice')
  assert.ok(alice)
  const live = new Set([IMPORTED])
  const lab = personaBrokerLab(t, {
    personas: [alice],
    route: async (req): Promise<LabWireReply> => {
      await tick()
      if (!live.has(req.cookie) || req.pathname === '/api/admin')
        return { status: 401, headers: denied }
      if (req.pathname !== '/api/switch') return { status: 200 }
      live.add(SECOND)
      return { status: 200, headers: { 'set-cookie': `${SECOND}; Path=/; HttpOnly` } }
    },
    reauth: (handle, _runId, _origin, { trigger, signal }) =>
      manager.requestReauthOutcome(handle, trigger, vaultRunId, signal),
  })
  const custody = new ExecutionPersonaCustody(lab.broker, manager.sessions)
  custody.bind(lab.runId)
  t.after(() => {
    custody.release(lab.runId)
    manager.stopAll()
    vault.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const status = async (path: string) => (await lab.send('alice', 'GET', path)).status
  /** The jar holds the second session, proven live on the wire. */
  const superseded = async () => {
    assert.equal(await status('/api/me'), 200)
    assert.equal(await status('/api/switch'), 200)
    assert.equal(await status('/api/me'), 200)
    assert.equal(lab.wire.at(-1)?.cookie, SECOND, 'the jar rotation superseded the imported cookie')
  }
  return { ...lab, live, status, superseded }
}

const ANONYMOUS_SESSION = { 'set-cookie': 'sid=anonymous-visitor; Path=/; HttpOnly' }
const CLEARED_SESSION = { 'set-cookie': 'sid=; Path=/; Max-Age=0' }

for (const [name, denied] of [
  ['plain 401', {}],
  ['401 that issues an anonymous session', ANONYMOUS_SESSION],
  ['401 that clears the cookie', CLEARED_SESSION],
] as const) {
  test(`a lapsed jar session falls back to the still-valid imported cookie (${name})`, async t => {
    const lab = await importedLab(t, denied)
    await lab.superseded()
    lab.live.delete(SECOND)
    assert.equal(await lab.status('/api/me'), 200, 'retried once on the imported cookie')
    assert.equal(lab.wire.at(-1)?.cookie, IMPORTED)
    assert.equal(await lab.status('/api/items'), 200, 'later rounds are not refused')
    assert.equal(lab.wire.at(-1)?.cookie, IMPORTED)
    assert.equal(lab.count(DEGRADED), 0)

    // The fallback works again for the next second session.
    await lab.superseded()
    lab.live.delete(SECOND)
    // When the liveness probe's own 401 deletes the lapsed cookie, the corroborating witness already answers on the
    // import: this exchange keeps its answer, and the session is neither degraded nor lost.
    assert.equal(await lab.status('/api/other'), denied === CLEARED_SESSION ? 401 : 200)
    assert.equal(await lab.status('/api/other'), 200)
    assert.equal(lab.wire.at(-1)?.cookie, IMPORTED)
    assert.equal(lab.count(DEGRADED), 0)
  })

  test(`a dead imported cookie degrades at once, superseded or not (${name})`, async t => {
    const direct = await importedLab(t, denied)
    assert.equal(await direct.status('/api/me'), 200)
    direct.live.clear()
    const mark = direct.mark()
    assert.equal(await direct.status('/api/me'), 401)
    assert.deepEqual(direct.credentialedSince(mark), ['/api/me'], 'the dead import is never resent')
    assert.equal(direct.count(DEGRADED), 1)

    const both = await importedLab(t, denied)
    await both.superseded()
    both.live.clear()
    assert.equal(await both.status('/api/me'), 401)
    assert.equal(both.count(DEGRADED), 1, 'the import was judged on the wire, then declared dead')
  })
}

test('a restricted route never drops a live jar session', async t => {
  const lab = await importedLab(t)
  await lab.superseded()
  lab.live.delete(IMPORTED)
  assert.equal(await lab.status('/api/admin'), 401)
  assert.equal(await lab.status('/api/me'), 200)
  assert.equal(lab.wire.at(-1)?.cookie, SECOND)
  assert.equal(lab.count(DEGRADED), 0)
})
