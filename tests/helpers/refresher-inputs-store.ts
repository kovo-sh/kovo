/** A stored project with one captured browser session persona, its runs and their recorded writes. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { newRun } from '../../src/domain.ts'
import { resolveBrowserRefresherHostInputs } from '../../src/server/boundary/auth/browser-refresher-inputs.ts'
import { registerBrowserSessionPersonaFromAction } from '../../src/server/boundary/auth/browser-session-auth-persona.ts'
import { resolveRunPersonas } from '../../src/server/boundary/custody/vault.ts'
import { CANONICAL_UNIVERSE } from '../../src/server/core/ids/exchange-universe.ts'
import { assignments, brokerExchanges, runs } from '../../src/server/storage/schema.ts'
import { Store } from '../../src/server/store.ts'

export const APP = 'https://app.northstar.example'

/** Records a write of a run. `forkId`: the universe it ran in, as `broker_exchanges.fork_id` stores it (`null`: unattested). */
export function recordWrite(
  store: Store,
  { runId, origin, pathAndQuery }: { runId: string; origin: string; pathAndQuery: string },
  status = 200,
  forkId: string | null = CANONICAL_UNIVERSE,
): void {
  const run = store.run(runId)
  const assignmentId = randomUUID()
  const common = { runId, scopeRevision: run.scopeRevision, createdAt: Date.now() }
  store.db
    .insert(assignments)
    .values({
      ...common,
      ...{ id: assignmentId, phase: 'investigation', status: 'running' },
      ...{ goalRevision: run.goalRevision, sessionId: 's', attempt: 1, maxTurns: 1 },
      ...{ turnsUsed: 1, requestsUsed: 1, parentFactIds: [], sourceOrigins: [origin] },
      ...{ title: 'write', objective: 'write' },
    })
    .run()
  store.db
    .insert(brokerExchanges)
    .values({
      ...common,
      ...{ id: randomUUID(), assignmentId, origin, finalOrigin: origin, redirectOrigins: [] },
      ...{ method: 'POST', pathAndQuery, personaHandle: 'alice', status, forkId },
      ...{ mediaType: 'application/json', reqHeaders: {}, respHeaders: {}, bodyPreview: '{}' },
      ...{ bodySha256: '0'.repeat(64), extent: 'whole', secretMatches: [], durationMs: 1 },
    })
    .run()
}

export function refresherInputsStore(t: TestContext) {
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
  const write = (
    ...[runId, pathAndQuery, status, forkId]: [string, string, number?, (string | null)?]
  ) => recordWrite(store, { runId, origin: APP, pathAndQuery }, status, forkId)
  const persona = resolveRunPersonas(store, project.id, [personaId]).get('alice')
  assert.ok(persona)
  const inputs = (runId?: string) =>
    resolveBrowserRefresherHostInputs(store, project.id, persona, undefined, runId)
  return { store, projectId: project.id, personaId, startRun, write, inputs }
}
