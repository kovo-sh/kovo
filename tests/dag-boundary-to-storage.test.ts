/**
 * Boundary -> storage DAG (Council 15 Phase 2B), runtime half: the concrete store satisfies the structural
 * `core/ports/boundary-storage.ts` views (compile-time), and persona rows are read and written only through
 * `boundary/custody/vault.ts`. The import-edge half (no boundary -> storage edge, leaf port) is
 * `scripts/static-invariants/dag-boundary-to-storage.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import * as vault from '../src/server/boundary/custody/vault.ts'
import type { BoundaryRunRow, BoundaryStore } from '../src/server/core/ports/boundary-storage.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.test'

// Compile-time contract: the concrete facade and its run rows satisfy the boundary views as-is.
const storeSatisfiesPort: (store: Store) => BoundaryStore = store => store
const runSatisfiesPort: (run: Run) => BoundaryRunRow = run => run
void storeSatisfiesPort
void runSatisfiesPort

describe('boundary -> storage DAG', () => {
  test('persona login config reads/writes stay project- and workspace-scoped through vault', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-boundary-storage-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const project = (name: string) =>
      store.projectsRepo.createProject({
        requestId: randomUUID(),
        name,
        seeds: [ORIGIN],
        environment: 'public',
      }).id
    const projectId = project('DAG boundary persona rows')
    const otherProjectId = project('DAG boundary other project')
    const { id: personaId } = vault.createProjectPersona(store, {
      requestId: randomUUID(),
      projectId,
      handle: 'user_a',
      roleLabel: 'User A',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: `benign-canary-${randomUUID()}`,
      canaryMarkers: [],
    })

    assert.deepEqual(vault.readProjectPersonaLoginConfig(store, projectId, personaId), {
      loginConfig: null,
    })
    assert.equal(vault.readProjectPersonaLoginConfig(store, otherProjectId, personaId), undefined)
    assert.equal(vault.readProjectPersonaLoginConfig(store, projectId, randomUUID()), undefined)

    const loginConfig = { adapter: 'browser_session', loginUrl: `${ORIGIN}/login` } as const
    vault.writeProjectPersonaLoginConfig(store, otherProjectId, personaId, loginConfig)
    assert.deepEqual(vault.readProjectPersonaLoginConfig(store, projectId, personaId), {
      loginConfig: null,
    })
    vault.writeProjectPersonaLoginConfig(store, projectId, personaId, loginConfig)
    assert.deepEqual(vault.readProjectPersonaLoginConfig(store, projectId, personaId), {
      loginConfig,
    })

    vault.updateProjectPersona(store, {
      requestId: randomUUID(),
      projectId,
      personaId,
      roleLabel: 'User A (renamed)',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      canaryMarkers: [],
    })
    assert.equal(vault.listProjectPersonas(store, projectId)[0]?.roleLabel, 'User A (renamed)')
    assert.throws(
      () =>
        vault.deleteProjectPersona(store, {
          requestId: randomUUID(),
          projectId: otherProjectId,
          personaId,
        }),
      /Persona not found/,
    )
    vault.deleteProjectPersona(store, { requestId: randomUUID(), projectId, personaId })
    assert.deepEqual(vault.listProjectPersonas(store, projectId), [])
  })
})
