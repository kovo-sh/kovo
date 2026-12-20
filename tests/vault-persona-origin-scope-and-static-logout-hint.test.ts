/**
 * Rung-1 hermetic guard for an onboarding/auth diagnostic: every persona (not only `browser_session`) is admitted
 * against the project scope on create AND update, so an out-of-scope origin fails fast with a scope diagnostic (and no
 * credential file) instead of being stored and then failing every run as opaque `auth_failed`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  createProjectPersona,
  listProjectPersonas,
  type ResolvedPersona,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { kovoCredentialsDir } from '../src/server/core/config/kovo-paths.ts'
import { Store } from '../src/server/store.ts'

const SCOPE_ORIGIN = 'https://app.scope-guard.example'

function scopedStore(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-scope-'))
  const store = new Store(dir, { ftsMode: 'preview' })
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Scope Guard Project',
    seeds: [SCOPE_ORIGIN],
    environment: 'public',
  })
  const persona = (handle: string, origin: string) => ({
    requestId: randomUUID(),
    projectId: project.id,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer' as const,
    secret: 'bearer_scope_guard_token_1234567890',
    canaryMarkers: [],
  })
  return { dir, store, project, persona }
}

test('static persona with an out-of-scope origin fails fast with a scope diagnostic and writes no credential', t => {
  const { dir, store, project, persona } = scopedStore(t)
  assert.throws(
    () => createProjectPersona(store, persona('outside', 'https://unrelated-host.example')),
    /"https:\/\/unrelated-host\.example" is outside the project scope.*add it to the project scope/,
  )
  assert.deepEqual(listProjectPersonas(store, project.id), [])
  const credDir = kovoCredentialsDir(dir)
  assert.deepEqual(
    existsSync(credDir) ? readdirSync(credDir) : [],
    [],
    'no credential file for a rejected persona',
  )
})

test('in-scope persona (seed origin or first-party sibling) is accepted; update to an out-of-scope origin is refused', t => {
  const { store, project, persona } = scopedStore(t)
  const created = createProjectPersona(store, persona('inside', SCOPE_ORIGIN))
  createProjectPersona(store, persona('sibling', 'https://api.scope-guard.example'))
  assert.deepEqual(
    listProjectPersonas(store, project.id)
      .map(p => p.handle)
      .sort(),
    ['inside', 'sibling'],
  )
  assert.throws(
    () =>
      updateProjectPersona(store, {
        requestId: randomUUID(),
        projectId: project.id,
        personaId: created.id,
        roleLabel: 'member',
        originAllowlist: ['https://unrelated-host.example'],
        authKind: 'bearer',
      }),
    /outside the project scope/,
  )
  const stored = listProjectPersonas(store, project.id).find(p => p.id === created.id)
  assert.deepEqual(
    stored?.originAllowlist,
    [SCOPE_ORIGIN],
    'the refused update left the stored allowlist untouched',
  )
})
