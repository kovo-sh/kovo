/**
 * Persona edit login-config patch semantics (clean twins of the field-preservation proof):
 * an explicit `null` still clears a field, an emptied email is still rejected, a sign-in method switch starts
 * from a fresh config, and the browser-session edit path can still clear its verify path.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createPersona, updatePersona } from '../src/domain.ts'
import { updateBrowserSessionPersonaFromAction } from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  createBrowserSessionPersona,
  createProjectPersona,
  readProjectPersonaLoginConfig,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://patch.example.test'

function openStore(t: test.TestContext): { store: Store; projectId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-edit-patch-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Persona edit patch',
    seeds: [ORIGIN],
    environment: 'public',
  })
  return { store, projectId }
}

function createJsonPersona(store: Store, projectId: string): string {
  return createProjectPersona(
    store,
    createPersona.parse({
      requestId: randomUUID(),
      projectId,
      handle: 'json_member',
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: 'member@example.test',
        loginUrl: `${ORIGIN}/login`,
        tokenJsonPath: 'data.token',
      },
      secret: 'fixture-password-value',
    }),
  ).id
}

const edit = (store: Store, projectId: string, personaId: string, extra: Record<string, unknown>) =>
  updateProjectPersona(
    store,
    updatePersona.parse({
      requestId: randomUUID(),
      projectId,
      personaId,
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'login',
      ...extra,
    }),
  )

test('explicit null clears loginUrl while unrendered fields survive', t => {
  const { store, projectId } = openStore(t)
  const personaId = createJsonPersona(store, projectId)
  edit(store, projectId, personaId, {
    loginConfig: { adapter: 'json', email: 'member@example.test', loginUrl: null },
  })
  const after = readProjectPersonaLoginConfig(store, projectId, personaId)?.loginConfig
  assert.equal(after?.loginUrl, undefined)
  assert.equal(after?.tokenJsonPath, 'data.token')
  assert.equal(after?.email, 'member@example.test')
})

test('an emptied email on a password login is still rejected', t => {
  const { store, projectId } = openStore(t)
  const personaId = createJsonPersona(store, projectId)
  assert.throws(
    () => edit(store, projectId, personaId, { loginConfig: { adapter: 'json', email: '' } }),
    /Email and login configuration are required/,
  )
  assert.equal(
    readProjectPersonaLoginConfig(store, projectId, personaId)?.loginConfig?.email,
    'member@example.test',
  )
})

test('switching sign-in method starts from a fresh login config', t => {
  const { store, projectId } = openStore(t)
  const personaId = createJsonPersona(store, projectId)
  edit(store, projectId, personaId, {
    loginConfig: { adapter: 'imported' },
    secret: 'Bearer fixture-imported-token-value-1234',
  })
  assert.deepEqual(readProjectPersonaLoginConfig(store, projectId, personaId)?.loginConfig, {
    adapter: 'imported',
  })
})

test('browser-session edit clears verifyPath on explicit null and keeps it when omitted', t => {
  const { store, projectId } = openStore(t)
  const { id } = createBrowserSessionPersona(store, {
    requestId: randomUUID(),
    projectId,
    handle: 'browser_member',
    roleLabel: 'Browser member',
    originAllowlist: [ORIGIN],
    storageState: {
      cookies: [
        {
          name: 'sid',
          value: 'fixture-browser-cookie-value-5678',
          domain: 'patch.example.test',
          path: '/',
          expires: -1,
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        },
      ],
      origins: [],
    },
    verifyPath: '/me',
    refreshIntervalSec: 900,
  })
  const base = { projectId, personaId: id, roleLabel: 'Browser member', originAllowlist: [ORIGIN] }
  updateBrowserSessionPersonaFromAction(store, { requestId: randomUUID(), ...base })
  assert.equal(readProjectPersonaLoginConfig(store, projectId, id)?.loginConfig?.verifyPath, '/me')

  updateBrowserSessionPersonaFromAction(store, {
    requestId: randomUUID(),
    ...base,
    verifyPath: null,
  })
  const after = readProjectPersonaLoginConfig(store, projectId, id)?.loginConfig
  assert.equal(after?.verifyPath, undefined)
  assert.equal(after?.refreshIntervalSec, 900)
})
