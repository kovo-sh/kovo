/**
 * Persona edit must preserve login-config fields the edit form does not render.
 *
 * The Project > Test accounts edit form (`PersonaFormModal`) submits `loginConfig: { adapter, email, loginUrl }`
 * for automated-login personas and omits `refreshIntervalSec` / `loginUrl` on the browser-session edit path.
 * A role-label-only edit must not wipe the operator's other login settings (JSON field names, token path,
 * login headers, refresh cadence).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { resolveInitialMode } from '../src/components/project/persona-form-model.ts'
import { createPersona, updatePersona } from '../src/domain.ts'
import { updateBrowserSessionPersonaFromAction } from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  createBrowserSessionPersona,
  createProjectPersona,
  listProjectPersonas,
  readProjectPersonaLoginConfig,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.test'

function openStore(t: { after: (fn: () => void) => void }): { store: Store; projectId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-edit-preserve-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Persona edit preservation',
    seeds: [ORIGIN],
    environment: 'public',
  })
  return { store, projectId }
}

test('role-label-only edit of a json login persona keeps unrendered loginConfig fields', t => {
  const { store, projectId } = openStore(t)
  const created = createProjectPersona(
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
        loginUrl: `${ORIGIN}/auth/v1/token`,
        emailField: 'username',
        passwordField: 'pass',
        tokenJsonPath: 'data.session.access_token',
        headers: { apikey: 'public-anon-key' },
        clerkRole: 'org:manager',
      },
      secret: 'member-password',
    }),
  )
  const persona = listProjectPersonas(store, projectId).find(p => p.id === created.id)
  assert.ok(persona)

  // Exactly the payload the edit form submits for an automated-login persona (PersonaFormModal edit submit).
  const init = resolveInitialMode(persona)
  assert.equal(init.mode, 'automated_login')
  assert.equal(init.adapter, 'json')
  const loginEmail = persona.loginConfig?.email ?? ''
  const loginUrl = persona.loginConfig?.loginUrl ?? ''
  updateProjectPersona(
    store,
    updatePersona.parse({
      requestId: randomUUID(),
      projectId,
      personaId: persona.id,
      roleLabel: 'Member (renamed)',
      tenantRef: '',
      privilege: null,
      originAllowlist: persona.originAllowlist,
      authKind: 'login',
      loginConfig: {
        adapter: init.adapter,
        email: loginEmail.trim(),
        ...(loginUrl ? { loginUrl } : {}),
      },
    }),
  )

  const after = readProjectPersonaLoginConfig(store, projectId, persona.id)?.loginConfig
  assert.equal(after?.email, 'member@example.test')
  assert.equal(after?.loginUrl, `${ORIGIN}/auth/v1/token`)
  assert.deepEqual(
    {
      emailField: after?.emailField,
      passwordField: after?.passwordField,
      tokenJsonPath: after?.tokenJsonPath,
      headers: after?.headers,
      clerkRole: after?.clerkRole,
    },
    {
      emailField: 'username',
      passwordField: 'pass',
      tokenJsonPath: 'data.session.access_token',
      headers: { apikey: 'public-anon-key' },
      clerkRole: 'org:manager',
    },
    'edit form omitted these fields; the stored login config must keep them',
  )
})

test('role-label-only edit of a browser-session persona keeps refreshIntervalSec', t => {
  const { store, projectId } = openStore(t)
  const created = createBrowserSessionPersona(store, {
    requestId: randomUUID(),
    projectId,
    handle: 'browser_member',
    roleLabel: 'Browser member',
    originAllowlist: [ORIGIN],
    storageState: {
      cookies: [
        {
          name: 'sid',
          value: 'browser-session-cookie-val-1234',
          domain: 'app.example.test',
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
  assert.equal(
    readProjectPersonaLoginConfig(store, projectId, created.id)?.loginConfig?.refreshIntervalSec,
    900,
  )

  // The browser-session edit payload the form submits when only the role label changes (no new capture).
  updateBrowserSessionPersonaFromAction(store, {
    requestId: randomUUID(),
    projectId,
    personaId: created.id,
    roleLabel: 'Browser member (renamed)',
    tenantRef: '',
    privilege: null,
    originAllowlist: [ORIGIN],
    verifyOrigin: null,
    verifyPath: '/me',
    idpOrigins: [],
  })

  const after = readProjectPersonaLoginConfig(store, projectId, created.id)?.loginConfig
  assert.equal(after?.verifyPath, '/me')
  assert.equal(
    after?.refreshIntervalSec,
    900,
    'edit form omitted refreshIntervalSec; the stored cadence must survive',
  )
})
