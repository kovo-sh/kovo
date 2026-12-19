/**
 * Rung-1 hermetic guard for two onboarding/auth diagnostics:
 *
 * - every persona (not only `browser_session`) is admitted against the project scope on create AND update, so an
 *   out-of-scope origin fails fast with a scope diagnostic (and no credential file) instead of being stored and then
 *   failing every run as opaque `auth_failed`;
 * - a static persona (no login to replay => `mintIsolatedPersonaSession` returns null) that declares an isolated session
 *   for a session-destructive request is denied with a host fact explaining that isolated minting is unavailable for
 *   a static persona, not only the generic "use an isolated session" advice the caller already followed.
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
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { sessionDestructiveLogoutDenial } from '../src/server/boundary/transport/session-destructive-path.ts'
import { SHARED_SESSION_END_CUSTODY } from '../src/server/boundary/transport/session-end-carriers.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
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

const APP_ORIGIN = 'https://app.static-logout.example'
const HANDLE = 'static_member'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }

test('static persona declaring an isolated session: logout denial explains isolated minting is unavailable', async t => {
  const runId = `run-${randomUUID()}`
  const persona: ResolvedPersona = {
    id: `persona-${HANDLE}`,
    handle: HANDLE,
    roleLabel: 'member',
    originAllowlist: [APP_ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: 'static_shared_tok_aaaaaaaa',
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin: APP_ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP_ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => true,
    personas: new Map([[HANDLE, persona]]),
  }
  const wire: string[] = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    // The production handler (`mintIsolatedPersonaSession`) returns null for a non-login static persona.
    mintIsolatedSession: async () => null,
    transport: async url => {
      wire.push(url.pathname)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
    },
  })
  t.after(() => broker.disposeRun(runId))
  const req = {
    origin: APP_ORIGIN,
    persona: HANDLE,
    runId,
    assignmentId: 'a1',
    method: 'GET' as const,
    pathAndQuery: '/auth/logout',
    session: brokerSessionHandle('r1:1'),
  }
  await assert.rejects(broker.executeHttp(req, grant, AbortSignal.timeout(2_000)), (e: unknown) => {
    assert.ok(e instanceof BrokerDenied)
    assert.match(e.message, /Isolated sessions are minted only for `login` personas/)
    assert.match(e.message, /already declared an isolated session, the persona is static/)
    return true
  })
  assert.deepEqual(wire, [], 'the shared static credential never reached the logout route')

  const rotation = sessionDestructiveLogoutDenial(
    { personaHandle: HANDLE, method: 'POST' },
    '/api/tokens/revoke-token',
    SHARED_SESSION_END_CUSTODY,
  )
  assert.equal(rotation?.matchedRule, 'session_guard:self_credential_rotation')
  assert.match(rotation?.reason ?? '', /static cookie \/ bearer \/ header persona/)
})
