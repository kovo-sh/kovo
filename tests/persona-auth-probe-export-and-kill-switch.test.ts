import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth as readerTestPersonaAuth } from '../src/server/worker-session-reader.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'http://127.0.0.1:4495'

function signInFixture(t: { after: (fn: () => void) => void }, killSwitch?: GlobalKillSwitch) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-auth-probe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Probe',
    seeds: [ORIGIN],
  })
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'alice',
    roleLabel: 'Member',
    originAllowlist: [ORIGIN],
    authKind: 'cookie',
    secret: 'sid=session_alice_91',
    canaryMarkers: [],
  })
  const hits = { count: 0 }
  const broker = new RequestBroker({
    ...(killSwitch ? { killSwitch } : {}),
    transport: async (_url, _addr, _sig, opts) => {
      hits.count += 1
      const cookie =
        Object.entries(opts?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
      return cookie.includes('session_alice_91')
        ? { status: 200, headers: { 'content-type': 'application/json' }, body: '{"user":"alice"}' }
        : {
            status: 401,
            headers: { 'content-type': 'application/json' },
            body: '{"error":"unauthenticated"}',
          }
    },
  })
  return {
    storage,
    broker,
    hits,
    input: { projectId, personaId: created.id, origin: ORIGIN, path: '/api/me' },
  }
}

test('extracted testPersonaAuth is the worker-session-reader export and reports a signed-in diff', async t => {
  assert.equal(readerTestPersonaAuth, testPersonaAuth)
  const { storage, broker, input } = signInFixture(t)
  const res = await testPersonaAuth(storage, broker, input)
  assert.equal(res.ok, true)
  assert.equal(res.outcome, 'ok')
  assert.equal(res.status, 200)
  assert.match(res.authHint, /diff vs anonymous \(HTTP 401\)/)
  assert.doesNotMatch(res.authHint, /session_alice_91/)
})

test('extracted testPersonaAuth honors the broker kill switch before any request', async t => {
  const ks = new GlobalKillSwitch()
  const { storage, broker, hits, input } = signInFixture(t, ks)
  ks.trip({ reason: 'contain probe' })
  await assert.rejects(testPersonaAuth(storage, broker, input), KillSwitchTrippedError)
  assert.equal(hits.count, 0)
})
