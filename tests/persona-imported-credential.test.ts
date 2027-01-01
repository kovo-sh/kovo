/**
 * Operator-imported cookie/token custody (`imported` adapter) — the universal successor of the Clerk `__client`
 * cookie persona: a persisted `clerk_client` config maps onto `imported`, the pasted credential is held in the
 * mode-0600 credential file, and the session is a structural Cookie header / bearer read from custody (JWT `exp`
 * schedules the re-read refresh). No vendor API is ever called.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  canonicalPersonaLoginAdapter,
  createPersona,
  personaLoginConfigSchema,
} from '../src/domain.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  listProjectPersonas,
  normalizeImportedSecret,
  personaSecrets,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB ??= '1'

function makeFakeJwt(payload: Record<string, unknown>, sigSuffix: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig_${sigSuffix}_998877665544332211`
}

interface MockAppServer {
  origin: string
  requests: Array<{ url: string; cookie: string | null; authorization: string | null }>
  close: () => Promise<void>
}

/** Local app: `/` answers 200 only for a request carrying one of the accepted cookie/bearer credentials. */
async function startMockAppServer(accepted: ReadonlySet<string>): Promise<MockAppServer> {
  const requests: MockAppServer['requests'] = []
  const server = createServer((req, res) => {
    const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : null
    const authorization =
      typeof req.headers.authorization === 'string' ? req.headers.authorization : null
    requests.push({ url: req.url ?? '/', cookie, authorization })
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(cookie ?? '')?.[1]?.trim()
    const bearer = /^Bearer (\S+)$/.exec(authorization ?? '')?.[1]
    if ((sid && accepted.has(sid)) || (bearer && accepted.has(bearer))) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ me: 'imported_user' }))
      return
    }
    res.writeHead(401, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'signed-out' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Failed to bind mock app server')
  return {
    origin: `http://127.0.0.1:${address.port}`,
    requests,
    close: async () => {
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

test('imported schema allows passwordless setup, maps a persisted clerk_client config, and keeps email required elsewhere', () => {
  const passwordless = personaLoginConfigSchema.parse({ adapter: 'imported' })
  assert.equal(passwordless.adapter, 'imported')
  assert.equal(passwordless.email, undefined)

  // A persisted pre-universal `clerk_client` config migrates onto `imported` at read time.
  const legacy = personaLoginConfigSchema.parse({
    adapter: 'clerk_client',
    email: '   ',
    loginUrl: 'https://happy-cat-42.clerk.accounts.dev',
  })
  assert.equal(legacy.adapter, 'imported')
  assert.equal(legacy.email, undefined)
  assert.equal(legacy.loginUrl, 'https://happy-cat-42.clerk.accounts.dev/')
  assert.equal(canonicalPersonaLoginAdapter('clerk_client'), 'imported')

  const created = createPersona.parse({
    requestId: randomUUID(),
    projectId: randomUUID(),
    handle: 'imported_user',
    roleLabel: 'Imported User',
    originAllowlist: ['https://app.northstar.example'],
    authKind: 'login',
    loginConfig: { adapter: 'imported' },
    secret: 'Cookie: sid=imported_session_value_1234',
  })
  assert.equal(created.loginConfig?.adapter, 'imported')
  assert.equal(created.loginConfig?.email, undefined)

  // An imported persona still needs the pasted credential itself.
  const blankSecret = createPersona.safeParse({
    requestId: randomUUID(),
    projectId: randomUUID(),
    handle: 'imported_blank',
    roleLabel: 'Imported Blank',
    originAllowlist: ['https://app.northstar.example'],
    authKind: 'login',
    loginConfig: { adapter: 'imported' },
    secret: '   ',
  })
  assert.equal(blankSecret.success, false)

  // Non-imported adapters (universal or legacy-mapped) still require email; unknown adapters fail closed.
  for (const adapter of ['browser_session', 'json', 'auto', 'clerk']) {
    assert.equal(personaLoginConfigSchema.safeParse({ adapter }).success, false, adapter)
  }
  assert.equal(
    personaLoginConfigSchema.safeParse({ adapter: 'vendor_x', email: 'a@northstar.example' })
      .success,
    false,
  )

  // Paste normalization only trims and drops a leading Cookie: / Authorization: header name.
  assert.equal(
    normalizeImportedSecret('  sid=tok_direct_123456; theme=dark  '),
    'sid=tok_direct_123456; theme=dark',
  )
  assert.equal(normalizeImportedSecret('Cookie: sid=tok_header_123456'), 'sid=tok_header_123456')
  assert.equal(
    normalizeImportedSecret('authorization: Bearer tok_bearer_123456'),
    'Bearer tok_bearer_123456',
  )
  assert.equal(normalizeImportedSecret('   '), '')
  assert.equal(normalizeImportedSecret('Cookie:   '), '')
})

test('imported paste formats authenticate against a local app, refresh from custody, scrub, pool, and verify sign-in', async t => {
  const cookieTok = 'imported_cookie_tok_primary_998877665544332211'
  const nowSec = Math.floor(Date.now() / 1000)
  const jwt1 = makeFakeJwt({ sub: 'user_imp_1', iat: nowSec, exp: nowSec + 600 }, 'imported_v1')
  const jwt2 = makeFakeJwt(
    { sub: 'user_imp_1', iat: nowSec + 1, exp: nowSec + 1_200 },
    'imported_v2',
  )

  const server = await startMockAppServer(new Set([cookieTok, jwt1, jwt2]))
  t.after(() => server.close())

  const dir = mkdtempSync(join(tmpdir(), 'kovo-imported-http-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Imported Custody Local App',
    seeds: [server.origin],
    environment: 'local-lab',
  })

  const authManager = new PersonaAuthManager()
  t.after(() => authManager.stopAll())

  // Every structural paste form authenticates without any network call to the app.
  const pasteCases = [
    { handle: 'paste_pairs', pasted: `sid=${cookieTok}; theme=dark`, headerType: 'cookie' },
    { handle: 'paste_cookie_header', pasted: `Cookie: sid=${cookieTok}`, headerType: 'cookie' },
    { handle: 'paste_bearer', pasted: `Bearer ${jwt1}`, headerType: 'bearer' },
    { handle: 'paste_auth_header', pasted: `Authorization: Bearer ${jwt1}`, headerType: 'bearer' },
    { handle: 'paste_jwt', pasted: jwt1, headerType: 'bearer' },
  ] as const
  for (const c of pasteCases) {
    const created = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: c.handle,
      roleLabel: `User ${c.handle}`,
      originAllowlist: [server.origin],
      authKind: 'login',
      loginConfig: { adapter: 'imported' },
      secret: c.pasted,
      canaryMarkers: [],
    })
    const authRes = succeeded(await authManager.authenticatePersona(storage, projectId, created.id))
    assert.equal(authRes.adapterUsed, 'imported', c.handle)
    assert.equal(authRes.headerType, c.headerType, c.handle)
  }
  assert.equal(server.requests.length, 0)

  // Credential files are 0600 and SQLite / PublicPersona never carry the imported credential.
  const listed = listProjectPersonas(storage, projectId)
  assert.equal(listed.length, pasteCases.length)
  assert.ok(!JSON.stringify(listed).includes(cookieTok))
  assert.ok(!JSON.stringify(listed).includes(jwt1))
  const sqliteRaw = readFileSync(join(dir, 'kovo.sqlite'))
  assert.ok(!sqliteRaw.includes(cookieTok))
  assert.ok(!sqliteRaw.includes(jwt1))
  const credDir = join(dir, 'credentials')
  for (const file of readdirSync(credDir)) {
    assert.equal(statSync(join(credDir, file)).mode & 0o777, 0o600)
  }

  // Lifecycle: a JWT-bearing cookie schedules an exp refresh that re-reads custody (operator re-import).
  const { id: project2 } = storage.createProject({
    requestId: randomUUID(),
    name: 'Imported Custody Refresh Project',
    seeds: [server.origin],
    environment: 'local-lab',
  })
  const primary = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId: project2,
    handle: 'imported_user',
    roleLabel: 'Imported User',
    originAllowlist: [server.origin],
    authKind: 'login',
    loginConfig: { adapter: 'imported' },
    secret: `Cookie: sid=${jwt1}`,
    canaryMarkers: [],
  })

  const resolvedBefore = resolveRunPersonas(storage, project2, [primary.id])
  const personaBefore = resolvedBefore.get('imported_user')!
  assert.equal(buildPersonaHeader(personaBefore, requireCanonicalOrigin(server.origin)), null)

  const initialAuth = succeeded(
    await authManager.authenticatePersona(storage, project2, primary.id),
  )
  assert.equal(initialAuth.adapterUsed, 'imported')
  assert.equal(initialAuth.headerType, 'cookie')
  assert.equal(initialAuth.expiresAt, (nowSec + 600) * 1000)
  assert.equal(typeof initialAuth.refreshIntervalSec, 'number')
  assert.ok(typeof initialAuth.refresh === 'function')
  assert.deepEqual(buildPersonaHeader(personaBefore, requireCanonicalOrigin(server.origin)), {
    Cookie: `sid=${jwt1}`,
  })

  // The exp-scheduled refresh re-mints from custody without contacting the app.
  succeeded(await initialAuth.refresh!())
  assert.deepEqual(buildPersonaHeader(personaBefore, requireCanonicalOrigin(server.origin)), {
    Cookie: `sid=${jwt1}`,
  })

  // An operator re-import rotates custody; the next authentication serves the re-imported credential.
  updateProjectPersona(storage, {
    requestId: randomUUID(),
    projectId: project2,
    personaId: primary.id,
    roleLabel: 'Imported User',
    originAllowlist: [server.origin],
    authKind: 'login',
    loginConfig: { adapter: 'imported' },
    secret: `sid=${jwt2}`,
  })
  const reimported = succeeded(await authManager.authenticatePersona(storage, project2, primary.id))
  assert.equal(reimported.adapterUsed, 'imported')
  assert.equal(reimported.expiresAt, (nowSec + 1_200) * 1000)
  const reimportedPersona = resolveRunPersonas(storage, project2, [primary.id]).get(
    'imported_user',
  )!
  assert.deepEqual(buildPersonaHeader(reimportedPersona, requireCanonicalOrigin(server.origin)), {
    Cookie: `sid=${jwt2}`,
  })
  assert.equal(server.requests.length, 0)

  // A fresh Store read scrubs the current imported credential.
  const freshResolved = resolveRunPersonas(storage, project2, [primary.id])
  const scrubbed = redact(`cur=${jwt2}`, personaSecrets(freshResolved))
  assert.ok(!scrubbed.includes(jwt2), 'Re-imported JWT leaked')

  // startRunRefreshers plugs the imported session into PersonaSessionPool.
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project2,
    goal: 'Test imported refresher + session pool',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [primary.id],
    budgetUsd: 10,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  const started = await authManager.startRunRefreshers(storage, runId, project2, [primary.id])
  assert.equal(started.length, 1)
  assert.equal(started[0].adapterUsed, 'imported')
  assert.equal(authManager.sessions.has('imported_user', runId), true)
  const clone = authManager.cloneSession('imported_user', 'worker-1', runId)
  assert.ok(clone)
  assert.equal(clone.headersFor(server.origin)?.Cookie, `sid=${jwt2}`)
  clone.dispose()
  authManager.stopRunRefreshers(runId, 'run')

  // Verify sign-in (testPersonaAuth) replays the imported cookie and diffs it against the anonymous 401.
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  const verified = await testPersonaAuth(
    storage,
    broker,
    { projectId: project2, personaId: primary.id },
    authManager,
  )
  assert.equal(verified.ok, true)
  assert.equal(verified.status, 200)
  assert.match(verified.authHint, /diff vs anonymous \(HTTP 401\).*Imported Cookie\/Token/)
  assert.ok(server.requests.some(r => r.cookie === `sid=${jwt2}`))
  assert.ok(!verified.authHint.includes(jwt2))
})

test('imported custody fails closed on malformed, expired, or empty credentials without writing a session or leaking secrets', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-imported-fail-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const origin = 'https://app.northstar.example'
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Imported Failure Project',
    seeds: [origin],
    environment: 'public',
  })
  const createImported = (handle: string, secret: string) =>
    createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: handle,
      originAllowlist: [origin],
      authKind: 'login',
      loginConfig: { adapter: 'imported' },
      secret,
      canaryMarkers: [],
    })

  const manager = new PersonaAuthManager()
  t.after(() => manager.stopAll())

  // 1. Neither cookie pairs nor a bearer/JWT
  const malformedSecret = 'imported malformed secret value 9988'
  const malformed = createImported('malformed_user', malformedSecret)
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, malformed.id).then(succeeded),
    err =>
      err instanceof SignInFailed &&
      err.kind === 'credentials_refused' &&
      !err.message.includes(malformedSecret),
  )

  // 2. A JWT whose exp already passed is never replayed
  const nowSec = Math.floor(Date.now() / 1000)
  const expiredJwt = makeFakeJwt(
    { sub: 'user_expired', iat: nowSec - 600, exp: nowSec - 60 },
    'expired_v1',
  )
  const expired = createImported('expired_user', `Cookie: sid=${expiredJwt}`)
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, expired.id).then(succeeded),
    err =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /expired/i.test(err.message) &&
      !err.message.includes(expiredJwt),
  )

  // 3. A paste that normalizes to nothing is rejected at custody time
  assert.throws(
    () => createImported('empty_user', 'Cookie:   '),
    /Paste the imported Cookie header/,
  )

  // Confirm no .session file was created on any failure
  const credFiles = readdirSync(join(dir, 'credentials'))
  assert.equal(credFiles.filter(f => f.endsWith('.session')).length, 0)
})
