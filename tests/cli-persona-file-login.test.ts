/**
 * `kovo scan --persona <handle:file>` keeps `authKind: 'login'` + `loginConfig` end to end (hermetic, `$0`):
 * persona JSON -> `loadPersonaFile` -> `cliPersonaCreateInput` -> a stored vault `login` persona that
 * `PersonaAuthManager.mintIsolatedPersonaSession` signs in (stubbed JSON login fetch). The login password is never
 * coerced into a `Bearer` credential; malformed `login` files fail closed in-process and via the real `cli.ts`;
 * static `bearer` / `cookie` / `header` files parse exactly as before.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import { PRODUCTION_NODE_FLAGS } from '../scripts/runtime-profile.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.cli-login.example'
const LOGIN_URL = `${ORIGIN}/api/auth/login`
const PASSWORD = 'CliLoginPass!7f3a9c'
const LOGIN_CONFIG = { adapter: 'json', loginUrl: LOGIN_URL, email: 'owner@org-a.example' }

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function personaFile(t: TestContext, body: Record<string, unknown> | string): string {
  const file = join(tmp(t, 'kovo-cli-login-src-'), 'p.json')
  writeFileSync(file, typeof body === 'string' ? body : JSON.stringify(body), { mode: 0o600 })
  return file
}

const load = (t: TestContext, body: Record<string, unknown> | string) =>
  loadPersonaFile(`org_a_owner:${personaFile(t, body)}`, [ORIGIN], false)

test('login persona keeps authKind + loginConfig and mints an isolated vault session', async t => {
  const parsed = load(t, {
    authKind: 'login',
    secret: PASSWORD,
    tenantRef: 'org-a',
    privilege: 'owner',
    loginConfig: LOGIN_CONFIG,
  })
  assert.equal(parsed.authKind, 'login')
  assert.deepEqual(parsed.loginConfig, LOGIN_CONFIG)
  assert.equal(parsed.headers, undefined)

  const storage = new Store(tmp(t, 'kovo-cli-login-store-'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'CLI login persona',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const input = cliPersonaCreateInput(parsed, projectId)
  assert.equal(input.authKind, 'login')
  assert.deepEqual(input.loginConfig, LOGIN_CONFIG)
  const created = createProjectPersona(storage, input, parsed.headers)
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'cli login persona',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [created.id],
    budgetUsd: 1,
    budgetRequests: 10,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  } as unknown as Parameters<Store['createRun']>[0])

  const stored = resolveRunPersonas(storage, projectId, [created.id]).get('org_a_owner')!
  assert.equal(stored.authKind, 'login')
  assert.ok(stored.secretPath, 'login credential file is in the vault')
  assert.equal(stored.loginConfig?.loginUrl, LOGIN_URL)
  assert.ok(!JSON.stringify(stored.loginConfig).includes(PASSWORD), 'password never in config')

  const logins: Array<{ body: string; authorization: string | null }> = []
  const fetchImpl: typeof fetch = async (req, init) => {
    const url = typeof req === 'string' ? req : req instanceof URL ? req.href : req.url
    if (url !== LOGIN_URL || (init?.method ?? 'GET').toUpperCase() !== 'POST') {
      // Token replay probe: only the minted bearer reaches the authenticated view.
      const bearer = new Headers(init?.headers).get('authorization')
      return bearer === 'Bearer tok_cli_isolated_abcdef123456'
        ? Response.json({ me: 'owner' })
        : new Response('not found', { status: 404 })
    }
    logins.push({
      body: String(init?.body ?? ''),
      authorization: new Headers(init?.headers).get('authorization'),
    })
    return Response.json({ access_token: 'tok_cli_isolated_abcdef123456' })
  }
  const auth = new PersonaAuthManager({ fetchImpl })
  t.after(() => auth.stopAll())
  const isolated = await auth.mintIsolatedPersonaSession('org_a_owner', runId, {
    storage,
    origin: ORIGIN,
  })
  assert.ok(isolated, 'login persona mints an isolated session')
  assert.equal(isolated.headers.Authorization, 'Bearer tok_cli_isolated_abcdef123456')
  assert.equal(logins.length, 1)
  assert.match(logins[0]!.body, /owner@org-a\.example/)
  assert.ok(!String(logins[0]!.authorization).includes(PASSWORD), 'password never sent as Bearer')
})

test('malformed login persona files fail closed with value-free errors', t => {
  const cases: Array<[Record<string, unknown>, RegExp]> = [
    [{ authKind: 'login', secret: PASSWORD }, /authKind "login" requires a "loginConfig" object/],
    [
      { authKind: 'login', secret: PASSWORD, loginConfig: { adapter: 'nope-adapter' } },
      /invalid "loginConfig" \(adapter: /,
    ],
    [
      { authKind: 'login', secret: PASSWORD, loginConfig: LOGIN_CONFIG, headerName: 'X-K' },
      /"headerName" is not valid with authKind "login"/,
    ],
    [
      { authKind: 'bearer', secret: PASSWORD, loginConfig: LOGIN_CONFIG },
      /"loginConfig" is only valid with authKind "login"/,
    ],
    [{ authKind: 'Login', secret: PASSWORD }, /unsupported "authKind"/],
  ]
  for (const [body, expected] of cases)
    assert.throws(
      () => load(t, body),
      (err: Error) => {
        assert.match(err.message, expected)
        assert.ok(!err.message.includes(PASSWORD), err.message)
        assert.ok(!err.message.includes('nope-adapter'), err.message)
        return true
      },
    )
})

test('static bearer / cookie / header persona files parse unchanged', t => {
  const bearer = load(t, { secret: 'tok-a' })
  assert.equal(bearer.authKind, 'bearer')
  assert.equal(bearer.loginConfig, undefined)
  assert.deepEqual(cliPersonaCreateInput(bearer, 'p1').authKind, 'bearer')

  const cookie = load(t, { authKind: 'cookie', secret: 'sid=abc' })
  assert.equal(cookie.authKind, 'cookie')

  const header = load(t, {
    authKind: 'header',
    headerName: 'X-Api-Key',
    secret: 'key-1',
    headers: { 'x-extra': 'v' },
  })
  assert.equal(header.authKind, 'header')
  assert.equal(header.headerName, 'X-Api-Key')
  assert.deepEqual(header.headers, { 'x-extra': 'v' })
  const headerInput = cliPersonaCreateInput(header, 'p1')
  assert.equal(headerInput.headerName, 'X-Api-Key')
  assert.equal(headerInput.loginConfig, undefined)

  assert.equal(load(t, 'raw-token-value').authKind, 'bearer')
  assert.equal(load(t, 'sid=abc; theme=dark').authKind, 'cookie')
})

test('real cli.ts: login persona without loginConfig exits 1 before any scan, stderr secret-free', t => {
  const file = personaFile(t, { authKind: 'login', secret: PASSWORD })
  const res = spawnSync(
    process.execPath,
    [
      ...PRODUCTION_NODE_FLAGS,
      'scripts/cli.ts',
      'scan',
      '--origin',
      ORIGIN,
      '--persona',
      `owner_a:${file}`,
    ],
    { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 },
  )
  assert.equal(res.status, 1, res.stderr)
  assert.match(res.stderr, /authKind "login" requires a "loginConfig" object/)
  assert.ok(!res.stderr.includes(PASSWORD), 'stderr carries no credential bytes')
  assert.ok(!res.stdout.includes(PASSWORD), 'stdout carries no credential bytes')
})
