/**
 * Oracle Upper-Bound `authKind: 'login'` persona plumbing (hermetic, `$0`): `personas.json` -> `parseFarmPersonas` ->
 * `upperBoundRunPersonas` -> `toApprovedRunPersona` -> `setupApprovedRun` -> a stored vault `login` persona that
 * `PersonaAuthManager.mintIsolatedPersonaSession` signs in (stubbed JSON login fetch). Static `bearer` / `header` /
 * `cookie` personas thread unchanged; malformed `login` personas fail closed in-process and via the real CLI.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { toApprovedRunPersona } from '../scripts/lib/synth-llm/execution-harness.ts'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import {
  parseFarmPersonas,
  projectPersonaCredential,
  upperBoundRunPersonas,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { listProjectPersonas, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')
const ORIGIN = 'https://app.ub-login.example'
const LOGIN_URL = `${ORIGIN}/api/auth/login`

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const farmPersonas = (loginOver: Record<string, unknown> = {}) => ({
  personas: {
    org_a_owner: {
      authKind: 'login',
      secret: 'OwnerLoginPass!2026',
      tenantRef: 'org-a',
      privilege: 'owner',
      loginConfig: { adapter: 'json', loginUrl: LOGIN_URL, email: 'owner@org-a.example' },
      ...loginOver,
    },
    org_a_member: {
      authKind: 'bearer',
      secret: 'tok-member-a',
      tenantRef: 'org-a',
      privilege: 'member',
    },
    org_b_owner: {
      authKind: 'header',
      headerName: 'X-Api-Key',
      secret: 'key-owner-b',
      tenantRef: 'org-b',
      privilege: 'owner',
      headers: { 'x-extra': 'xb' },
    },
    org_b_viewer: {
      authKind: 'cookie',
      secret: 'sid=viewer-b',
      tenantRef: 'org-b',
      privilege: 'viewer',
    },
  },
})

test('login persona threads into a stored vault login persona that mints an isolated prove session', async t => {
  const parsed = parseFarmPersonas(farmPersonas())
  const login = parsed[0]!
  assert.equal(login.authKind, 'login')
  assert.deepEqual(login.loginConfig, {
    adapter: 'json',
    loginUrl: LOGIN_URL,
    email: 'owner@org-a.example',
  })
  const approved = upperBoundRunPersonas(parsed, undefined).map(toApprovedRunPersona)
  assert.equal(approved[0]!.authKind, 'login')
  assert.deepEqual(approved[0]!.loginConfig, login.loginConfig)

  const storage = new Store(tmp(t, 'ub-login-store-'))
  t.after(() => storage.close())
  const setup = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    personas: approved,
  })
  const rows = listProjectPersonas(storage, setup.projectId)
  assert.deepEqual(rows.map(r => [r.handle, r.authKind, r.tenantRef, r.privilege]).sort(), [
    ['org_a_member', 'bearer', 'org-a', 'member'],
    ['org_a_owner', 'login', 'org-a', 'owner'],
    ['org_b_owner', 'header', 'org-b', 'owner'],
    ['org_b_viewer', 'cookie', 'org-b', 'viewer'],
  ])
  assert.deepEqual(setup.personaMap.get('org_a_owner')!.loginConfig, login.loginConfig)

  // The exact isolated-mint prerequisite in `PersonaAuthManagerBase.mintIsolatedPersonaSession`.
  const resolved = resolveRunPersonas(storage, setup.projectId, setup.personaIds)
  const stored = resolved.get('org_a_owner')!
  assert.equal(stored.authKind, 'login')
  assert.ok(stored.secretPath, 'login credential file is in the vault')
  assert.equal(stored.loginConfig?.adapter, 'json')
  assert.equal(stored.loginConfig?.loginUrl, LOGIN_URL)
  assert.ok(
    !JSON.stringify(stored.loginConfig).includes('OwnerLoginPass'),
    'password never in config',
  )
  assert.deepEqual(resolved.get('org_b_owner')!.extraHeaders, { 'x-extra': 'xb' })
  assert.equal(resolved.get('org_b_owner')!.headerName, 'X-Api-Key')

  const logins: string[] = []
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    if (url !== LOGIN_URL || (init?.method ?? 'GET').toUpperCase() !== 'POST') {
      // Token replay probe: only a minted bearer reaches the authenticated view.
      const bearer = new Headers(init?.headers).get('authorization')
      return bearer === `Bearer tok_isolated_${logins.length}_abcdef123456`
        ? Response.json({ me: 'org_a_owner' })
        : new Response('not found', { status: 404 })
    }
    logins.push(String(init?.body ?? ''))
    return Response.json({ access_token: `tok_isolated_${logins.length}_abcdef123456` })
  }
  const auth = new PersonaAuthManager({ fetchImpl })
  t.after(() => auth.stopAll())
  const isolated = await auth.mintIsolatedPersonaSession('org_a_owner', setup.runId, {
    storage,
    origin: ORIGIN,
  })
  assert.ok(isolated, 'login persona mints an isolated session')
  assert.equal(isolated.headers.Authorization, 'Bearer tok_isolated_1_abcdef123456')
  assert.equal(logins.length, 1)
  assert.match(logins[0]!, /owner@org-a\.example/)
  for (const handle of ['org_a_member', 'org_b_owner', 'org_b_viewer'])
    assert.equal(
      await auth.mintIsolatedPersonaSession(handle, setup.runId, { storage, origin: ORIGIN }),
      null,
      `${handle}: static personas never mint`,
    )
  assert.equal(logins.length, 1)
})

test('static bearer / header / cookie personas thread identically (no loginConfig)', () => {
  const approved = upperBoundRunPersonas(parseFarmPersonas(farmPersonas()), undefined)
    .slice(1)
    .map(toApprovedRunPersona)
  assert.deepEqual(approved, [
    {
      handle: 'org_a_member',
      roleLabel: 'org_a_member',
      authKind: 'bearer',
      secret: 'tok-member-a',
      tenantRef: 'org-a',
      privilege: 'member',
    },
    {
      handle: 'org_b_owner',
      roleLabel: 'org_b_owner',
      authKind: 'header',
      headerName: 'X-Api-Key',
      secret: 'key-owner-b',
      tenantRef: 'org-b',
      privilege: 'owner',
      extraHeaders: { 'x-extra': 'xb' },
    },
    {
      handle: 'org_b_viewer',
      roleLabel: 'org_b_viewer',
      authKind: 'cookie',
      secret: 'sid=viewer-b',
      tenantRef: 'org-b',
      privilege: 'viewer',
    },
  ])
})

test('a projected credential header replaces the login config', () => {
  const [login] = parseFarmPersonas(farmPersonas({ headers: { 'X-Api-Key': 'key-owner-a' } }))
  const projected = projectPersonaCredential(login!, 'x-api-key')
  assert.equal(projected.authKind, 'header')
  assert.equal(projected.secret, 'key-owner-a')
  assert.equal('loginConfig' in projected, false)
  assert.throws(
    () => toApprovedRunPersona(login!),
    /persona org_a_owner: login personas cannot carry extra headers/,
    'unprojected login + extra headers fails fast (the vault would drop them)',
  )
})

test('malformed login personas fail closed with a clear error', () => {
  const bad = (over: Record<string, unknown>) => () => parseFarmPersonas(farmPersonas(over))
  assert.throws(
    bad({ loginConfig: undefined }),
    /persona org_a_owner: authKind 'login' requires a `loginConfig` object/,
  )
  assert.throws(
    bad({ loginConfig: { adapter: 'json', loginUrl: LOGIN_URL } }),
    /persona org_a_owner: invalid loginConfig \(email: Email is required/,
  )
  assert.throws(
    bad({ loginConfig: { adapter: 'magic-link', email: 'a@b.example' } }),
    /persona org_a_owner: invalid loginConfig \(adapter:/,
  )
  assert.throws(
    bad({ loginConfig: { adapter: 'json', email: 'a@b.example', loginUrl: 'ftp://x' } }),
    /invalid loginConfig \(loginUrl: Enter a valid HTTP\(S\) login URL/,
  )
  assert.throws(bad({ secret: '' }), /persona org_a_owner: unsupported authKind or missing secret/)
  assert.throws(
    () =>
      parseFarmPersonas({
        personas: { a: { authKind: 'bearer', secret: 't', loginConfig: { adapter: 'imported' } } },
      }),
    /persona a: `loginConfig` is only valid with authKind 'login'/,
  )
})

test('real process: --external-case with a malformed login persona fails the case closed', async t => {
  const dir = tmp(t, 'ub-login-cli-')
  const twin = await listenDisposable(t, (_req, res) => void res.end('ok'))
  const personasFile = join(dir, 'personas.json')
  const personas = farmPersonas({
    loginConfig: { adapter: 'json', loginUrl: `${twin.origin}/login` },
  })
  writeFileSync(personasFile, JSON.stringify(personas), { mode: 0o600 })
  const caseFile = join(dir, 'case.json')
  writeFileSync(
    caseFile,
    JSON.stringify({
      schema: PROOF_GT_CASE_SCHEMA,
      id: 'login-read',
      app: 'nt',
      oracleRoute: 'tenancy_canary',
      protocol: 'rest',
      proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
      targetOrigin: twin.origin,
      personasFile: 'personas.json',
    }),
  )
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, '--external-case', caseFile], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  const { code, stdout, stderr } = await new Promise<{
    code: number | null
    stdout: string
    stderr: string
  }>((done, fail) => {
    let out = ''
    let err = ''
    child.stdout?.on('data', c => (out += String(c)))
    child.stderr?.on('data', c => (err += String(c)))
    child.on('error', fail)
    child.on('close', c => done({ code: c, stdout: out, stderr: err }))
  })
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.equal(card.cases.length, 1, stderr)
  const [row] = card.cases
  assert.equal(row?.passed, false)
  assert.equal(row?.runStatus, 'error')
  assert.match(
    String(row?.detail),
    /persona org_a_owner: invalid loginConfig \(email: Email is required/,
  )
  assert.ok(!stdout.includes('OwnerLoginPass'), 'scorecard is secret-free')
  assert.equal(code, 1)
})
