/**
 * A JSON login that only sets a cookie, on an app whose verify page answers everybody with an empty `302`: where the
 * redirect leads is what tells a signed-in account from an anonymous visitor. Driven through the real login and probe.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { Store } from '../src/server/store.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const APP = requireCanonicalOrigin('https://app-a.example')

/** Signs in to an app whose root redirects to `anonymous(n)` (its n-th visit), or to `signedIn` with the login cookie. */
async function login(t: TestContext, anonymous: (visit: number) => string, signedIn: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-json-redirect-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Redirecting root',
    seeds: [APP],
    environment: 'public',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'member',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: { adapter: 'json', email: 'member@app-a.example', loginUrl: `${APP}/api/login` },
    secret: 'MemberPass!1',
    canaryMarkers: [],
  })
  let visits = 0
  const manager = new PersonaAuthManager({
    fetchImpl: async (_url, init) => {
      if (init?.method !== 'GET')
        return Response.json(
          { ok: true },
          { headers: { 'set-cookie': 'sid=member-session-5d21; Path=/; HttpOnly; Secure' } },
        )
      const location = new Headers(init.headers).has('cookie') ? signedIn : anonymous(visits++)
      return new Response(null, { status: 302, headers: { location } })
    },
  })
  return manager.authenticatePersona(storage, projectId, persona.id).then(succeeded)
}

for (const [name, anonymous, signedIn] of [
  ['another page', () => '/login', '/home'],
  ['another page, whatever the sign-in state', n => `/login?state=${n}`, `${APP}/home`],
  ['another client-side route', () => '/#/login', '/#/home'],
] as [string, (visit: number) => string, string][])
  test(`a cookie redirected to ${name} is a session`, async t => {
    assert.equal((await login(t, anonymous, signedIn)).headerType, 'cookie')
  })

for (const [name, anonymous, signedIn, reason] of [
  ['the same page', () => '/login', `${APP}/login`, 'same_as_anonymous'],
  ['the same page with another state', n => `/start?s=${n}`, '/start?s=x', 'same_as_anonymous'],
  ['the sign-in page of its locale', () => '/en/login', '/de/login', 'same_as_anonymous'],
  ['a page that is new on every visit', n => `/visit/${n}`, '/visit/x', 'probe_error'],
] as [string, (visit: number) => string, string, string][])
  test(`clean twin: a cookie redirected to ${name} is refused`, async t => {
    await assert.rejects(
      login(t, anonymous, signedIn),
      (err: unknown) =>
        err instanceof PersonaAuthError &&
        err.code === 'AUTH_FAILED' &&
        err.message.includes(`(${reason})`),
    )
  })
