/**
 * Clerk development instances accept one fixed email code for `+clerk_test` addresses. Kovo's sign-in uses it on every
 * Clerk development app registered for a local-lab project, the user's own included, and nowhere else.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-own-clerk-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const { store } = await import('../src/server/store.ts')
const { personaSignIn, registerLabSignInProvider } =
  await import('../src/server/boundary/custody/lab-sign-in-providers.ts')

const HOST = 'own-app-34.clerk.accounts.dev'
const ORIGIN = `https://${HOST}`
const TEST_ADDRESS = 'ada+clerk_test@example.com'
const CONFIG = { adapter: 'browser_session', email: TEST_ADDRESS, idpOrigins: [ORIGIN] } as const
const key = (prefix: string) => `${prefix}${Buffer.from(`${HOST}$`).toString('base64')}`

const project = (environment: 'local-lab' | 'public') =>
  store().createProject({
    requestId: randomUUID(),
    name: `Own Clerk ${randomUUID()}`,
    seeds: [environment === 'local-lab' ? 'http://app-a-web:3000' : 'https://app-a.example'],
    environment,
  }).id

const register = (
  projectId: string,
  devApp: 'kovo' | 'user',
  publishableKey = key('pk_test_'),
) =>
  registerLabSignInProvider(store(), {
    requestId: randomUUID(),
    projectId,
    vendor: 'clerk',
    publishableKey,
    devApp,
    assetHosts: [],
  })

const codeFor = (projectId: string, email: string, idpOrigins: string[] = [ORIGIN]) =>
  personaSignIn(store(), projectId, { ...CONFIG, email, idpOrigins }, email).emailCode

for (const devApp of ['user', 'kovo'] as const) {
  test(`a ${devApp}-owned Clerk development app gets the fixed code for a +clerk_test address only`, () => {
    const projectId = project('local-lab')
    register(projectId, devApp)
    assert.deepEqual(codeFor(projectId, TEST_ADDRESS), {
      kind: 'vendor_test_code',
      code: '424242',
    })
    for (const email of ['ada@example.com', 'ada+clerk_test.x@example.com', 'a@clerk_test.example'])
      assert.deepEqual(codeFor(projectId, email), { kind: 'none' }, email)
  })
}

test('no code without a registered provider the persona signs in at, or for a production key', () => {
  const projectId = project('local-lab')
  assert.throws(() => register(projectId, 'user', key('pk_live_')), /not a Clerk development key/)
  assert.deepEqual(codeFor(projectId, TEST_ADDRESS), { kind: 'none' })
  register(projectId, 'user')
  assert.deepEqual(codeFor(projectId, TEST_ADDRESS, []), { kind: 'none' })
})

test('a non-lab project never gets the code, even with a provider row in the store', () => {
  const projectId = project('public')
  assert.throws(() => register(projectId, 'user'), /Only a local-lab project/)
  store().boundaryRows.setProjectLabSignInProviders(projectId, [
    { vendor: 'clerk', origin: ORIGIN, devApp: 'user', assetOrigins: [] },
  ])
  assert.deepEqual(codeFor(projectId, TEST_ADDRESS), { kind: 'none' })
})
