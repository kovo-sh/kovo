/**
 * An app may send people to the hosted sign-in page of its Clerk instance (`https://<instance>.accounts.dev`). In a lab the
 * page of the lab's own development instance is reachable during sign-in: derived from the registered key alone, under the
 * limits of the Frontend API registered with it, and no other instance's.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

const DATA = mkdtempSync(join(tmpdir(), 'kovo-hosted-page-'))
process.env.KOVO_DATA_DIR = DATA
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
after(() => rmSync(DATA, { recursive: true, force: true }))

const { store } = await import('../src/server/store.ts')
const { personaSignIn, registerLabSignInProvider, withAdmittedSignInOrigins } =
  await import('../src/server/boundary/custody/lab-sign-in-providers.ts')
const { resolveAuthOriginPolicy } =
  await import('../src/server/boundary/auth/auth-origin-policy.ts')

const APP = 'http://app-a-web:3000'
const API = 'https://happy-lab-12.clerk.accounts.dev'
const HOSTED = 'https://happy-lab-12.accounts.dev'
const EMAIL = 'ada+clerk_test@example.com'
const CONFIG = { adapter: 'browser_session' as const, email: EMAIL, idpOrigins: [API] }

function lab(environment: 'local-lab' | 'public' = 'local-lab') {
  const seeds = [environment === 'local-lab' ? APP : 'https://app-a.example']
  const name = `Hosted page ${randomUUID()}`
  const projectId = store().createProject({ requestId: randomUUID(), name, seeds, environment }).id
  if (environment === 'local-lab')
    registerLabSignInProvider(store(), {
      ...{ requestId: randomUUID(), projectId, vendor: 'clerk', devApp: 'user', assetHosts: [] },
      publishableKey: `pk_test_${Buffer.from(`${new URL(API).host}$`).toString('base64')}`,
    })
  return projectId
}

const originsOf = (projectId: string, idpOrigins: string[] = [API]) =>
  personaSignIn(store(), projectId, { ...CONFIG, idpOrigins }, EMAIL).idpOrigins

const policyOf = (idpOrigins: readonly string[]) =>
  resolveAuthOriginPolicy({
    ...{ profile: 'form_login', targetUrl: new URL(`${APP}/sign-in`), allowlist: [APP] },
    ...{ allowLocalLab: true, idpOrigins, assetOrigins: [], scopePolicy: undefined },
    ...{ custodyManifest: undefined, declaredRefreshUrl: undefined },
  })

test("the hosted page of the lab's own instance is a place to sign in, under the limits of its Frontend API", () => {
  const origins = originsOf(lab())
  assert.deepEqual(origins, [API, HOSTED])
  const policy = policyOf(origins)
  const asks = (origin: string, method: string) =>
    policy.evaluateEgress({ origin, method, url: new URL(`${origin}/sign-in`) } as never).allowed
  for (const method of ['CONNECT', 'GET', 'POST', 'WS'])
    assert.equal(asks(HOSTED, method), asks(API, method), method)
  assert.equal(asks(HOSTED, 'GET'), true)
  assert.equal(asks(HOSTED.replace('https:', 'http:'), 'GET'), false, 'never plaintext')
  for (const origin of [API, HOSTED]) {
    assert.equal(policy.isExactAllowlisted(origin), false, 'never an origin of the account')
    assert.equal(policy.isInScope(origin as never), false, 'never a credential origin')
  }
})

test("another instance's hosted page is refused, and so is every other host there", () => {
  const policy = policyOf(originsOf(lab()))
  for (const origin of [
    'https://other-app-34.accounts.dev',
    'https://other-app-34.clerk.accounts.dev',
    'https://accounts.dev',
    'https://clerk.accounts.dev',
    'https://x.happy-lab-12.accounts.dev',
    'https://happy-lab-12.accounts.dev.example',
    'https://happy-lab-12.accounts.dev:8443',
  ])
    for (const method of ['CONNECT', 'GET', 'POST'])
      assert.equal(
        policy.evaluateEgress({ origin, method, url: new URL(origin) } as never).allowed,
        false,
        `${method} ${origin}`,
      )
})

test('it follows the registered key: nobody names it, and an account without the provider has none', () => {
  const projectId = lab()
  assert.throws(
    () => withAdmittedSignInOrigins(store(), projectId, CONFIG, [HOSTED]),
    /is not one Kovo registered/,
  )
  const stored = withAdmittedSignInOrigins(store(), projectId, CONFIG, undefined)
  assert.deepEqual(stored.idpOrigins, [API], 'the account keeps the registered origin alone')
  assert.deepEqual(originsOf(projectId, []), [])
  assert.deepEqual(originsOf(projectId, [HOSTED]), [], 'a stored one opens nothing')
  assert.deepEqual(originsOf(lab('public')), [], 'only in a lab')
})
