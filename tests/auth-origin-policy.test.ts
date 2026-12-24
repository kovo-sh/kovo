/** What the scripted sign-in of a `form_login` policy may write (`form-login-write-guard.ts`), and who else has no such rule. */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  resolveAuthOriginPolicy,
  type AuthEgressProfile,
} from '../src/server/boundary/auth/auth-origin-policy.ts'
import type { RoutedSignInRequest } from '../src/server/boundary/auth/form-login-write-guard.ts'

const APP = 'https://app-a.example'
const PASSWORD = 'Benign-pass-1'

function writesOf(profile: AuthEgressProfile) {
  return resolveAuthOriginPolicy({
    ...{ profile, targetUrl: new URL('/login', APP), allowlist: [APP], allowLocalLab: false },
    ...{ idpOrigins: undefined, assetOrigins: undefined, scopePolicy: undefined },
    custodyManifest: undefined,
  }).signInWrites
}

function formWrites() {
  const writes = writesOf('form_login')
  assert.ok(writes)
  return writes
}

const script = (body: string, type = 'application/json', method = 'POST'): RoutedSignInRequest => ({
  ...{ url: () => `${APP}/api/any`, method: () => method, isNavigationRequest: () => false },
  ...{ headers: () => ({ 'content-type': type }), postDataBuffer: () => Buffer.from(body) },
})
const navigation = (parent: unknown): RoutedSignInRequest => ({
  ...{ url: () => `${APP}/login`, method: () => 'POST', isNavigationRequest: () => true },
  frame: () => ({ parentFrame: () => parent }),
})

describe('the writes of a scripted sign-in', () => {
  test('only a form login is held to them', () => {
    assert.equal(writesOf('interactive_capture'), null)
    assert.equal(writesOf('headless_refresh'), null)
    assert.equal(writesOf('credential_fetch'), null)
  })

  test('reads pass, and so does a form submit of the page itself; a framed one does not', () => {
    const writes = formWrites()
    for (const method of ['GET', 'HEAD', 'OPTIONS'])
      assert.equal(writes.admits(script('', 'text/plain', method)), true, method)
    assert.equal(writes.admits(navigation(null)), true)
    assert.equal(writes.admits(navigation({})), false)
    const popup: RoutedSignInRequest = {
      ...navigation(null),
      frame: () => {
        throw new Error('Frame for this navigation request is not available')
      },
    }
    assert.equal(writes.admits(popup), false)
  })

  test("a script's write passes only with the value typed last in a field of its own", () => {
    const writes = formWrites()
    const password = JSON.stringify({ user: { password: PASSWORD } })
    assert.equal(writes.admits(script(password)), false, 'nothing is typed yet')
    writes.typing('Ada@app-a.example')
    assert.equal(writes.admits(script('{"email":"ada@app-a.example"}')), true)
    writes.typing(PASSWORD)
    assert.equal(writes.admits(script('{"email":"ada@app-a.example"}')), false)
    assert.equal(writes.admits(script(password)), true)
    const urlencoded = 'application/x-www-form-urlencoded'
    assert.equal(writes.admits(script(`p=${PASSWORD}`, urlencoded)), true)
    const part = `--b\r\nContent-Disposition: form-data; name="1_p"\r\n\r\n${PASSWORD}\r\n--b--\r\n`
    assert.equal(writes.admits(script(part, 'multipart/form-data; boundary=b')), true)
    assert.equal(writes.admits(script(`42["typing","${PASSWORD}"]`, 'text/plain')), false)
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
      assert.equal(writes.admits(script('{"seen":true}', undefined, method)), false, method)
  })

  test('the proxy forwards a plaintext write once per pass, and reads without one', () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login?next=%2F')
    assert.equal(writes.redeem('GET', login), true)
    assert.equal(writes.redeem('POST', login), false)
    writes.release('POST', login)
    assert.equal(writes.redeem('POST', new URL('/api/any', login)), false)
    assert.equal(writes.redeem('PUT', login), false)
    assert.equal(writes.redeem('POST', login), true)
    assert.equal(writes.redeem('POST', login), false)
  })
})
