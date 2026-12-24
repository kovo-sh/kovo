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

function writesOf(profile: AuthEgressProfile, allowLocalLab = false) {
  return resolveAuthOriginPolicy({
    ...{ profile, targetUrl: new URL('/login', APP), allowlist: [APP], allowLocalLab },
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

/** What a step's submit does in these tests: nothing, or the writes the page sends meanwhile. */
const nothing = async () => undefined

describe('the writes of a scripted sign-in', () => {
  test('only a form login is held to them', () => {
    assert.equal(writesOf('interactive_capture'), null)
    assert.equal(writesOf('headless_refresh'), null)
    assert.equal(writesOf('credential_fetch'), null)
  })

  test('reads always pass; no write does before a submit, whatever it carries', () => {
    const writes = formWrites()
    for (const method of ['GET', 'HEAD', 'OPTIONS'])
      assert.equal(writes.admits(script('', 'text/plain', method)), true, method)
    for (const typed of [false, true]) {
      if (typed) writes.typing()
      assert.equal(writes.admits(navigation(null)), false)
      assert.equal(writes.admits(script(JSON.stringify({ password: PASSWORD }))), false)
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
        assert.equal(writes.admits(script('{"role":"admin"}', undefined, method)), false, method)
    }
  })

  test('a request that does not tell its method is no read', async () => {
    const writes = formWrites()
    const { method: _, ...untold } = script('')
    assert.equal(writes.admits(untold), false)
    await writes.withSubmit(nothing)
    assert.equal(writes.admits(untold), false)
    assert.equal(writes.admits({ ...untold, method: () => '' }), false)
    assert.equal(writes.admits(navigation(null)), true, 'and it spent no token')
  })

  test('each submit lets one write through, a later one of the same window none', async () => {
    const writes = formWrites()
    for (const own of [navigation(null), script('{}')]) {
      await writes.withSubmit(async () => {
        assert.equal(writes.admits(own), true)
        assert.equal(writes.admits(navigation(null)), false)
      })
      assert.equal(writes.admits(script('{"seen":true}')), false)
      assert.equal(writes.admits(own), false, 'not even the same one again')
    }
  })

  test('a framed or popup form submit is refused and spends nothing', async () => {
    const writes = formWrites()
    const popup: RoutedSignInRequest = {
      ...navigation(null),
      frame: () => {
        throw new Error('Frame for this navigation request is not available')
      },
    }
    await writes.withSubmit(nothing)
    assert.equal(writes.admits(navigation({})), false)
    assert.equal(writes.admits(popup), false)
    assert.equal(writes.admits(navigation(null)), true)
  })

  test('an unspent token outlives its click, and ends with the next step or a failed submit', async () => {
    const writes = formWrites()
    await writes.withSubmit(nothing)
    writes.typing()
    assert.equal(writes.admits(navigation(null)), false, 'typed since')
    await writes.withSubmit(nothing)
    await writes.withSubmit(nothing)
    assert.equal(writes.admits(navigation(null)), true)
    assert.equal(writes.admits(navigation(null)), false, 'two submits never add up')
    await assert.rejects(writes.withSubmit(async () => Promise.reject(new Error('no button'))))
    assert.equal(writes.admits(navigation(null)), false, 'the submit failed')
  })

  test('a completed sign-in writes nothing more, and submits nothing more', async () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login')
    await writes.withSubmit(nothing)
    writes.release('POST', login)
    writes.markSignedIn()
    assert.equal(writes.admits(navigation(null)), false)
    assert.equal(writes.admits(script('{}')), false)
    assert.equal(writes.admits(script('', 'text/plain', 'GET')), true)
    assert.equal(writes.redeem('POST', login), false)
    await assert.rejects(writes.withSubmit(nothing), /sign-in is over/)
    assert.throws(() => writes.typing(), /sign-in is over/)
  })

  test('only a completed sign-in on a local lab reaches an operator step', () => {
    const hosted = formWrites()
    hosted.markSignedIn()
    assert.throws(() => hosted.beginOperatorStep(), /local-lab/)
    assert.equal(hosted.admits(navigation(null)), false)
    const lab = writesOf('form_login', true)
    assert.ok(lab)
    assert.throws(() => lab.beginOperatorStep(), /completed sign-in/)
    lab.markSignedIn()
    lab.beginOperatorStep()
    assert.equal(lab.admits(navigation(null)), true)
    assert.equal(lab.admits(script('{}')), true)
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
    writes.release('POST', login)
    writes.abandon('POST', login)
    assert.equal(writes.redeem('POST', login), false, 'the browser gave the write up')
  })
})
