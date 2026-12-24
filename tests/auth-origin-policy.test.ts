/** What the scripted sign-in of a `form_login` policy may write (`form-login-write-guard.ts`), and who else has no such rule. */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  resolveAuthOriginPolicy,
  type AuthEgressProfile,
} from '../src/server/boundary/auth/auth-origin-policy.ts'
import type {
  RoutedSignInRequest,
  SignInWrites,
} from '../src/server/boundary/auth/form-login-write-guard.ts'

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

const admits = async (writes: SignInWrites, request: RoutedSignInRequest) =>
  (await writes.judge(request)) === 'admit'

/** What a step's submit does in these tests: nothing, or the writes the page sends meanwhile. */
const nothing = async () => undefined

describe('the writes of a scripted sign-in', () => {
  test('only a form login is held to them', () => {
    assert.equal(writesOf('interactive_capture'), null)
    assert.equal(writesOf('headless_refresh'), null)
    assert.equal(writesOf('credential_fetch'), null)
  })

  test('reads always pass; no write does before a submit, whatever it carries', async () => {
    const writes = formWrites()
    for (const method of ['GET', 'HEAD', 'OPTIONS'])
      assert.equal(await admits(writes, script('', 'text/plain', method)), true, method)
    for (const typed of [false, true]) {
      if (typed) writes.typing()
      assert.equal(await admits(writes, navigation(null)), false)
      assert.equal(await admits(writes, script(JSON.stringify({ password: PASSWORD }))), false)
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
        assert.equal(
          await admits(writes, script('{"role":"admin"}', undefined, method)),
          false,
          method,
        )
    }
  })

  test('a request that does not tell its method is no read', async () => {
    const writes = formWrites()
    const { method: _, ...untold } = script('')
    assert.equal(await admits(writes, untold), false)
    await writes.withSubmit(async () => {
      assert.equal(await admits(writes, untold), false)
      assert.equal(await admits(writes, { ...untold, method: () => '' }), false)
      assert.equal(await admits(writes, navigation(null)), true, 'and it spent no token')
    })
  })

  test('each submit lets one write through, a later one none', async () => {
    const writes = formWrites()
    for (const _step of ['identifier', 'password']) {
      await writes.withSubmit(async submit => {
        assert.equal(submit.effect(), 'none')
        assert.equal(await admits(writes, navigation(null)), true)
        assert.equal(submit.effect(), 'navigation')
        assert.equal(await admits(writes, navigation(null)), false, 'not even the same one again')
        assert.equal(await admits(writes, script('{}')), false)
      })
      assert.equal(await admits(writes, script('{"seen":true}')), false)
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
    await writes.withSubmit(async () => {
      assert.equal(await admits(writes, navigation({})), false)
      assert.equal(await admits(writes, popup), false)
      assert.equal(await admits(writes, navigation(null)), true)
    })
  })

  test('an unspent token ends with its submit, done or failed', async () => {
    const writes = formWrites()
    await writes.withSubmit(nothing)
    assert.equal(await writes.judge(navigation(null)), 'refuse_token_gone')
    assert.equal(await writes.judge(script('{}')), 'refuse_token_gone')
    let held: Promise<unknown> | undefined
    const failed = writes.withSubmit(async () => {
      held = writes.judge(script('{}'))
      throw new Error('no button')
    })
    await assert.rejects(failed, /no button/)
    assert.equal(await held, 'refuse_token_gone', 'a write held by a failed submit')
    assert.equal(await admits(writes, navigation(null)), false)
  })

  test("a script's write waits for the submit to end, and loses to the page's own form submit", async () => {
    const writes = formWrites()
    let beacon: Promise<unknown> | undefined
    await writes.withSubmit(async submit => {
      beacon = writes.judge(script('beacon'))
      await submit.noticed
      assert.equal(submit.effect(), 'write')
      assert.equal(await writes.judge(navigation(null)), 'admit')
    })
    assert.equal(await beacon, 'refuse', 'the sign-in itself went out: no token was taken from it')
  })

  test("with no form submit the first script's write wins, and what it beat is told apart", async () => {
    const writes = formWrites()
    const sent: Promise<unknown>[] = []
    await writes.withSubmit(async () => {
      sent.push(writes.judge(script('first')), writes.judge(script('second')))
    })
    assert.deepEqual(await Promise.all(sent), ['admit', 'refuse_token_gone'])
    assert.equal(await writes.judge(script('late')), 'refuse_token_gone')
    writes.noteSent({ ...navigation(null), method: () => 'GET' })
    assert.equal(await writes.judge(script('landing page')), 'refuse', 'the page is another one')
  })

  test('a write to an identity provider or vendor page spends the token', async () => {
    const writes = formWrites()
    for (const [sent, later] of [
      [navigation(null), 'refuse'],
      [script('{}'), 'refuse_token_gone'],
      [navigation({}), 'refuse_token_gone'],
    ] as const)
      await writes.withSubmit(async submit => {
        const held = writes.judge(script('{}'))
        writes.noteSent(sent)
        await submit.noticed
        assert.equal(await held, later)
        assert.equal(await writes.judge(navigation(null)), later)
      })
  })

  test('a read spends nothing until it takes the page elsewhere', async () => {
    const writes = formWrites()
    const read = script('', 'text/plain', 'GET')
    await writes.withSubmit(async submit => {
      assert.equal(await admits(writes, read), true)
      writes.noteSent(read)
      assert.equal(submit.effect(), 'none')
      assert.equal(await admits(writes, { ...navigation(null), method: () => 'GET' }), true)
      assert.equal(submit.effect(), 'navigation')
      assert.equal(await writes.judge(script('landing page')), 'refuse')
      assert.equal(await writes.judge(navigation(null)), 'refuse')
    })
  })

  test('a completed sign-in writes nothing more, and submits nothing more', async () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login')
    await writes.withSubmit(nothing)
    writes.release('POST', login)
    writes.markSignedIn()
    assert.equal(await admits(writes, navigation(null)), false)
    assert.equal(await admits(writes, script('{}')), false)
    assert.equal(await admits(writes, script('', 'text/plain', 'GET')), true)
    assert.equal(writes.redeem('POST', login), false)
    await assert.rejects(writes.withSubmit(nothing), /sign-in is over/)
    assert.throws(() => writes.typing(), /sign-in is over/)
  })

  test('only a completed sign-in on a local lab reaches an operator step', async () => {
    const hosted = formWrites()
    hosted.markSignedIn()
    assert.throws(() => hosted.beginOperatorStep(), /local-lab/)
    assert.equal(await admits(hosted, navigation(null)), false)
    const lab = writesOf('form_login', true)
    assert.ok(lab)
    assert.throws(() => lab.beginOperatorStep(), /completed sign-in/)
    lab.markSignedIn()
    lab.beginOperatorStep()
    assert.equal(await admits(lab, navigation(null)), true)
    assert.equal(await admits(lab, script('{}')), true)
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
