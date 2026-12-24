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
import {
  readResponseMints,
  type ResponseMints,
} from '../src/server/boundary/auth/sign-in-response-mints.ts'

const APP = 'https://app-a.example'
const IDP = 'https://sso.example.test'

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

const PAGE = { name: 'the sign-in page' }
const TOKEN = 'k7Qp2xV9mB4tR8wZ1cN6'

const script = (
  method = 'POST',
  headers: Record<string, string> = { 'content-type': 'application/json' },
): RoutedSignInRequest => ({
  ...{ url: () => `${APP}/api/any`, method: () => method, isNavigationRequest: () => false },
  allHeaders: async () => headers,
})
const navigation = (method: string, origin = APP, page = PAGE): RoutedSignInRequest => ({
  ...{ url: () => `${origin}/login`, method: () => method, isNavigationRequest: () => true },
  frame: () => ({ parentFrame: () => null, page: () => page }),
})
const framed: RoutedSignInRequest = {
  ...navigation('POST'),
  frame: () => ({ parentFrame: () => ({}), page: () => PAGE }),
}
const newPopup: RoutedSignInRequest = {
  ...navigation('POST'),
  frame: () => {
    throw new Error('Frame for this navigation request is not available')
  },
}

const admits = async (writes: SignInWrites, request: RoutedSignInRequest) =>
  (await writes.judge(request)).kind === 'admit'

/** Why a refused write may have been the sign-in itself; fails when the write was admitted. */
async function lostSignIn(writes: SignInWrites, request: RoutedSignInRequest) {
  const verdict = await writes.judge(request)
  assert.ok(verdict.kind === 'refuse')
  return verdict.lostSignIn
}

/** The answer to a write, read by the production reader. */
const answer =
  (
    headers: Record<string, string>,
    body: string | (() => Promise<string>) = '',
    status = 200,
  ): (() => Promise<ResponseMints>) =>
  () =>
    readResponseMints({
      ...{ url: () => `${APP}/login`, status: () => status },
      request: () => ({
        url: () => `${APP}/login`,
        method: () => 'POST',
        resourceType: () => 'fetch',
      }),
      ...{
        allHeaders: async () => headers,
        text: async () => (typeof body === 'string' ? body : await body()),
      },
    })

describe('the writes of a scripted sign-in', () => {
  test('only a form login is held to them', () => {
    assert.equal(writesOf('interactive_capture'), null)
    assert.equal(writesOf('headless_refresh'), null)
    assert.equal(writesOf('credential_fetch'), null)
  })

  test('reads always pass; no write does before a step or after it, done or failed', async () => {
    const writes = formWrites()
    const refusesWrites = async () => {
      for (const method of ['GET', 'HEAD', 'OPTIONS'])
        assert.equal(await admits(writes, script(method)), true, method)
      assert.equal(await admits(writes, navigation('POST')), false)
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
        assert.equal(await admits(writes, script(method)), false, method)
    }
    await refusesWrites()
    await writes.withSubmit(async () => assert.equal(await admits(writes, script()), true))
    await refusesWrites()
    const failed = writes.withSubmit(async () => Promise.reject(new Error('no button')))
    await assert.rejects(failed, /no button/)
    await refusesWrites()
  })

  test('a step admits every write of the page until something ends it', async () => {
    const writes = formWrites()
    await writes.withSubmit(async () => {
      for (const request of [script(), script('PUT'), navigation('POST'), navigation('POST')])
        assert.equal(await admits(writes, request), true)
      writes.observeAnswer(answer({ 'content-type': 'application/json' }, '{"ok":true}'))
      writes.observeAnswer(answer({}, '', 204))
      assert.equal(await admits(writes, navigation('POST')), true)
    })
  })

  test('every phase refuses a write without a method, and one that navigates a frame or a popup', async () => {
    const writes = writesOf('form_login', true)
    assert.ok(writes)
    writes.observeRequest(navigation('GET'))
    const openPopup = navigation('POST', APP, { name: 'an open popup' })
    const refused = async (phase: string) => {
      const untold = { url: () => APP }
      for (const request of [untold, { ...untold, method: () => '' }, framed, newPopup, openPopup])
        assert.deepEqual(await writes.judge(request), { kind: 'refuse', lostSignIn: null }, phase)
      assert.equal(await admits(writes, { ...framed, method: () => 'GET' }), true, 'a read')
    }
    await refused('idle')
    await writes.withSubmit(async () => {
      await refused('submitting')
      assert.equal(await admits(writes, navigation('POST')), true)
    })
    writes.markSignedIn()
    await refused('signed_in')
    writes.beginOperatorStep()
    await refused('operator_step')
  })

  test('an answer that sets any cookie or holds a token ends the step', async () => {
    const json = { 'content-type': 'application/json' }
    for (const [name, read] of [
      ['a short cookie', answer({ 'set-cookie': 'sid=1' })],
      ['one of several', answer({ 'Set-Cookie': 'ok=1; Path=/x\ntheme=dark' }, '', 303)],
      ['a token in the body', answer(json, JSON.stringify({ data: { token: TOKEN } }))],
      ['a bare token', answer({}, TOKEN)],
      ['a bare token as JSON', answer(json, JSON.stringify(TOKEN))],
    ] as const) {
      const writes = formWrites()
      await writes.withSubmit(async ({ over }) => {
        assert.equal(await admits(writes, script()), true)
        writes.observeAnswer(read)
        assert.match((await lostSignIn(writes, script())) ?? '', /cookie or a token/, name)
        await over
        assert.equal(await admits(writes, navigation('POST')), false, name)
      })
      // The next step is judged by its own answers alone.
      await writes.withSubmit(async () => assert.equal(await admits(writes, script()), true, name))
    }
  })

  test('a write waits for the answers before it, and one that cannot be read whole refuses it', async () => {
    const slow = Promise.withResolvers<string>()
    const writes = formWrites()
    await writes.withSubmit(async () => {
      writes.observeAnswer(answer({}, () => slow.promise))
      const waiting = writes.judge(script())
      slow.resolve(JSON.stringify({ token: TOKEN }))
      assert.equal((await waiting).kind, 'refuse')
    })
    let deep: unknown = 'x'
    for (let i = 0; i < 20; i++) deep = { deep }
    for (const [name, read] of [
      ['still streaming', answer({}, () => new Promise<string>(() => undefined))],
      ['gone', answer({}, async () => Promise.reject(new Error('Target closed')))],
      ['too long', answer({}, ' '.repeat(300_000))],
      ['too deep', answer({}, JSON.stringify(deep))],
    ] as const)
      await writes.withSubmit(async () => {
        writes.observeAnswer(read)
        assert.match((await lostSignIn(writes, script())) ?? '', /could not be read whole/, name)
      })
  })

  test("a token an answer's header gave ends the step only once a write carries it", async () => {
    const writes = formWrites()
    for (const headers of [
      { authorization: `Bearer ${TOKEN}` },
      { cookie: `theme=dark; t=${TOKEN}` },
      { 'x-any': TOKEN },
    ] as Record<string, string>[])
      await writes.withSubmit(async () => {
        writes.observeAnswer(answer({ 'x-request-id': TOKEN }))
        assert.equal(await admits(writes, script()), true)
        assert.match((await lostSignIn(writes, script('POST', headers))) ?? '', /carried a token/)
        assert.equal(await admits(writes, script()), false, 'the step is over')
      })
    const { allHeaders: _, ...untold } = script()
    await writes.withSubmit(async () => {
      writes.observeAnswer(answer({ 'x-request-id': TOKEN }))
      assert.equal(await admits(writes, untold), false, 'its headers are not told')
    })
  })

  test('the page landing on an exact origin ends the step; a frame or an identity provider does not', async () => {
    const writes = formWrites()
    writes.observeRequest(navigation('GET'))
    await writes.withSubmit(async ({ over }) => {
      writes.observeRequest(script('GET'))
      writes.observeRequest({ ...framed, method: () => 'GET' })
      writes.observeRequest(navigation('GET', APP, { name: 'a popup' }))
      writes.observeRequest(navigation('POST'))
      assert.equal(await admits(writes, script()), true)
      writes.observeRequest(navigation('GET'))
      await over
      assert.equal(await lostSignIn(writes, script()), null, 'the sign-in itself went out')
    })
    await writes.withSubmit(async () => {
      writes.observeRequest(navigation('GET', IDP))
      assert.equal(await admits(writes, script()), true)
    })
  })

  test('the first GET back from an identity provider keeps the step open, the next one ends it', async () => {
    const writes = formWrites()
    writes.observeRequest(navigation('GET', IDP))
    await writes.withSubmit(async () => {
      writes.observeRequest(navigation('GET'))
      assert.equal(await admits(writes, script()), true, 'it posts what the provider gave it')
      writes.observeRequest(navigation('GET'))
      assert.equal(await admits(writes, script()), false)
    })
    writes.observeRequest(navigation('GET', IDP))
    await writes.withSubmit(async () => {
      writes.observeRequest(navigation('POST'))
      assert.equal(await admits(writes, navigation('POST')), true, 'a form_post callback')
      writes.observeRequest(navigation('GET'))
      assert.equal(await admits(writes, script()), false, 'no longer the first one back')
    })
  })

  test('a write after a step that sent none is told apart from background noise', async () => {
    const writes = formWrites()
    assert.equal(await lostSignIn(writes, script()), null)
    await writes.withSubmit(async () => undefined)
    assert.match((await lostSignIn(writes, script())) ?? '', /already over/)
    writes.observeRequest(navigation('GET'))
    assert.equal(await lostSignIn(writes, script()), null, 'the page is another one')
    await writes.withSubmit(async () => assert.equal(await admits(writes, script()), true))
    assert.equal(await lostSignIn(writes, script()), null)
  })

  test('a completed sign-in writes nothing more, and submits nothing more', async () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login')
    let waiting: ReturnType<SignInWrites['judge']> | undefined
    await writes.withSubmit(async () => {
      waiting = writes.judge(script())
      writes.release({}, 'POST', login)
      writes.markSignedIn()
    })
    assert.equal((await waiting)?.kind, 'refuse', 'a write still being judged')
    assert.equal(await admits(writes, navigation('POST')), false)
    assert.equal(await admits(writes, script()), false)
    assert.equal(await admits(writes, script('GET')), true)
    assert.equal(writes.redeem('POST', login), false)
    await assert.rejects(
      writes.withSubmit(async () => undefined),
      /sign-in is over/,
    )
  })

  test('only a completed sign-in on a local lab reaches an operator step', async () => {
    const hosted = formWrites()
    hosted.markSignedIn()
    assert.throws(() => hosted.beginOperatorStep(), /local-lab/)
    assert.equal(await admits(hosted, navigation('POST')), false)
    const lab = writesOf('form_login', true)
    assert.ok(lab)
    assert.throws(() => lab.beginOperatorStep(), /completed sign-in/)
    lab.markSignedIn()
    lab.beginOperatorStep()
    assert.equal(await admits(lab, navigation('POST')), true)
    assert.equal(await admits(lab, script()), true)
  })

  test('the proxy forwards a plaintext write once per pass, and reads without one', () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login?next=%2F')
    const [first, second] = [{}, {}]
    assert.equal(writes.redeem('GET', login), true)
    assert.equal(writes.redeem('POST', login), false)
    writes.release(first, 'POST', login)
    assert.equal(writes.redeem('POST', new URL('/api/any', login)), false)
    assert.equal(writes.redeem('PUT', login), false)
    assert.equal(writes.redeem('POST', login), true)
    assert.equal(writes.redeem('POST', login), false)
    writes.release(second, 'POST', login)
    writes.abandon(first)
    assert.equal(
      writes.redeem('POST', login),
      true,
      'a spent request takes no other write its pass',
    )
    writes.release(second, 'POST', login)
    writes.abandon(second)
    assert.equal(writes.redeem('POST', login), false, 'the browser gave the write up')
  })
})
