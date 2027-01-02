/** Which sign-in-issued headers become a persona's session, part 3: shared keys, cookies, refreshes, failed proofs. */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { test } from 'node:test'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth.ts'
import { personaVaultHeaderNames } from '../src/server/engine/exchange-custody-helpers.ts'
import { ADA, BEA, issuedHeaderLab, type IssuedHeaderApp } from './helpers/issued-header-lab.ts'
import {
  anyOrg,
  callerOf,
  issue,
  nameOf,
  ORG,
  OWNERS,
  PEER_ORG,
  SIGNED_OUT,
  token,
  unproven,
} from './helpers/issued-session-header-proof-fixtures.ts'
import { PERIODIC } from './helpers/refresh-trigger.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'
import { isErr, ok } from '../src/server/core/fx/result.ts'

const JUNK = [{ name: 'locale', value: 'en' }]

test('one Authorization value never becomes the credential of two personas; their own values do', async t => {
  const key = (email: string) => `ApiKey Zk4vQ9sLw2Xn7Rb1-${nameOf(email)}`
  const app = (authorization: (email: string) => string): IssuedHeaderApp => ({
    issue: (_n, email) => ({ authorization: authorization(email) }),
    answer: headers =>
      [ADA, BEA].map(authorization).includes(String(headers.authorization))
        ? { status: 200 }
        : SIGNED_OUT,
  })
  const shared = await issuedHeaderLab(
    t,
    app(() => key('org@app-a.test')),
  )
  shared.idOf('bea')
  // Together, so neither finds the other's session before it signs in.
  const settled = await Promise.allSettled([shared.signIn('ada'), shared.signIn('bea')])
  const refused = settled.flatMap(one => (one.status === 'rejected' ? [one.reason] : []))
  assert.equal(refused.length, 1)
  assert.ok(unproven('shared_across_personas')(refused[0]), String(refused[0]))
  assert.ok(!String(refused[0]).includes('Zk4vQ9sLw2Xn7Rb1'))
  const sessions = ['ada', 'bea'].filter(handle => shared.persona(handle).session !== null)
  assert.equal(sessions.length, 1)
  await shared.signIn(sessions[0])
  assert.equal(shared.persona(sessions[0]).session?.adapterUsed, 'browser_session', 'not its peer')

  const own = await issuedHeaderLab(t, app(key))
  await own.signIn('ada')
  await own.signIn('bea')
  assert.deepEqual(own.header('ada'), { Authorization: key(ADA) })
  assert.deepEqual(own.header('bea'), { Authorization: key(BEA) })
})

test('headers that proved no session are no companions, and stay needles beside the cookie that is one', async t => {
  const cookie = 'sid=Sx7Lm2Rz9Wb4YcQv'
  const apiKey = 'k_7f3a'
  /** What `/api/data` answers; `/api/me` reads the cookie alone. */
  const apps: Record<
    string,
    Pick<IssuedHeaderApp, 'issue'> & { data: (h: IncomingHttpHeaders) => boolean }
  > = {
    repeated_value: {
      issue: () => ({ 'x-api-key': apiKey }),
      data: h => h['x-api-key'] === apiKey,
    },
    not_verified: { issue: n => ({ 'x-nonce': `n_0${n}` }), data: h => Boolean(h['x-nonce']) },
    independent_parts: {
      issue: n => ({ 'x-a': `a_0${n}`, 'x-b': `b_0${n}` }),
      data: h => /^a_0\d$/.test(String(h['x-a'])) && /^b_0\d$/.test(String(h['x-b'])),
    },
    no_private_witness: { issue: n => ({ 'x-user-token': `u_0${n}` }), data: () => true },
  }
  for (const [reason, { issue, data }] of Object.entries(apps)) {
    const lab = await issuedHeaderLab(t, {
      issue,
      answer: (headers, path) =>
        (path === '/api/me' ? headers.cookie === cookie : data(headers))
          ? { status: 200 }
          : SIGNED_OUT,
      pages: ['/api/data', '/api/me'],
      cookies: [{ name: 'sid', value: 'Sx7Lm2Rz9Wb4YcQv' }],
    })
    await lab.signIn()
    assert.deepEqual(lab.header(), { Cookie: cookie }, reason)
    assert.deepEqual(lab.persona().session?.headerCustody?.companions, {}, reason)
    for (let n = 1; n <= lab.signIns(); n += 1)
      for (const value of Object.values(issue(n, ADA)))
        assert.ok(lab.needles().includes(value), `${reason}: ${value}`)
  }
})

test('a short refresh token the app does not need stays redacted for the life of the session', async t => {
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ 'x-session': token(n), 'x-refresh-token': `r_0${n}` }),
    answer: headers => (callerOf(headers) ? { status: 200 } : SIGNED_OUT),
  })
  await lab.signIn()
  await lab.signIn()
  assert.deepEqual(lab.header(), { 'x-session': token(3) })
  for (const issued of ['r_01', 'r_02', 'r_03', token(1), token(2), token(3)])
    assert.ok(lab.needles().includes(issued), issued)
})

test('G2-R6 a harmless cookie never stands in for a session, and a real one needs no second sign-in', async t => {
  const session: IssuedHeaderApp = {
    issue: n => ({ 'x-session': token(n) }),
    answer: headers => (callerOf(headers) ? { status: 200 } : SIGNED_OUT),
    cookies: JUNK,
  }
  const lab = await issuedHeaderLab(t, session)
  await lab.signIn()
  assert.deepEqual(lab.header(), { Cookie: 'locale=en', 'x-session': token(2) })
  assert.equal((await lab.test('/api/me')).outcome, 'ok')

  const repeated = await issuedHeaderLab(t, {
    ...session,
    issue: () => ({ 'x-session': token(1) }),
  })
  await assert.rejects(repeated.signIn(), unproven('repeated_value'))
  assert.equal(repeated.persona().session, null)

  const sid = 'Sx7Lm2Rz9Wb4YcQv'
  const project = 'proj-9f8e7d6c5b4a3210'
  // An app may answer a missing cookie session with a 403 too.
  for (const signedOut of [401, 403])
    for (const missingProject of [200, 400, 401]) {
      if (signedOut === 403 && missingProject === 401) continue
      const real = await issuedHeaderLab(t, {
        issue: () => ({ 'x-project-id': project }),
        answer: headers => {
          if (headers.cookie !== `sid=${sid}`) return { status: signedOut }
          return { status: headers['x-project-id'] ? 200 : missingProject }
        },
        cookies: [{ name: 'sid', value: sid }],
        // With a 403 signed out, only the page answering the bare cookie can tell.
        pages: ['/api/me'],
      })
      if (signedOut === 403 && missingProject !== 200) {
        await assert.rejects(real.signIn(), unproven('no_private_witness'))
        continue
      }
      await real.signIn()
      assert.deepEqual([real.header(), real.signIns()], [{ Cookie: `sid=${sid}` }, 1])
      assert.ok(real.needles().includes(project))
    }
})

test('G2-R7 of two headers that each sign in, one is kept and both are redacted', async t => {
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ 'x-sid-a': token(n), 'x-sid-b': token(n + 4), 'x-device': 'dev-1' }),
    answer: h =>
      h['x-device'] && (callerOf(h, 'x-sid-a') || callerOf(h, 'x-sid-b'))
        ? { status: 200 }
        : SIGNED_OUT,
    cookies: JUNK,
  })
  await lab.signIn()
  assert.deepEqual(lab.header(), { Cookie: 'locale=en', 'x-sid-b': token(6) })
  assert.deepEqual(lab.companions(), { 'x-device': 'dev-1' })
  for (const live of [token(2), token(6), token(5)]) assert.ok(lab.needles().includes(live), live)
})

test('G3-B1 two personas of a header-only app start together, and each refresh is one sign-in', async t => {
  const lab = await issuedHeaderLab(t, { issue, answer: anyOrg(() => ({})) })
  const { storage, projectId, manager } = lab
  const approvedPersonaIds = [lab.idOf('ada'), lab.idOf('bea')]
  t.after(() => manager.stopAll())
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Header sign-in' },
    ...{ capabilityTier: 2, approvedPersonaIds, budgetUsd: 10, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 2, workerMaxTurns: 20 },
  })
  await manager.startRunRefreshers(storage, runId, projectId, approvedPersonaIds)
  assert.equal(lab.signIns(), 4)
  await Promise.all([lab.signIn('ada'), lab.signIn('bea')])
  assert.equal(lab.signIns(), 6)
  assert.match(String(lab.header()!['x-session']), /^tk-ada-/)
  assert.match(String(lab.header('bea')!['x-session']), /^tk-bea-/)
})

test('G3-B2 a code is used once per time step, a wait for the next one ends with the kill switch', async t => {
  const app: IssuedHeaderApp = {
    issue: n => ({ 'x-session': token(n) }),
    answer: headers => (callerOf(headers) ? { status: 200 } : SIGNED_OUT),
    login: { totpSeed: 'JBSWY3DPEHPK3PXP' } as never,
  }
  // The app never asks for a code, so nothing has to be waited for.
  const silent = await issuedHeaderLab(t, app)
  await silent.signIn()
  assert.equal(silent.signIns(), 2)

  const step = 1_790_000_010_000
  assert.equal(step % 30_000, 0)
  const waits = await issuedHeaderLab(t, { ...app, oneTimeCode: true })
  t.mock.timers.enable({ apis: ['Date'], now: step - 200 })
  const signedIn = waits.signIn()
  const moveOn = setInterval(() => {
    // The page's own request and Kovo's replays: the first sign-in is done, and the next time step begins.
    if (waits.requests.length > 2 && Date.now() < step) t.mock.timers.setTime(step)
  }, 5)
  await signedIn.finally(() => clearInterval(moveOn))
  assert.equal(waits.codes.length, 2)
  assert.notEqual(waits.codes[0], waits.codes[1])

  const stopped = await issuedHeaderLab(t, { ...app, oneTimeCode: true })
  t.mock.timers.setTime(step)
  const waiting = stopped.signIn()
  const trip = setInterval(() => {
    if (stopped.requests.length > 2) stopped.killSwitch.trip({ reason: 'test' } as never)
  }, 5)
  await assert.rejects(
    waiting.finally(() => clearInterval(trip)),
    /kill switch/i,
  )
  assert.equal(stopped.signIns(), 1)
  t.mock.timers.reset()
})

test('G3-B3 a persona whose app also insists on an org header tests ok, across a redirect and with its own routing', async t => {
  const answer: IssuedHeaderApp['answer'] = (headers, path) => {
    if (!callerOf(headers) || !OWNERS[String(headers['x-org-id'])]) return SIGNED_OUT
    return path === '/api/hop' ? { status: 302, headers: { location: '/api/me' } } : { status: 200 }
  }
  const lab = await issuedHeaderLab(t, { issue, answer })
  const direct = await lab.test()
  assert.deepEqual([direct.outcome, direct.path], ['ok', '/api/me'], direct.authHint)
  const hopped = await lab.test('/api/hop')
  assert.equal(hopped.outcome, 'ok', hopped.authHint)
  const signedOut = lab.requests.filter(({ headers }) => !headers['x-session']).at(-1)!
  assert.equal(
    signedOut.headers['x-org-id'],
    ORG,
    'the signed-out request differs by the session only',
  )
  const routed = { ...lab.persona(), routingHeaders: custodyHeaderMap({ 'X-Org-Id': PEER_ORG }) }
  assert.deepEqual(personaVaultHeaderNames(routed, lab.origin), ['x-session'])
})

test('G4-C2 a failed proof stores nothing and repeats no issued value', async t => {
  const logged: string[] = []
  for (const level of ['info', 'warn'] as const)
    t.mock.method(console, level, (line: unknown) => void logged.push(String(line)))
  const secret = 'Sx7Lm2Rz9Wb4YcQv'
  const echo = { error: { message: `${secret} is locked` } }
  for (const [reason, refuse] of [
    ['repeated_value', () => undefined],
    ['second_sign_in_failed', (n: number) => (n === 2 ? { status: 423, body: echo } : undefined)],
  ] as const) {
    const lab = await issuedHeaderLab(t, {
      issue: () => ({ 'x-session': secret }),
      answer: headers => (headers['x-session'] === secret ? { status: 200 } : SIGNED_OUT),
      refuse,
    })
    const error = await lab.signIn().then(
      () => assert.fail('nothing proves a session'),
      (err: unknown) => err as SignInFailed,
    )
    assert.ok(unproven(reason)(error), error.message)
    assert.ok(!`${error.message}${JSON.stringify(error.observation)}`.includes(secret))
    assert.equal(lab.persona().session, null)
  }
  assert.ok(!logged.join('\n').includes(secret))
})

test('a second sign-in the app refuses is not repeated: the login fails with that reason, or the cookies stand', async t => {
  const refuse = (n: number) => (n % 2 === 0 ? { status: 403 } : undefined)
  const lab = await issuedHeaderLab(t, { issue, answer: anyOrg(() => ({})), refuse })
  await assert.rejects(lab.signIn(), unproven('second_sign_in_failed'))
  assert.equal(lab.signIns(), 2, 'no third attempt')
  assert.equal(lab.persona().session, null)
  const check = await lab.test()
  assert.deepEqual([check.outcome, lab.signIns()], ['failed', 4], check.authHint)
  assert.match(check.authHint, /second_sign_in_failed/)

  const cookie = 'sid=Sx7Lm2Rz9Wb4YcQv'
  const beside = await issuedHeaderLab(t, {
    ...{ issue: () => ({ 'x-org-id': ORG }), refuse, pages: ['/api/workspace', '/api/me'] },
    answer: (headers, path) =>
      headers['x-org-id'] === ORG && (path === '/api/workspace' || headers.cookie === cookie)
        ? { status: 200 }
        : SIGNED_OUT,
    cookies: [{ name: 'sid', value: 'Sx7Lm2Rz9Wb4YcQv' }],
  })
  await beside.signIn()
  assert.deepEqual([beside.header(), beside.signIns()], [{ Cookie: cookie }, 2])
})

test('G5-K1 the replays are linear, and a token that stops working while it is proven is not kept', async t => {
  const lab = await issuedHeaderLab(t, { issue, answer: anyOrg(() => ({})) })
  await lab.signIn()
  const second = lab.requests.filter(({ headers }) => headers['x-session'] !== token(1))
  // Signed out twice in the first half (nothing at all), then the page's own request and n + 2 + |credential|.
  const own = second.findIndex(({ headers }) => headers['x-session'] === token(2))
  assert.ok(second.length - own <= 1 + 2 + 2 + 1, `${second.length - own} requests`)

  const uses = new Map<string, number>()
  const rotating = await issuedHeaderLab(t, {
    issue: n => ({ 'x-session': token(n) }),
    answer: headers => {
      const sent = String(headers['x-session'])
      uses.set(sent, (uses.get(sent) ?? 0) + 1)
      return callerOf(headers) && uses.get(sent)! <= 2 ? { status: 200 } : SIGNED_OUT
    },
  })
  await assert.rejects(rotating.signIn(), unproven('unstable'))
})

test('G5-K1 a throttled replay stops at once, and is retried after the wait the app asked for', async t => {
  let throttled = true
  let replays = 0
  const lab = await issuedHeaderLab(t, {
    issue,
    answer: (headers, path) => {
      if (!throttled) return anyOrg(() => ({}))(headers, path)
      replays += 1
      return replays === 1 ? { status: 200 } : { status: 429, headers: { 'retry-after': '7' } }
    },
  })
  const check = await lab.test('/api/me')
  assert.deepEqual([check.outcome, check.retryAfterSec], ['rate_limited', 7], check.authHint)
  assert.deepEqual([replays, lab.signIns()], [2, 1])
  assert.equal(lab.persona().session, null)

  // The run's session pool: the retry waits as long as asked, and throttling never opens the circuit.
  let now = 1_000
  const pool = new PersonaSessionPool({ now: () => now, circuitBreakerThreshold: 1 })
  const session = { headerType: 'header' as const, value: 'old', adapterUsed: 'browser_session' }
  pool.register('ada', {
    ...{ session, allowlist: [lab.origin] },
    refresh: async () => {
      replays = 0
      const signedIn = await lab.attempt()
      if (isErr(signedIn)) return signedIn
      assert.ok(signedIn.value.session)
      return ok(signedIn.value.session)
    },
  })
  const errors: unknown[] = []
  assert.equal(await pool.refresh('ada', PERIODIC), 'failed')
  await lab.signIn().catch((err: unknown) => errors.push(err))
  assert.ok(errors[0] instanceof SignInFailed)
  assert.equal(errors[0].kind, 'rate_limited')
  throttled = false
  now += 6_999
  assert.equal(await pool.refresh('ada', PERIODIC), 'paced')
  now += 1
  assert.equal(await pool.refresh('ada', PERIODIC), 'refreshed')
  assert.ok(callerOf({ 'x-session': lab.header()!['x-session'] }))
})

test('G6-L1 known limits: a static custom key is refused, a tenant created on every sign-in reads as a session', async t => {
  const fixed = await issuedHeaderLab(t, {
    issue: () => ({ 'x-static-key': 'Zk4vQ9sLw2Xn7Rb1' }),
    answer: headers =>
      headers['x-static-key'] === 'Zk4vQ9sLw2Xn7Rb1' ? { status: 200 } : SIGNED_OUT,
  })
  await assert.rejects(fixed.signIn(), unproven('repeated_value'))
  const tenant = (n: number) => `org-5Hq2Lm7Zx000${n}`
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ 'x-org-id': tenant(n) }),
    answer: headers =>
      [1, 2].map(tenant).includes(String(headers['x-org-id'])) ? { status: 200 } : SIGNED_OUT,
  })
  await lab.signIn()
  assert.deepEqual(lab.header(), { 'x-org-id': tenant(2) })
})

/** Whether Kovo sent this request: the page sends its own with `fetch`, which adds this header. */
const isReplay = (headers: IncomingHttpHeaders) => headers['sec-fetch-mode'] === undefined

test('a page that answers with status 999 is skipped, and another page proves the same session', async t => {
  const signedIn = async (pages: readonly string[]) => {
    const lab = await issuedHeaderLab(t, {
      ...{ issue, pages },
      answer: (headers, path) =>
        path === '/api/odd' && isReplay(headers)
          ? { status: 999 }
          : anyOrg(() => ({}))(headers, path),
    })
    await lab.signIn()
    return { lab, session: [lab.header(), lab.companions()] }
  }
  const { lab, session } = await signedIn(['/api/odd', '/api/me'])
  assert.ok(lab.requests.some(({ path, headers }) => path === '/api/odd' && isReplay(headers)))
  assert.deepEqual(session, (await signedIn(['/api/me'])).session)
  assert.deepEqual(session, [{ 'x-session': token(2) }, { 'x-org-id': ORG }])
})

test('with one page alone, status 999 to any one replay of it, or to all, proves no session', async t => {
  const issued = (n: number) => ({
    ...{ 'access-token': `at-3Kd8Wq5Zt7Yb${n}`, client: `cl-6Vx1Mn4Rf9Gh${n}` },
    ...{ uid: ADA, 'x-org-id': ORG },
  })
  const labWhere = async (isOdd: (replay: number) => boolean) => {
    let replays = 0
    const lab = await issuedHeaderLab(t, {
      issue: issued,
      answer: headers => {
        if (isReplay(headers) && isOdd((replays += 1))) return { status: 999 }
        const sent = Object.entries(issued(Number(String(headers.client).at(-1))))
        return sent.every(([name, value]) => headers[name] === value) ? { status: 200 } : SIGNED_OUT
      },
    })
    return { lab, replays: () => replays }
  }
  const whole = await labWhere(() => false)
  await whole.lab.signIn()
  const { 'x-org-id': org, ...credential } = issued(2)
  assert.deepEqual(whole.lab.header(), credential)
  assert.deepEqual(whole.lab.companions(), { 'x-org-id': org })
  const all = whole.replays()
  // The first sign-in: all four headers, then each left out. The second: the same, then each half of the token made up and
  // out of date, the identifier made up, all four again, and the token missing.
  assert.equal(all, 1 + 4 + (1 + 4 + 2 + 2 + 1 + 1 + 1))
  const places = Array.from({ length: all }, (_, at) => (replay: number) => replay === at + 1)
  for (const [at, isOdd] of [...places, () => true].entries()) {
    const { lab } = await labWhere(isOdd)
    await assert.rejects(lab.signIn(), unproven('replay_failed'), `replay ${at + 1} of ${all}`)
    assert.equal(lab.persona().session, null)
  }
})
