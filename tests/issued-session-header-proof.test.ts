/**
 * Which sign-in-issued headers become a persona's session (real loopback app, real manager and broker). A credential
 * changes between two sign-ins of one account and is refused when it is missing or made up; a tenant selector repeats
 * and is only reported as a companion, redacted like every other issued value. No answer body is read, so its shape never matters. Gate names (`G1-FP1`, ...)
 * are the rows of the blueprint's test matrix.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { test } from 'node:test'
import { isAuthRefusal } from '../src/server/boundary/auth/issued-session-header-proof.ts'
import { PersonaAuthError, PersonaSessionPool } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaRateLimitedError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { toBrokerRequest } from '../src/server/engine/live-egress.ts'
import { personaVaultHeaderNames } from '../src/server/engine/exchange-custody-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  ADA,
  BEA,
  issuedHeaderLab,
  type IssuedHeaderApp,
  type LabAnswer,
} from './helpers/issued-header-lab.ts'

const ORG = 'org-7f3a'
const PEER_ORG = 'org-9c1e'
const JUNK = [{ name: 'locale', value: 'en' }]
const SIGNED_OUT: LabAnswer = { status: 401 }

const nameOf = (email: string) => email.split('@')[0]!
const token = (n: number, email = ADA) => `tk-${nameOf(email)}-5Hq2Lm7Zx${n}`
/** The account a token signs in, whichever sign-in minted it. */
const callerOf = (headers: IncomingHttpHeaders, name = 'x-session'): string | undefined =>
  [ADA, BEA].find(email =>
    new RegExp(`^tk-${nameOf(email)}-5Hq2Lm7Zx\\d+$`).test(String(headers[name])),
  )
const OWNERS: Record<string, string> = { [ORG]: ADA, [PEER_ORG]: BEA }
const issue: IssuedHeaderApp['issue'] = (n, email) => ({
  'x-session': token(n, email),
  'x-org-id': email === ADA ? ORG : PEER_ORG,
})

/** Any signed-in account reads any org (the flaw), and both headers are insisted on with a `401`. */
const anyOrg =
  (describe: (org: string, owner: string) => unknown): IssuedHeaderApp['answer'] =>
  headers => {
    const org = String(headers['x-org-id'])
    const owner = OWNERS[org]
    return callerOf(headers) && owner ? { status: 200, body: describe(org, owner) } : SIGNED_OUT
  }

const unproven = (reason: string) => (err: unknown) =>
  err instanceof PersonaAuthError &&
  err.code === 'AUTH_FAILED' &&
  err.message.includes('no replayed GET proved') &&
  err.message.includes(`(${reason})`)

const ORG_PAGES: Record<string, (org: string, owner: string) => unknown> = {
  'flat tenant': (_org, ownerEmail) => ({ workspace: { name: 'Acme', plan: 'pro', ownerEmail } }),
  'side branch': (_org, email) => ({ workspace: { name: 'Acme' }, owner: { email } }),
  'matching scalar': (_org, email) => ({ plan: 'free', owner: { email } }),
  'members list': (_org, owner) => ({ members: [{ email: owner }] }),
  'plain member emails': (_org, owner) => ({ data: { members: [owner] } }),
  'owner beside the org id': (org, owner) => ({ org: { id: org }, owner: { email: owner } }),
  'org id as a key': (org, owner) => ({ owner, plans: { [org]: 'free' } }),
}

test('G1-FP1/FP2 a selector is a companion of the session token on every shape of a tenant page', async t => {
  for (const [name, describe] of Object.entries(ORG_PAGES)) {
    const lab = await issuedHeaderLab(t, {
      ...{ issue, answer: anyOrg(describe), pages: ['/api/workspace'] },
    })
    await lab.signIn('bea')
    const peerFile = lab.sessionFile('bea')
    await lab.signIn()
    assert.deepEqual(lab.header(), { 'x-session': token(2) }, name)
    assert.deepEqual(lab.companions(), { 'x-org-id': ORG }, name)
    assert.deepEqual(personaVaultHeaderNames(lab.persona(), lab.origin), ['x-session'])
    assert.ok(lab.needles().includes(ORG), 'a static key would look the same: it is redacted')
    assert.equal(lab.sessionFile('bea'), peerFile, 'another persona is never written')
    const peerToken = new RegExp(nameOf(BEA))
    const own = lab.requests.slice(lab.requests.findIndex(r => r.headers['x-session'] === token(1)))
    assert.ok(!own.some(r => peerToken.test(String(r.headers['x-session']))), 'nor replayed')
  }
})

test('G1-FP3 a selector that opens a page on its own is no session; a real cookie or bearer beside it stands', async t => {
  const cookie = 'sid=Sx7Lm2Rz9Wb4YcQv'
  const orgOnly = (headers: IncomingHttpHeaders): LabAnswer =>
    OWNERS[String(headers['x-org-id'])] ? { status: 200 } : SIGNED_OUT
  const app: IssuedHeaderApp = { issue: () => ({ 'x-org-id': ORG }), answer: orgOnly }
  const bare = await issuedHeaderLab(t, app)
  await assert.rejects(bare.signIn(), unproven('repeated_value'))
  assert.equal(bare.signIns(), 2)
  assert.equal(bare.persona().session, null)

  const beside = await issuedHeaderLab(t, {
    ...app,
    answer: (headers, path) =>
      path !== '/api/me' || headers.cookie === cookie ? orgOnly(headers) : SIGNED_OUT,
    pages: ['/api/workspace', '/api/me'],
    cookies: [{ name: 'sid', value: 'Sx7Lm2Rz9Wb4YcQv' }],
  })
  await beside.signIn()
  assert.deepEqual(beside.header(), { Cookie: cookie })
  assert.deepEqual(beside.companions(), {}, 'only a proven header session records companions')
  assert.ok(beside.needles().includes(ORG))
  assert.equal(beside.signIns(), 2)

  const bearer = `Bearer ${token(1)}`
  const withBearer = await issuedHeaderLab(t, {
    issue: () => ({ authorization: bearer, 'x-org-id': ORG }),
    answer: (headers, path) =>
      path !== '/api/me' || headers.authorization === bearer ? orgOnly(headers) : SIGNED_OUT,
    pages: ['/api/workspace', '/api/me'],
  })
  await withBearer.signIn()
  assert.deepEqual(withBearer.header(), { Authorization: bearer })
})

test('G1-FP4 a page authenticated by its own URL never proves the selector beside it', async t => {
  const lab = await issuedHeaderLab(t, {
    issue: () => ({ 'x-org-id': ORG }),
    answer: (headers, path) =>
      path.includes('sid=tk-1') && headers['x-org-id'] === ORG ? { status: 200 } : SIGNED_OUT,
    pages: ['/api/workspace?sid=tk-1'],
  })
  await assert.rejects(lab.signIn(), unproven('repeated_value'))
})

test('G1-FP5 an org picked anew on every sign-in is not bound to the token beside it', async t => {
  const mixes: LabAnswer[] = [{ status: 200 }, { status: 403 }, { status: 400 }]
  for (const mix of mixes) {
    const lab = await issuedHeaderLab(t, {
      issue: n => ({ 'x-session': token(n), 'x-org-id': `org-000${n}` }),
      answer: headers => {
        const org = String(headers['x-org-id'])
        const n = String(headers['x-session']).at(-1)
        if (!callerOf(headers) || !org.startsWith('org-000')) return SIGNED_OUT
        return org.endsWith(n!) ? { status: 200 } : mix
      },
    })
    await assert.rejects(lab.signIn(), unproven('independent_parts'))
  }
  // Nor to a static `Authorization`: a key that opens every org picked is not one account's session.
  const authorization = 'Token Zk4vQ9sLw2Xn7Rb1'
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ authorization, 'x-org-id': `org-000${n}` }),
    answer: headers =>
      headers.authorization === authorization && /^org-000\d$/.test(String(headers['x-org-id']))
        ? { status: 200 }
        : SIGNED_OUT,
  })
  await assert.rejects(lab.signIn(), unproven('independent_parts'))
  assert.equal(lab.persona().session, null)
})

test('G1-FP6 a fresh value the app never checks is no credential, also when it checks the format', async t => {
  const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
  for (const accepts of [(v: string) => v !== '', (v: string) => uuid.test(v)]) {
    const lab = await issuedHeaderLab(t, {
      issue: n => ({ 'x-client-nonce': `0f1e2d3c-4b5a-4678-9abc-def01234567${n}` }),
      answer: headers =>
        accepts(String(headers['x-client-nonce'] ?? '')) ? { status: 200 } : SIGNED_OUT,
    })
    await assert.rejects(lab.signIn(), unproven('not_verified'))
  }
})

test('G1-FP7 a fresh header whose absence is a 403 is no session token', async t => {
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ 'x-session': token(n), 'x-page-key': `pk-000${n}` }),
    answer: headers =>
      callerOf(headers) ? { status: headers['x-page-key'] ? 200 : 403 } : SIGNED_OUT,
  })
  await lab.signIn()
  assert.deepEqual(lab.header(), { 'x-session': token(2) })
  assert.deepEqual(lab.companions(), {}, 'a value minted on every sign-in is no selector')
  for (const issued of ['pk-0001', 'pk-0002']) assert.ok(lab.needles().includes(issued), issued)
  assert.equal(isAuthRefusal(403, {}, lab.origin), false)
})

test('G1-FP8 a caller value for a companion reaches the app; a missing one is filled in, on the own origin only', async t => {
  const away: IncomingHttpHeaders[] = []
  const { origin: elsewhere } = await listenDisposable(t, (req, res) => {
    away.push(req.headers)
    res.end('elsewhere')
  })
  const lab = await issuedHeaderLab(t, {
    issue: (n, email) => ({ ...issue(n, email), 'x-user-email': email }),
    // `x-user-email` is required and believed as it is: an unverified identity selector.
    answer: (headers, path) => {
      if (!callerOf(headers) || !headers['x-org-id'] || !headers['x-user-email']) return SIGNED_OUT
      if (path === '/api/away') return { status: 302, headers: { location: `${elsewhere}/` } }
      return path === '/api/hop'
        ? { status: 302, headers: { location: '/api/me' } }
        : { status: 200 }
    },
  })
  await lab.signIn()
  assert.deepEqual(lab.companions(), { 'x-org-id': ORG, 'x-user-email': ADA })
  assert.deepEqual(personaVaultHeaderNames(lab.persona(), lab.origin), ['x-session'])

  const probe = { 'X-Org-Id': PEER_ORG, 'x-user-email': BEA }
  const { brokerReq } = toBrokerRequest(
    { run: { id: 'r' }, grant: { personas: lab.personas() }, secrets: [] } as never,
    {
      ...{ origin: lab.origin, method: 'GET', path: '/api/me', principalId: 'ada' },
      headers: probe,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    () => {},
  )
  assert.deepEqual(brokerReq.headers, probe)
  const { got } = await lab.send('/api/me', probe)
  assert.deepEqual([got['x-org-id'], got['x-user-email']], [PEER_ORG, BEA])
  assert.equal(got['x-session'], token(2))

  await lab.send('/api/hop', {}, true)
  const hop = lab.requests.at(-1)!
  assert.deepEqual([hop.path, hop.headers['x-org-id']], ['/api/me', ORG])
  await lab.send('/api/away', {}, true)
  assert.equal(away.length, 1, 'the redirect was followed')
  assert.deepEqual([away[0]!['x-org-id'], away[0]!['x-session']], [undefined, undefined])
  // Last: the app refuses it, and the broker then takes the persona's session for dead.
  const { got: one, result } = await lab.send('/api/me', { 'x-org-id': '' })
  assert.deepEqual([one['x-org-id'], one['x-user-email']], ['', ADA], 'an empty value is a value')
  assert.deepEqual(result.wireCredentialProvenance?.vaultHeaderNames, ['x-session'])
})

test('G2-R1/R2/R3 the token is proven whatever the page answers with', async t => {
  let answered = 0
  const bodies: Record<string, (email: string, headers: IncomingHttpHeaders) => unknown> = {
    'user and role': email => ({ user: { email }, role: email === ADA ? 'owner' : 'member' }),
    'user, expiry and request id': email => ({
      ...{ user: { email }, expires: Date.now(), requestId: `r-${(answered += 1)}` },
    }),
    'the token itself': (email, h) => ({ token: h['x-session'], user: { email } }),
    'id and name': () => ({ id: 4, name: 'Ada' }),
    'an HTML profile': () => '<html><h1>Ada</h1></html>',
    'members of every org': email => ({ orgs: [{ members: [{ email }, { email: BEA }] }] }),
    'a manager beside the user': email => ({ email, manager: BEA }),
  }
  for (const [name, body] of Object.entries(bodies))
    for (const refusal of [SIGNED_OUT, { status: 302, headers: { location: '/login' } }]) {
      const lab = await issuedHeaderLab(t, {
        issue,
        answer: headers => {
          const caller = callerOf(headers)
          if (!caller) return refusal
          // A made-up selector is a 404 here: only credentials are ever forged.
          return OWNERS[String(headers['x-org-id'])]
            ? { status: 200, body: body(caller, headers) }
            : { status: 404 }
        },
      })
      await lab.signIn()
      assert.deepEqual(lab.header(), { 'x-session': token(2) }, name)
      assert.deepEqual(lab.companions(), { 'x-org-id': ORG }, name)
    }
})

test('G2-R4 a session in several headers is kept whole, with or without the account identifier', async t => {
  const parts = (n: number) => ({
    'access-token': `at-3Kd8Wq5Zt7Yb${n}`,
    client: `cl-6Vx1Mn4Rf9Gh${n}`,
  })
  const beside: Record<string, Record<string, string>> = {
    ...{ none: {}, email: { uid: ADA }, numeric: { uid: '4' }, org: { 'x-org-id': ORG } },
  }
  for (const [name, extra] of Object.entries(beside))
    for (const singleSession of [false, true]) {
      let latest = 0
      const lab = await issuedHeaderLab(t, {
        issue: n => ({ ...parts((latest = n)), ...extra }),
        answer: headers => {
          const n = Number(String(headers.client).at(-1))
          const known = Object.entries({ ...parts(n), ...extra })
          const ok = known.every(([key, value]) => headers[key] === value)
          return ok && (!singleSession || n === latest) ? { status: 200 } : SIGNED_OUT
        },
      })
      await lab.signIn()
      const identifier = name === 'email' ? extra : {}
      assert.deepEqual(lab.header(), { ...parts(2), ...identifier }, name)
      assert.deepEqual(lab.companions(), name === 'email' ? {} : extra, name)
      await lab.signIn()
      assert.equal(lab.signIns(), 3, 'a refresh is one sign-in')
      assert.deepEqual(lab.header(), { ...parts(3), ...identifier }, name)
    }
})

test('G2-R5 a static Authorization value is compared once, then proven in one sign-in', async t => {
  const authorization = 'Token Zk4vQ9sLw2Xn7Rb1'
  const lab = await issuedHeaderLab(t, {
    issue: () => ({ authorization, 'x-org-id': ORG }),
    answer: headers => (headers.authorization === authorization ? { status: 200 } : SIGNED_OUT),
  })
  await lab.signIn()
  assert.deepEqual([lab.header(), lab.signIns()], [{ Authorization: authorization }, 2])
  await lab.signIn()
  assert.deepEqual([lab.header(), lab.signIns()], [{ Authorization: authorization }, 3])
})

test('an org-wide Authorization key beside a minted token is left out, or refused where it cannot be', async t => {
  const authorization = 'ApiKey Zk4vQ9sLw2Xn7Rb1'
  const both = (n: number, email: string) => ({ authorization, 'x-session-token': token(n, email) })
  const signedIn = (headers: IncomingHttpHeaders) =>
    callerOf(headers, 'x-session-token') !== undefined
  // The key opens the page too, or the app never looks at it: the token alone is the session.
  for (const keyOpens of [true, false]) {
    const lab = await issuedHeaderLab(t, {
      issue: both,
      answer: headers =>
        signedIn(headers) || (keyOpens && headers.authorization === authorization)
          ? { status: 200 }
          : SIGNED_OUT,
    })
    await lab.signIn()
    assert.deepEqual(lab.header(), { 'x-session-token': token(2) })
    assert.deepEqual(lab.companions(), {})
    for (const issued of [authorization, 'Zk4vQ9sLw2Xn7Rb1', token(1)])
      assert.ok(lab.needles().includes(issued), issued)
  }
  // Both are insisted on and an earlier token works beside the key: they are not one session.
  const insists = await issuedHeaderLab(t, {
    issue: both,
    answer: headers =>
      signedIn(headers) && headers.authorization === authorization ? { status: 200 } : SIGNED_OUT,
  })
  await assert.rejects(insists.signIn(), unproven('independent_parts'))
  assert.equal(insists.persona().session, null)
})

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
    ...{ requestId: randomUUID(), projectId, goal: 'Header sign-in', sourceMode: 'public' },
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
  const routed = { ...lab.persona(), routingHeaders: { 'X-Org-Id': PEER_ORG } }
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
      (err: unknown) => err as PersonaAuthError,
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
      return (await lab.signIn()).session ?? null
    },
  })
  const errors: unknown[] = []
  assert.equal(await pool.refresh('ada', undefined, undefined, { force: true }), 'failed')
  await lab.signIn().catch((err: unknown) => errors.push(err))
  assert.ok(errors[0] instanceof PersonaRateLimitedError)
  throttled = false
  now += 6_999
  assert.equal(await pool.refresh('ada', undefined, undefined, { force: true }), 'paced')
  now += 1
  assert.equal(await pool.refresh('ada', undefined, undefined, { force: true }), 'refreshed')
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
