/**
 * Which sign-in-issued headers become a persona's session (real loopback app, real manager and broker). A credential
 * changes between two sign-ins of one account and is refused when it is missing or made up; a tenant selector repeats
 * and is only reported as a companion, redacted like every other issued value. No answer body is read, so its shape never matters. Gate names (`G1-FP1`, ...)
 * are the rows of the blueprint's test matrix.
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import { test } from 'node:test'
import { isAuthRefusal } from '../src/server/boundary/auth/issued-session-header-proof.ts'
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
import {
  anyOrg,
  callerOf,
  issue,
  ORG,
  OWNERS,
  PEER_ORG,
  SIGNED_OUT,
  token,
  unproven,
} from './helpers/issued-session-header-proof-fixtures.ts'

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
    const peerTokens = new Set<string>()
    const lab = await issuedHeaderLab(t, {
      issue: (n, email) => {
        const issued = issue(n, email)
        if (email === BEA) peerTokens.add(issued['x-session']!)
        return issued
      },
      ...{ answer: anyOrg(describe), pages: ['/api/workspace'] },
    })
    await lab.signIn('bea')
    const peerFile = lab.sessionFile('bea')
    await lab.signIn()
    assert.deepEqual(lab.header(), { 'x-session': token(2) }, name)
    assert.deepEqual(lab.companions(), { 'x-org-id': ORG }, name)
    assert.deepEqual(personaVaultHeaderNames(lab.persona(), lab.origin), ['x-session'])
    assert.ok(lab.needles().includes(ORG), 'a static key would look the same: it is redacted')
    assert.equal(lab.sessionFile('bea'), peerFile, 'another persona is never written')
    // Exact issued values, not a name match: a same-shape forgery of ada's token may spell `bea` by chance.
    const ownStart = lab.requests.findIndex(r => r.headers['x-session'] === token(1))
    assert.ok(peerTokens.size > 0 && ownStart >= 0, name)
    const own = lab.requests.slice(ownStart)
    assert.ok(!own.some(r => peerTokens.has(String(r.headers['x-session']))), 'nor replayed')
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
