/** Which sign-in-issued headers become a persona's session, part 2: every page body, and sessions split over headers. */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import { test } from 'node:test'
import { ADA, BEA, issuedHeaderLab } from './helpers/issued-header-lab.ts'
import {
  callerOf,
  issue,
  ORG,
  OWNERS,
  SIGNED_OUT,
  token,
} from './helpers/issued-session-header-proof-fixtures.ts'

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
