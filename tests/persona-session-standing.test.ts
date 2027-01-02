/**
 * What the account's check page may vouch for: only the one credential the refused request rode. A session of several
 * credentials (a cookie beside a bearer token, a cookie per origin) is renewed when one of them is over, even while
 * another still opens the page; a session of one credential is not renewed for an address that turns everybody away.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { UNATTRIBUTED_GENERATION } from '../src/server/boundary/auth/persona-auth-types.ts'
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { CustodyExchange } from '../src/server/boundary/transport/persona-auth-custody-types.ts'
import type { CustodyHost } from '../src/server/boundary/transport/persona-custody-host.ts'
import { PersonaSessionStanding } from '../src/server/boundary/transport/persona-session-standing.ts'
import { PersonaSessionWindows } from '../src/server/boundary/transport/persona-session-window.ts'
import { LAB_ORIGIN, labPersona, personaBrokerLab } from './helpers/persona-broker-lab.ts'

const API_ORIGIN = 'https://api.persona-lab.example'

/** A browser sign-in: a cookie for the pages and an opaque bearer token (no readable end) for the API. */
function signedIn(token: string): NonNullable<ResolvedPersona['session']> {
  return {
    ...{ headerType: 'bearer', value: token, adapterUsed: 'browser_session' },
    bundle: {
      cookies: [{ name: 'sid', value: 'g1', domain: 'app.persona-lab.example', path: '/' }],
      attachments: [{ origin: LAB_ORIGIN, headers: { Authorization: `Bearer ${token}` } }],
    },
  }
}

test('a dead bearer token is renewed although the cookie beside it still opens the check page', async t => {
  const alice: ResolvedPersona = {
    ...labPersona('alice', 'cookie', 'unused'),
    ...{ authKind: 'login', verifyPath: '/account', session: signedIn('opaque-1') },
  }
  const live = new Set(['Bearer opaque-1'])
  let renewals = 0
  const lab = personaBrokerLab(t, {
    personas: [alice],
    route: ({ pathname, cookie, authorization }) => {
      const served = pathname === '/account' ? cookie.includes('sid=g1') : live.has(authorization)
      return { status: served ? 200 : 401 }
    },
    reauth: async () => {
      const token = `opaque-${(renewals += 1) + 1}`
      live.add(`Bearer ${token}`)
      alice.session = signedIn(token)
      return { kind: 'refreshed' }
    },
  })
  assert.equal((await lab.send('alice', 'GET', '/api/notes')).status, 200)
  live.clear()
  assert.equal((await lab.send('alice', 'GET', '/api/notes')).status, 200, 'renewed and retried')
  assert.equal(renewals, 1)
  assert.equal(lab.count('broker.persona_auth.refusal_of_address'), 0)
})

interface Refused {
  readonly origin?: string
  readonly cookies?: Record<string, string>
}

/** A request of `persona` the app refused with `401`. */
function refusedExchange(
  persona: Partial<ResolvedPersona>,
  { origin = LAB_ORIGIN, cookies = {} }: Refused = {},
): CustodyExchange {
  return {
    ...{ runKey: 'r1', personaKey: 'r1\0alice', handle: 'alice', origin, method: 'GET' },
    ...{ pathAndQuery: '/api/notes', template: `${origin}\0/api/notes\0GET`, mutating: false },
    ...{ status: 401, startedAt: 1_000, servedGeneration: UNATTRIBUTED_GENERATION },
    persona: {
      ...labPersona('alice', 'cookie', 'sid=g1'),
      ...{ originAllowlist: [LAB_ORIGIN, API_ORIGIN], verifyPath: '/account' },
      ...persona,
    },
    wireCookies: { sent: new Map(Object.entries(cookies)), jarAdopts: true },
    ...{ callerAuthHeaders: [], withheldAuthHeaders: [], declared: false },
  }
}

const HOST: CustodyHost = {
  probe: async () => 'alive',
  probeAnonymous: async () => null,
  registerSecret: () => {},
  event: () => {},
  reauthSignal: () => AbortSignal.timeout(1_000),
  callerAborted: () => false,
  now: () => 1_000,
}

/** Whether a check page that serves the account vouches for a refused request of `persona`. */
const vouches = (persona: Partial<ResolvedPersona>, refused?: Refused): Promise<boolean> =>
  new PersonaSessionStanding(
    { probe: async () => 'alive' },
    new PersonaSessionWindows(
      () => 0,
      () => false,
    ),
  ).lives(refusedExchange(persona, refused), 1, HOST)

test('the check page vouches for a request that rode the one credential it was asked with', async () => {
  const cookies = { sid: 'g1', theme: 'dark' }
  assert.equal(await vouches({}, { cookies }), true, 'a cookie session')
  assert.equal(await vouches({ authKind: 'bearer', secret: 'opaque-1' }), true, 'a token alone')
  const routed = { routingHeaders: custodyHeaderMap({ 'X-Tenant-Id': 'default' }) }
  assert.equal(await vouches(routed, { cookies }), true, 'a routing header is no credential')
})

test('the check page does not vouch for another credential, nor for another origin', async () => {
  const cookies = { sid: 'g1' }
  assert.equal(await vouches({}, { cookies, origin: API_ORIGIN }), false, 'a cookie per origin')
  const bundled = { authKind: 'login' as const, session: signedIn('opaque-1') }
  assert.equal(await vouches(bundled, { cookies }), false, 'a cookie and a token')
  const bearer = { authKind: 'bearer' as const, secret: 'opaque-1' }
  assert.equal(await vouches(bearer, { cookies }), false, 'a token beside a cookie of the jar')
  const keyed = { extraHeaders: custodyHeaderMap({ 'X-Api-Key': 'k1' }) }
  assert.equal(await vouches(keyed, { cookies }), false, 'a cookie and an API key')
})

test('nothing is remembered: every refusal of one address asks the page again, whatever it answered before', async () => {
  const answers = ['alive', 'alive', 'dead', 'alive'] as const
  let asked = 0
  const windows = new PersonaSessionWindows(
    () => 0,
    () => false,
  )
  const probe = async () => answers[asked++] ?? assert.fail('asked too often')
  const standing = new PersonaSessionStanding({ probe }, windows)
  const refused = refusedExchange({}, { cookies: { sid: 'g1' } })
  const ask = () => standing.lives(refused, 1, HOST)
  assert.deepEqual([await ask(), await ask(), await ask()], [true, true, false])
  assert.equal(await ask(), false, 'a session found over stays over until it is renewed')
  assert.equal(asked, 4)
})
