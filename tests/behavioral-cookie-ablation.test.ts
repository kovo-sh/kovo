/**
 * Behavioral identity-cookie detection (`IdentityCarrierSet`): the broker's shared-session persona
 * quarantine decides which cookies carry identity from their values across personas, never from
 * cookie names. Shared auxiliary cookies must never quarantine; a shared session cookie must
 * quarantine whatever it is called.
 */

import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  classifyIdentityCookies,
  cookieValueStrength,
  forgetPersonaCookieJars,
  isBehavioralIdentityCookie,
  notePersonaCookieJar,
} from '../src/server/boundary/identity/cookie-ablation.ts'
import type { PersonaCookieLedger } from '../src/server/boundary/identity/cookie-ablation.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { brokerPersonaScopeMismatches } from './helpers/broker-run-state.ts'

const origin = requireCanonicalOrigin('https://app.cookie-ablation.example')
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

const tokenA = 'a3f9c2e17b4d8f60e5a1c9d3b7f2e8a4c6d0b9e3f7a1c5d8e2b6f0a4c8d3e7b1'
const tokenB = '7e2b9d4f1a6c3e8b0d5f2a7c4e9b1d6f3a8c5e0b2d7f4a9c6e1b3d8f5a0c7e2b'
const tokenC = 'c1e5a9d3f7b2e6a0d4c8f3b7e1a5d9c2f6b0e4a8d3c7f1b5e9a2d6c0f4b8e3a7'
const jwtFor = (sub: string) => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub })).toString('base64url')}.c2lnbmF0dXJlLXZhbHVlLWZvci10ZXN0`

function cookiePersona(handle: string, cookie: string): ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: cookie,
    canaryMarkers: [],
  }
}

function makeGrant(personas: ReadonlyArray<ResolvedPersona>): Grant {
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 50,
    personas: new Map(personas.map(entry => [entry.handle, entry])),
    canRead: (value: string) => value === origin,
    audit: () => {},
  }
}

/** `persona` presents `pairs` on {@link origin}. */
const note = (ledger: PersonaCookieLedger, persona: string, pairs: ReadonlyArray<readonly [string, string]>) =>
  notePersonaCookieJar(ledger, { origin, persona, cookies: new Map(pairs) })

async function runPersonas(cookies: Readonly<Record<string, string>>, refusal = /Persona scope mismatch/) {
  const transport = async (): Promise<RawHttpResponse> => ({
    status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}', bodyBytes: 11,
  })
  const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
  const grant = makeGrant(Object.entries(cookies).map(([handle, cookie]) => cookiePersona(handle, cookie)))
  const signal = AbortSignal.timeout(30_000)
  const outcomes: Record<string, 'ok' | 'quarantined'> = {}
  for (const handle of Object.keys(cookies)) {
    try {
      await broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: '/api/v1/me', persona: handle }, grant, signal)
      outcomes[handle] = 'ok'
    } catch (err) {
      assert.match(String(err), refusal)
      outcomes[handle] = 'quarantined'
    }
  }
  const mismatches = brokerPersonaScopeMismatches(broker).map(m => ({ expected: m.expected, observed: m.observed, source: m.source }))
  return { outcomes, mismatches }
}

describe('value-shape strength is name-agnostic', () => {
  test('URLs, paths, booleans and short flags are trivial; high-entropy and JWT values are identity-shaped', () => {
    for (const value of [`${encodeURIComponent(origin)}%2Fdashboard`, '/dashboard?next=1', 'true', 'FALSE', 'google', '1', 'en-US', 'dark']) {
      assert.equal(cookieValueStrength(value), 0, value)
    }
    assert.equal(cookieValueStrength('session_b'), 1, 'non-trivial low-entropy handle is weak')
    assert.equal(cookieValueStrength(tokenA), 2)
    assert.equal(cookieValueStrength(jwtFor('u1')), 3)
    assert.equal(isBehavioralIdentityCookie(tokenA), true)
    assert.equal(isBehavioralIdentityCookie('google'), false)
  })
})

describe('shared auxiliary cookies never quarantine', () => {
  const sharedAux = [
    `next-auth.callback-url=${encodeURIComponent(origin)}%2Fdashboard`,
    'auth_provider_sid=google',
    'clerk_session_hint=1',
    'x_shared=abc',
    `x_shared_opaque=${tokenC}`,
  ].join('; ')

  test('classifier: shared aux cookies are non-carriers next to distinct JWT session cookies', () => {
    const set = classifyIdentityCookies({
      org_a_owner: `${sharedAux}; __session=${jwtFor('user-a')}`,
      org_b_owner: `${sharedAux}; __session=${jwtFor('user-b')}`,
    })
    assert.deepEqual([...set.carriers], ['__session'])
    assert.deepEqual(Object.fromEntries(set.auxiliary), {
      'next-auth.callback-url': 'trivial_value',
      'auth_provider_sid': 'trivial_value',
      'clerk_session_hint': 'trivial_value',
      'x_shared': 'trivial_value',
      'x_shared_opaque': 'uniform_with_distinct_witness',
    })
  })

  test('broker: personas sharing aux cookies with distinct high-entropy sessions are both served', async () => {
    const { outcomes, mismatches } = await runPersonas({
      org_a_owner: `${sharedAux}; c_9f2a=${tokenA}`,
      org_b_owner: `${sharedAux}; c_9f2a=${tokenB}`,
    })
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'ok' })
    assert.deepEqual(mismatches, [])
  })
})

describe('shared session cookies quarantine fail-closed, whatever their name', () => {
  for (const name of ['c_9f2a', 'zz', 'next-auth.callback-url', 'locale']) {
    test(`two personas presenting the same high-entropy "${name}" value are quarantined`, async () => {
      const shared = `theme=dark; ${name}=${tokenA}`
      const { outcomes, mismatches } = await runPersonas({ org_a_owner: shared, org_b_owner: shared })
      assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'quarantined' })
      assert.deepEqual(mismatches, [{ expected: 'org_b_owner', observed: 'org_a_owner', source: `vault_session:${name}` }])
    })
  }

  test('a session cookie that varies across other personas stays a carrier even beside a distinct witness', async () => {
    const { outcomes, mismatches } = await runPersonas({
      org_a_owner: `c_9f2a=${tokenA}; x_tok=${jwtFor('csrf-a')}`,
      org_b_owner: `c_9f2a=${tokenB}; x_tok=${jwtFor('csrf-b')}`,
      org_c_owner: `c_9f2a=${tokenA}; x_tok=${jwtFor('csrf-c')}`,
    })
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'ok', org_c_owner: 'quarantined' })
    assert.deepEqual(mismatches, [{ expected: 'org_c_owner', observed: 'org_a_owner', source: 'vault_session:c_9f2a' }])
  })

  test('a shared JWT is only demoted by a distinct witness at least as strong (opaque witness is not enough)', () => {
    const set = classifyIdentityCookies({
      a: `c_jwt=${jwtFor('same-user')}; c_tok=${tokenA}`,
      b: `c_jwt=${jwtFor('same-user')}; c_tok=${tokenB}`,
    })
    assert.equal(set.carriers.has('c_jwt'), true)
  })

  test('weak shared handles with no distinct witness still quarantine', () => {
    const ledger: PersonaCookieLedger = new Map()
    assert.deepEqual(note(ledger, 'a', [['k', 'session_b']]), { kind: 'distinct' })
    assert.deepEqual(note(ledger, 'b', [['k', 'session_b']]), { kind: 'shared', shares: [{ observed: 'a', cookie: 'k' }] })
  })
})

describe('a jar past the fingerprint ceiling', () => {
  const filler = (persona: string, count: number) =>
    Array.from({ length: count }, (_, i) => `pref_${i}=${persona}-preference-value-${i}`)

  test('a shared session past the ceiling is refused as unproven, not served as distinct', async () => {
    const { outcomes } = await runPersonas({
      org_a_owner: [...filler('a', 200), `sid=${tokenA}`].join('; '),
      org_b_owner: 'theme=dark',
    }, /Persona session unproven: 21 cookies/)
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'quarantined' })
  })

  test('a share among the compared cookies is still named, and a lone clipped persona is served', () => {
    const ledger: PersonaCookieLedger = new Map()
    const jar = (persona: string): [string, string][] => [
      ['sid', jwtFor('same-user')],
      ...filler(persona, 200).map(p => p.split('=') as [string, string]),
    ]
    assert.deepEqual(note(ledger, 'a', jar('a')), { kind: 'distinct' })
    assert.deepEqual(note(ledger, 'b', jar('b')), { kind: 'shared', shares: [{ observed: 'a', cookie: 'sid' }] })
  })

  test('clean twin: personas with as many cookies as a browser keeps, and their own sessions, are all served', async () => {
    const { outcomes, mismatches } = await runPersonas({
      org_a_owner: [...filler('a', 179), `sid=${tokenA}`].join('; '),
      org_b_owner: [...filler('b', 179), `sid=${tokenB}`].join('; '),
    })
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'ok' })
    assert.deepEqual(mismatches, [])
  })

  test('a shared session behind 64 other cookies is found', async () => {
    const { outcomes } = await runPersonas({
      org_a_owner: [...filler('a', 100), `sid=${jwtFor('same-user')}`].join('; '),
      org_b_owner: [...filler('b', 100), `sid=${jwtFor('same-user')}`].join('; '),
    })
    assert.deepEqual(outcomes, { org_a_owner: 'ok', org_b_owner: 'quarantined' })
  })
})

describe('ledger hygiene', () => {
  test('raw cookie values are never retained and eviction forgets the persona', () => {
    const ledger: PersonaCookieLedger = new Map()
    note(ledger, 'a', [['c_9f2a', tokenA]])
    const dump = JSON.stringify([...ledger].map(([o, jars]) => [o, [...jars].map(([p, j]) => [p, [...j.cookies]])]))
    assert.equal(dump.includes(tokenA), false)
    assert.deepEqual(note(ledger, 'b', [['c_9f2a', tokenA]]), { kind: 'shared', shares: [{ observed: 'a', cookie: 'c_9f2a' }] })
    forgetPersonaCookieJars(ledger, 'a')
    assert.equal(ledger.size, 0)
    assert.deepEqual(note(ledger, 'b', [['c_9f2a', tokenA]]), { kind: 'distinct' }, 're-minted owner')
  })
})
