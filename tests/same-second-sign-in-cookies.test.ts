/**
 * Accounts that signed in within the same second hold an equal sign-in time cookie and are still
 * different accounts. A value that only some accounts share is set aside when it is guessable (a time in
 * seconds) and another cookie tells those accounts apart; a shared session token never is, whatever
 * differs beside it.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test, { describe } from 'node:test'
import {
  classifyIdentityCookies,
  cookieValueStrength,
  notePersonaCookieJar,
  readPersonaSessionShare,
} from '../src/server/boundary/identity/cookie-ablation.ts'
import type {
  JarReading,
  PersonaCookieLedger,
} from '../src/server/boundary/identity/cookie-ablation.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'

const origin = requireCanonicalOrigin('https://app.same-second.example')

type Jar = Readonly<Record<string, string>>

const hex = (seed: string, length = 64) =>
  createHash('sha256').update(seed).digest('hex').slice(0, length)
const jwt = (sub: string) =>
  `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub })).toString('base64url')}.${hex(sub, 43)}`

/** Every jar is presented twice, in order, as a scan does; the result lists each refused presentation. */
function refusals(jars: readonly Jar[]): string[] {
  const ledger: PersonaCookieLedger = new Map()
  const refused: string[] = []
  for (const round of [1, 2]) {
    jars.forEach((jar, i) => {
      const reading = notePersonaCookieJar(ledger, {
        origin,
        persona: `p${i}`,
        cookies: new Map(Object.entries(jar)),
      })
      if (reading.kind === 'shared')
        refused.push(
          `round ${round}: p${i} ~ ${reading.shares.map(s => `${s.observed} (${s.cookie})`).join(', ')}`,
        )
      else assert.equal(reading.kind, 'distinct')
    })
  }
  return refused
}

const signedIn = (account: string, second: string): Jar => ({
  seen_at: second,
  sid: jwt(account),
  csrf: hex(`csrf-${account}`),
})

describe('sign-ins within one second stay separate accounts', () => {
  for (const [label, seconds] of [
    ['two of three', ['1767000001', '1767000001', '1767000002']],
    ['the last two of three', ['1767000001', '1767000002', '1767000002']],
    ['all three', ['1767000001', '1767000001', '1767000001']],
    ['two pairs of five', ['1767000001', '1767000002', '1767000001', '1767000002', '1767000003']],
    ['four of five', ['1767000001', '1767000001', '1767000002', '1767000001', '1767000001']],
  ] as const) {
    test(`${label} accounts with an equal sign-in time are all served`, () => {
      assert.deepEqual(refusals(seconds.map((second, i) => signedIn(`user-${i}`, second))), [])
    })
  }

  test('the time is named auxiliary and the session cookie stays the carrier', () => {
    const { carriers, auxiliary } = classifyIdentityCookies({
      a: `seen_at=1767000001; sid=${jwt('a')}`,
      b: `seen_at=1767000001; sid=${jwt('b')}`,
      c: `seen_at=1767000002; sid=${jwt('c')}`,
    })
    assert.deepEqual([...carriers], ['sid'])
    assert.deepEqual([...auxiliary], [['seen_at', 'guessable_with_distinct_witness']])
  })
})

describe('an equal time proves nothing without a cookie that tells the accounts apart', () => {
  const isCarrier = (jars: Readonly<Record<string, string>>) =>
    classifyIdentityCookies(jars).carriers.has('seen_at')

  test('a time alone stays refused', () => {
    const jars = ['1767000001', '1767000001', '1767000002'].map(seen_at => ({ seen_at }))
    assert.deepEqual(refusals(jars), ['round 1: p1 ~ p0 (seen_at)', 'round 2: p1 ~ p0 (seen_at)'])
  })

  test('a witness that two sharers hold alike, one lacks, that is weaker, or that an outsider holds too is none', () => {
    const c = `seen_at=1767000002; sid=${jwt('c')}`
    assert.equal(
      isCarrier({
        a: 'seen_at=1767000001; sid=same-value-x',
        b: 'seen_at=1767000001; sid=same-value-x',
        c,
      }),
      true,
    )
    assert.equal(
      isCarrier({ a: `seen_at=1767000001; sid=${jwt('a')}`, b: 'seen_at=1767000001', c }),
      true,
    )
    assert.equal(
      isCarrier({ a: 'seen_at=1767000001; lang=en', b: 'seen_at=1767000001; lang=de', c }),
      true,
    )
    assert.equal(
      isCarrier({
        a: `seen_at=1767000001; sid=${jwt('a')}`,
        b: `seen_at=1767000001; sid=${jwt('c')}`,
        c,
      }),
      true,
    )
  })

  test('one pair without a witness keeps the cookie a carrier although another pair has one', () => {
    assert.equal(
      isCarrier({
        a: `seen_at=1767000001; sid=${jwt('a')}`,
        b: `seen_at=1767000001; sid=${jwt('b')}`,
        c: 'seen_at=1767000002',
        d: 'seen_at=1767000002',
      }),
      true,
    )
  })
})

test('only a plain whole number below 2^40 can be set aside', () => {
  const setAside = (value: string) =>
    !classifyIdentityCookies({
      a: `k=${value}; sid=${jwt('a')}`,
      b: `k=${value}; sid=${jwt('b')}`,
      c: `k=other-value; sid=${jwt('c')}`,
    }).carriers.has('k')
  for (const value of ['176700000', '1767000001', '%31767000001', String(2 ** 40 - 1)])
    assert.equal(setAside(value), true, value)
  for (const value of [
    String(2 ** 40),
    '1767000001000',
    '0767000001',
    '-1767000001',
    '1234567e1',
    '0x1234567',
    'k3j9x2m4q',
    'session_b',
  ]) {
    assert.equal(setAside(value), false, value)
  }
})

describe('one real session behind different CSRF cookies stays refused', () => {
  test('two accounts, with a session stronger than the CSRF cookie', () => {
    const jars = ['a', 'b'].map(p => ({ sid: jwt('same'), csrf: hex(p) }))
    assert.deepEqual(refusals(jars), ['round 1: p1 ~ p0 (sid)', 'round 2: p1 ~ p0 (sid)'])
  })

  // Every session shape a server might issue, down to short ones that Shannon entropy also measures as weak.
  const sessions: Readonly<Record<string, (seed: string) => string>> = {
    JWT: jwt,
    '32 hex': seed => hex(seed, 32),
    '16 hex': seed => hex(seed, 16),
    '9 hex': seed => `a${hex(seed, 8)}`,
    '10 base-36': seed =>
      BigInt(`0x${hex(seed)}`)
        .toString(36)
        .slice(-10),
    '9 letters': seed => hex(seed, 9).replace(/[0-9]/g, d => 'ghijklmnop'[Number(d)]!),
    '13 digits': seed => `1${(BigInt(`0x${hex(seed)}`) % 10n ** 12n).toString().padStart(12, '0')}`,
  }
  for (const [shape, session] of Object.entries(sessions)) {
    for (const count of [3, 5]) {
      test(`${count} accounts, two on one ${shape} session, beside JWT-strength CSRF cookies`, () => {
        const jars = Array.from({ length: count }, (_, i) => ({
          seen_at: '1767000001',
          sid: session(i < 2 ? 'same' : `own-${i}`),
          csrf: jwt(`csrf-${i}`),
        }))
        // The candidate is the second rider; everybody else already owns a session.
        const ledger: PersonaCookieLedger = new Map()
        for (const i of [0, 2, 3, 4].filter(i => i < count)) {
          assert.equal(
            notePersonaCookieJar(ledger, {
              origin,
              persona: `p${i}`,
              cookies: new Map(Object.entries(jars[i]!)),
            }).kind,
            'distinct',
          )
        }
        assert.deepEqual(
          readPersonaSessionShare(ledger, {
            origin,
            persona: 'p1',
            cookies: new Map(Object.entries(jars[1]!)),
          }),
          { kind: 'shared', shares: [{ observed: 'p0', cookie: 'sid' }] },
        )
      })
    }
  }
})

test('random jars: a strong value that two accounts share and a third does not is never called distinct', () => {
  let state = 0x5eed
  const below = (n: number) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0
    return Math.floor((state / 2 ** 32) * n)
  }
  const makers: ReadonlyArray<(seed: string) => string> = [
    jwt,
    seed => hex(seed, 32),
    seed => hex(seed, 12),
    seed => `17670000${(parseInt(hex(seed, 4), 16) % 90) + 10}`,
    () => 'en-US',
  ]
  let strongShares = 0
  let served = 0
  for (let round = 0; round < 3000; round += 1) {
    const names = Array.from({ length: 1 + below(5) }, (_, i) => `c${i}`)
    // A small pool per name makes equal values common; an account may also lack a cookie.
    const jars = Array.from({ length: 2 + below(5) }, () => new Map<string, string>())
    for (const name of names) {
      const make = makers[below(makers.length)]!
      const pool = 1 + below(12)
      for (const jar of jars)
        if (below(8) > 0) jar.set(name, make(`${round}-${name}-${below(pool)}`))
    }
    // A ledger that already holds every other account, shares among them included.
    const noted = new Map<string, JarReading>()
    jars.slice(1).forEach((cookies, i) => {
      const own: PersonaCookieLedger = new Map()
      notePersonaCookieJar(own, { origin, persona: `p${i + 1}`, cookies })
      for (const [persona, reading] of own.get(origin)!) noted.set(persona, reading)
    })
    const candidate = jars[0]!
    const reading = readPersonaSessionShare(new Map([[origin, noted]]), {
      origin,
      persona: 'p0',
      cookies: candidate,
    })
    const named = new Set(
      reading.kind === 'shared' ? reading.shares.map(share => share.observed) : [],
    )
    jars.slice(1).forEach((other, i) => {
      const equal = [...candidate].filter(
        ([name, value]) => other.get(name) === value && cookieValueStrength(value) > 0,
      )
      const strong = equal.some(
        ([name, value]) =>
          cookieValueStrength(value) >= 2 &&
          jars.some(jar => jar.has(name) && jar.get(name) !== value),
      )
      if (strong) {
        strongShares += 1
        assert.ok(named.has(`p${i + 1}`), `round ${round}: p0 rides the session of p${i + 1}`)
      } else if (equal.length > 0 && !named.has(`p${i + 1}`)) served += 1
    })
  }
  assert.ok(strongShares > 100, `the generator reaches shared strong values (${strongShares})`)
  assert.ok(served > 10, `the generator reaches values that are set aside (${served})`)
})
