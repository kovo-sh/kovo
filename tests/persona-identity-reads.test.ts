/**
 * Which pages tell a persona from every other caller (`persona-identity-reads.ts`), and when the broker asks one whose
 * session a cookie is (`broker-renewal-proof.ts`). No field name counts: only what differs by caller, and never by time.
 * Each refusal is a safe app whose answer would otherwise pass for the persona's own.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type RenewalProofInput,
  settleHopRenewals,
} from '../src/server/boundary/transport/broker-renewal-proof.ts'
import {
  type IdentityReader,
  PersonaIdentityReads,
} from '../src/server/boundary/transport/persona-identity-reads.ts'
import type { UnprovenRenewal } from '../src/server/boundary/transport/renewed-cookie-lineage.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'

const RUN = 'run-identity'
const ORIGIN = 'https://app-a.example'
const host = { event: () => undefined }
/** A string is the exact wire text; `null` is a body the host did not keep whole. */
const answer = (body: unknown, status = 200) => ({
  ...{ status, body: typeof body === 'string' || body === null ? body : JSON.stringify(body) },
})
const as = (handle: string): IdentityReader => ({ kind: 'persona', handle })
const VISITOR: IdentityReader = { kind: 'visitor' }
type Step = readonly [reader: IdentityReader, body: unknown, status?: number]

function record(steps: readonly Step[], path = '/me') {
  const reads = new PersonaIdentityReads()
  const at = { runKey: RUN, origin: ORIGIN, pathAndQuery: path }
  for (const [reader, body, status] of steps) reads.note(at, reader, answer(body, status), host)
  return reads
}
const bobReads = (...args: Parameters<typeof record>) => record(...args).readOf(RUN, ORIGIN, 'bob')

/** One baseline as the broker asks it; `n` counts every answer the app gave. */
function baseline(
  who: { readonly bob: (n: number) => unknown; readonly alice: (n: number) => unknown },
  visitor: (n: number) => readonly [unknown, number?] = () => [{ error: 'unauthorized' }, 401],
): Step[] {
  return [
    [as('alice'), who.alice(1)],
    [as('bob'), who.bob(2)],
    [VISITOR, ...visitor(3)],
    [as('alice'), who.alice(4)],
    [as('bob'), who.bob(5)],
    [VISITOR, ...visitor(6)],
  ]
}
const steady = (bob: unknown, alice: unknown) => ({ bob: () => bob, alice: () => alice })

describe('a page that answers by caller names the persona', () => {
  const rows: readonly (readonly [string, (who: 'bob' | 'alice', n: number) => unknown])[] = [
    [
      'userId beside a tenant and a role',
      w => ({ userId: `u-${w}`, organizationId: `o-${w}`, role: w }),
    ],
    ['an email and nothing else', w => ({ email: `${w}@app-a.example` })],
    [
      'a nested subject beside a request id',
      (w, n) => ({ data: { me: { sub: w } }, requestId: n }),
    ],
    ['64-bit ids one apart', w => `{"id":900719925474099${w === 'bob' ? 3 : 2}}`],
    ['fields that rotate', (w, n) => ({ id: w, csrf: `t-${n}`, seen: n, items: [n] })],
    ['a steady session expiry', w => ({ id: w, expiresAt: '2031-05-06T07:08:09.123Z' })],
    ['keys that need escaping', w => ({ 'a/b': { '~c': w } })],
  ]
  for (const [name, body] of rows)
    it(name, () => {
      const steps = baseline({ bob: n => body('bob', n), alice: n => body('alice', n) })
      const read = bobReads(steps)
      assert.equal(read?.pathAndQuery, '/me')
      assert.equal(read.names(answer(body('bob', 9))), true)
      assert.equal(read.names(answer(body('alice', 9))), false)
      for (const other of [answer({}), answer([]), answer(''), answer(null)])
        assert.equal(read.names(other), false, JSON.stringify(other))
      assert.equal(read.names(answer(body('bob', 9), 401)), false, 'only a 2xx')
    })
  it('a new expiry instant after a renewal does not matter', () => {
    const at = (id: string, day: number) => ({ id, expiresAt: `2031-05-0${day}T07:08:09Z` })
    const read = bobReads(baseline(steady(at('bob', 1), at('alice', 2))))
    assert.equal(read?.names(answer(at('bob', 7))), true)
  })
  it('only on its own origin, and only until the run ends', () => {
    const reads = record(baseline(steady({ id: 7 }, { id: 8 })))
    assert.ok(reads.readOf(RUN, ORIGIN, 'bob'))
    assert.equal(reads.readOf(RUN, 'https://other.example', 'bob'), null)
    reads.disposeRun(RUN)
    assert.equal(reads.readOf(RUN, ORIGIN, 'bob'), null)
  })
})

describe('a page that does not tell callers apart names nobody', () => {
  const refuse = (name: string, steps: readonly Step[], path?: string) =>
    it(name, () => assert.equal(bobReads(steps, path), null))
  const own = steady({ id: 'bob' }, { id: 'alice' })

  const both = (body: (n: number) => unknown) => ({ bob: body, alice: body })
  refuse('nonces only', baseline(both(n => ({ nonce: `x-${n * 7919}` }))))
  refuse(
    'a counter or a clock that only goes up',
    baseline(both(n => ({ now: 1_800_000_000 + n, hits: n }))),
  )
  refuse('something shared that changed once', baseline(both(n => ({ latest: n < 2 ? 5 : 6 }))))
  refuse('the same values for everybody', baseline(both(() => ({ app: 'app-a', build: 412 }))))
  refuse(
    'booleans, null, empty text and zero',
    baseline(
      steady({ a: true, b: null, c: '', d: 0, e: ' ' }, { a: false, b: 1, c: 'x', d: 4, e: 'y' }),
    ),
  )
  refuse('instants', baseline(steady({ since: '2026-01-02' }, { since: '2026-01-03T04:05:06Z' })))
  refuse(
    'a field only one role has',
    baseline(steady({ plan: 'pro', desk: 'b-7' }, { plan: 'pro' })),
  )
  refuse('list items', baseline(steady({ rows: [{ id: 1 }] }, { rows: [{ id: 2 }] })))
  refuse('a repeated key', baseline(steady('{"id":"bob","id":"bob"}', { id: 'alice' })))
  refuse('a repeated key in a peer answer', baseline(steady({ id: 'bob' }, '{"id":"a","id":"b"}')))
  refuse(
    'a body the host did not keep whole',
    baseline({ ...own, bob: n => (n > 2 ? null : { id: 'bob' }) }),
  )
  refuse(
    'a visitor body the host did not keep whole',
    baseline(own, () => [null, 200]),
  )
  for (const status of [429, 500, 503])
    refuse(
      `a visitor turned away with ${status} once`,
      baseline(own, n => [{}, n > 3 ? status : 401]),
    )
  refuse(
    'a visitor given the value',
    baseline(own, n => [{ id: n > 3 ? 'bob' : 'guest' }]),
  )
  refuse(
    'a visitor given the value on a refusal',
    baseline(own, () => [{ id: 'bob' }, 403]),
  )
  refuse('a visitor who came back with its cookie given the value', [
    ...baseline(own),
    [VISITOR, { id: 'bob' }],
  ])
  refuse('one visitor read', baseline(own).slice(0, -1))
  refuse(
    'one read of the persona',
    baseline(own).filter((_, i) => i !== 4),
  )
  refuse(
    'one read of the peer',
    baseline(own).filter((_, i) => i !== 3),
  )
  refuse('a refused read of the persona', [...baseline(own), [as('bob'), { id: 'bob' }, 403]])
  refuse('a third persona given the value once', [...baseline(own), [as('carol'), { id: 'bob' }]])
  refuse('two values for the persona', [...baseline(own), [as('bob'), { id: 'bob-2' }]])
  refuse('a value the path names', baseline(own), '/users/bob')
  refuse('a value the query names', baseline(own), '/me?as=bob')
  refuse('answers that never interleave', [
    [as('alice'), { id: 'alice' }],
    [as('alice'), { id: 'alice' }],
    [VISITOR, {}, 401],
    [VISITOR, {}, 401],
    [as('bob'), { id: 'bob' }],
    [as('bob'), { id: 'bob' }],
  ])

  it('"7" is not 7', () => {
    const read = bobReads(baseline(steady({ id: 7 }, { id: 8 })))
    assert.equal(read?.names(answer({ id: '7' })), false)
    assert.equal(read?.names(answer('{"id":7.0}')), false)
  })
  it('a partial match is no match', () => {
    const read = bobReads(
      baseline(steady({ id: 7, seat: 'b', plan: 'x' }, { id: 8, seat: 'a', plan: 'x' })),
    )
    assert.equal(
      read?.names(answer({ id: 7, seat: 'b', plan: 'free' })),
      true,
      'the plan is shared',
    )
    assert.equal(read?.names(answer({ id: 7, seat: 'z', plan: 'x' })), false)
    assert.equal(read?.names(answer({ id: 7 })), false)
    assert.equal(read?.names(answer('{"id":7,"id":7,"seat":"b"}')), false)
  })
  it('a flag every signed-in caller holds still has to hold', () => {
    const me = (id: string, active: boolean, beta: boolean) => ({ id, active, beta })
    const guest = () => [{ active: false, beta: true }] as const
    const read = bobReads(baseline(steady(me('bob', true, true), me('alice', true, true)), guest))
    assert.equal(read?.names(answer(me('bob', true, false))), true, 'a visitor sees beta too')
    assert.equal(read?.names(answer(me('bob', false, true))), false)
    assert.equal(read?.names(answer({ id: 'bob' })), false)
  })
})

describe('an answer in which a value of the persona changed', () => {
  const bob = { userId: 'bob', credits: 100, locale: 'en-GB', active: true }
  const alice = { userId: 'alice', credits: 250, locale: 'en-US', active: true }
  const steps = baseline(steady(bob, alice))
  const readOf = (handle: string) => record(steps).readOf(RUN, ORIGIN, handle)
  const rows: readonly (readonly [string, string, unknown, number?])[] = [
    ['exact', 'nothing changed', bob],
    ['anchored', 'a credit was spent', { ...bob, credits: 99 }],
    ['anchored', 'two values changed', { ...bob, credits: 99, locale: 'fr-FR' }],
    ['mismatch', 'refused', { ...bob, credits: 99 }, 401],
    ['mismatch', 'an empty object', {}],
    ['mismatch', 'a null user beside the old balance', { ...bob, userId: null }],
    ['mismatch', 'no user beside the old balance', { credits: 100, active: true }],
    ['mismatch', 'a zero user beside the locale', { ...bob, userId: 0 }],
    ['mismatch', 'an empty user beside the locale', { ...bob, userId: '' }],
    ['mismatch', 'a user of another JSON type', { ...bob, userId: 7 }],
    ['mismatch', 'the peer beside the old balance', { ...alice, credits: 100 }],
    ['mismatch', 'the balance of the peer', { ...bob, credits: 250 }],
    ['mismatch', 'the signed-in flag flipped', { ...bob, active: false }],
    ['mismatch', 'every value changed', { ...bob, userId: 'x', credits: 1, locale: 'fr-FR' }],
    ['mismatch', 'no JSON object', '[]'],
    ['unreadable', 'cut off', JSON.stringify(bob).slice(0, -4)],
    ['unreadable', 'not kept whole', null],
    ['unreadable', 'a repeated key', '{"userId":"bob","userId":"bob","credits":100}'],
  ]
  for (const [expected, name, body, status] of rows)
    it(`${expected}: ${name}`, () => {
      const read = readOf('bob')
      assert.equal(read?.match(answer(body, status)), expected)
      assert.equal(read?.names(answer(body, status)), expected === 'exact', 'names is exact only')
    })
  it('mismatch for both: Alice spent down to the balance of Bob', () => {
    for (const handle of ['alice', 'bob'])
      assert.equal(readOf(handle)?.match(answer({ ...alice, credits: 100 })), 'mismatch', handle)
  })
  it('mismatch: a new guest id beside the locale, on a page that gives every visitor one', () => {
    const guests = baseline(steady(bob, alice), n => [{ userId: `guest-${n}`, credits: 0 }])
    const read = bobReads(guests)
    assert.equal(read?.match(answer({ ...bob, credits: 99 })), 'anchored')
    assert.equal(read?.match(answer({ ...bob, userId: 'guest-9' })), 'mismatch')
  })
  it('a cookie that must sign nobody in is still refuted by any one value of a persona', () => {
    const reads = record(steps)
    const names = (body: unknown, status?: number) =>
      reads.namesAnyPersona(RUN, ORIGIN, answer(body, status))
    assert.equal(names(null, 200), 'unread', 'an answer not kept whole')
    for (const [body, status] of [
      [bob, 200],
      [{ ...bob, credits: 99 }, 200],
      [{ userId: 'bob' }, 200],
      [{ userId: null, locale: 'en-GB' }, 200],
      [{ userId: 'bob', error: 'sign in again' }, 401],
    ] as const)
      assert.equal(names(body, status), 'names', JSON.stringify(body))
    assert.equal(names({ error: 'unauthorized' }, 401), 'names_nobody')
  })
})

describe('asking the app whose cookie it is', () => {
  const v = 'hm-p1' as WireBindingHmac
  const unproven: UnprovenRenewal = {
    links: [
      {
        ...{ name: 'sid', valueHmac: v, root: 'hm-root' as WireBindingHmac },
        scope: { path: '/', domain: 'app-a.example' },
      },
    ],
    rode: null,
  }
  const atom = (name: string, valueHmac: string, carrier: 'cookie' | 'header' = 'cookie') => ({
    ...{ carrier, name, valueHmac: valueHmac as WireBindingHmac },
    ...({ jwsCustody: 'non_jws', vaultOrigin: 'in_run_jar', jarOrigin: 'other' } as const),
  })
  async function settle(over: Partial<RenewalProofInput>) {
    const log: string[] = []
    await settleHopRenewals({
      runKey: RUN,
      store: { personaHandle: 'bob', jarId: 'jar-b', origin: ORIGIN },
      ledger: {
        unprovenOn: () => unproven,
        prove: (_store, _sent, exchangeId) => log.push(`prove by ${exchangeId}`) > 0,
        refute: () => void log.push('refute'),
      },
      companion: null,
      reads: record(baseline(steady({ id: 7 }, { id: 8 }))),
      wouldSend: () => new Map([['sid', v]]),
      ask: async (path, only) => {
        log.push(`${path} ${only.map(c => `${c.name}=${c.valueHmac}`).join('; ')}`)
        return { ...answer({ id: 7 }), atoms: [atom('sid', v)], exchangeId: 'x-1' }
      },
      event: (_kind, _message, { proven, pathAndQuery, exchangeId }) =>
        void log.push(`${proven} ${pathAndQuery} ${exchangeId}`),
      ...over,
    })
    return log
  }
  const proved = [`/me sid=${v}`, 'prove by x-1', 'true /me x-1']
  it('asks once, with that cookie, and cites the exchange', async () => {
    assert.deepEqual(await settle({}), proved)
  })
  it('asks beside other credentials too, since the read leaves them out', async () => {
    const planned = new Map<string, string>([
      ['sid', v],
      ['theme', 'hm-light'],
    ])
    assert.deepEqual(await settle({ wouldSend: () => planned }), proved)
  })
  it('asks nobody when the cookie does not reach the page, or no page answers by caller', async () => {
    for (const planned of [new Map<string, string>(), new Map([['sid', 'hm-other']])])
      assert.deepEqual(await settle({ wouldSend: () => planned }), [])
    assert.deepEqual(await settle({ reads: record([]) }), [])
  })
  it('settles nothing when the read carried more than the cookie, and refutes any other answer', async () => {
    const reply = async (body: unknown, status: number, extra: ReturnType<typeof atom>[] = []) => {
      const atoms = [atom('sid', v), ...extra]
      const log = await settle({
        ask: async () => ({ ...answer(body, status), atoms, exchangeId: null }),
      })
      return log[0]
    }
    assert.equal(await reply({ id: 7 }, 200), 'prove by null')
    assert.equal(await reply({ id: 7 }, 200, [atom('authorization', 'hm-t', 'header')]), undefined)
    for (const [body, status] of [
      [{ id: 9 }, 200],
      [null, 200],
      [{}, 401],
      [{}, 302],
      [{ id: 7 }, 503],
    ] as const)
      assert.equal(await reply(body, status), 'refute', String(status))
  })
})
