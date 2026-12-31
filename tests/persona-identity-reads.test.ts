/**
 * Which paths may prove whose session a cookie is (`persona-identity-reads.ts`), and when the broker asks at all
 * (`broker-renewal-proof.ts`). Each refusal is a safe app whose answer would otherwise pass for the persona's own.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type RenewalProofInput,
  settleUnprovenRenewal,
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
const answer = (body: unknown, status = 200) => ({
  ...{ status, body: JSON.stringify(body), mediaType: 'application/json' },
})
const as = (handle: string): IdentityReader => ({ kind: 'persona', handle })
const VISITOR: IdentityReader = { kind: 'visitor' }

function record(steps: readonly (readonly [IdentityReader, unknown, number?])[], path = '/me') {
  const reads = new PersonaIdentityReads()
  for (const [reader, body, status] of steps)
    reads.note(
      { runKey: RUN, origin: ORIGIN, pathAndQuery: path },
      reader,
      answer(body, status),
      host,
    )
  return reads
}
const bobReads = (...args: Parameters<typeof record>) => record(...args).readOf(RUN, ORIGIN, 'bob')

describe('a path that answers by caller', () => {
  it('names the persona by its exact id once a peer was given another one later', () => {
    const steps = [
      [as('bob'), { id: 7 }],
      [as('alice'), { id: 8 }],
    ] as const
    const read = bobReads(steps)
    assert.equal(read?.pathAndQuery, '/me')
    assert.equal(read.names(answer({ id: 7 })), true)
    for (const other of [answer({ id: 8 }), answer({ id: '' }), answer({}), answer({ id: 7 }, 401)])
      assert.equal(read.names(other), false, JSON.stringify(other))
    const reads = record(steps)
    assert.equal(reads.readOf(RUN, 'https://other.example', 'bob'), null)
    reads.disposeRun(RUN)
    assert.equal(reads.readOf(RUN, ORIGIN, 'bob'), null)
  })
  it('is not one that may have answered about something shared that changed', () => {
    const changed = [
      [as('alice'), { id: 5 }],
      [as('bob'), { id: 6 }],
    ] as const
    assert.equal(bobReads(changed), null)
    assert.ok(bobReads([...changed, [as('alice'), { id: 5 }]]))
    assert.equal(bobReads([...changed, [as('alice'), { id: 6 }]]), null, 'alice now gets it too')
  })
  it('is not one that gave the id to a visitor, to two personas, or gave the persona two ids', () => {
    const steps = [
      [as('bob'), { id: 0 }],
      [as('alice'), { id: 8 }],
    ] as const
    assert.equal(bobReads([...steps, [VISITOR, { id: 0 }]]), null)
    assert.ok(bobReads([...steps, [VISITOR, { id: 3 }]]))
    assert.equal(bobReads([...steps, [as('carol'), { id: 0 }]]), null)
    assert.equal(bobReads([...steps, [as('bob'), { id: 9 }]]), null)
    assert.equal(bobReads(steps, '/users/0'), null, 'the request names the id')
  })
  it('counts a visitor as asked only when the server answered it', () => {
    const steps = [
      [as('bob'), { id: 7 }],
      [as('alice'), { id: 8 }],
    ] as const
    for (const [status, asked] of [
      [401, true],
      [404, true],
      [429, false],
      [503, false],
    ] as const)
      assert.equal(bobReads([...steps, [VISITOR, {}, status]])?.visitorAsked, asked)
  })
  it('holds the persona to the values that never moved and only it is given', () => {
    const read = bobReads([
      [as('bob'), { id: 7, seat: 'b', plan: 'pro', seen: 1 }],
      [as('alice'), { id: 8, seat: 'a', plan: 'pro', seen: 2 }],
      [as('bob'), { id: 7, seat: 'b', plan: 'pro', seen: 3 }],
    ])
    assert.equal(read?.names(answer({ id: 7, seat: 'b', plan: 'free', seen: 9 })), true)
    assert.equal(read?.names(answer({ id: 7, seat: 'x', plan: 'pro', seen: 1 })), false)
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
    ...({ vaultOrigin: 'in_run_jar', jarOrigin: 'other' } as const),
  })
  async function settle(over: Partial<RenewalProofInput>, visitor: unknown = {}, status = 401) {
    const log: string[] = []
    const reads = record([
      [as('bob'), { id: 7 }],
      [as('alice'), { id: 8 }],
    ])
    await settleUnprovenRenewal({
      runKey: RUN,
      store: { personaHandle: 'bob', jarId: 'jar-b', origin: ORIGIN },
      ledger: {
        unprovenOn: () => unproven,
        prove: () => log.push('prove') > 0,
        refute: () => void log.push('refute'),
      },
      reads,
      wouldSend: () => new Map([['sid', v]]),
      ask: async (pathAndQuery, who) => {
        log.push(who)
        if (who === 'persona') return { ...answer({ id: 7 }), atoms: [atom('sid', v)] }
        const at = { runKey: RUN, origin: ORIGIN, pathAndQuery }
        reads.note(at, VISITOR, answer(visitor, status), host)
        return { ...answer(visitor, status), atoms: [] }
      },
      event: () => undefined,
      ...over,
    })
    return log
  }
  it('asks a visitor first, then the persona, and proves', async () => {
    assert.deepEqual(await settle({}), ['signed_out', 'persona', 'prove'])
  })
  it('asks nobody when another credential could answer in its place', async () => {
    const rows = [
      null,
      new Map([['sid', 'hm-other']]),
      new Map([...([['sid', v]] as const), ['t', 'x']]),
    ]
    for (const planned of rows) assert.deepEqual(await settle({ wouldSend: () => planned }), [])
  })
  it('stops when the visitor is given the id, or gets no answer', async () => {
    assert.deepEqual(await settle({}, { id: 7 }, 200), ['signed_out'])
    assert.deepEqual(await settle({}, {}, 503), ['signed_out'])
  })
  it('settles nothing when the read carried more than the cookie, and refutes any other answer', async () => {
    const reply = (body: unknown, status: number, extra: ReturnType<typeof atom>[] = []) =>
      settle({
        reads: {
          readOf: () => ({
            ...{ pathAndQuery: '/me', visitorAsked: true },
            names: a => a.status === 200 && a.body === '{"id":7}',
          }),
        },
        ask: async () => ({ ...answer(body, status), atoms: [atom('sid', v), ...extra] }),
      })
    assert.deepEqual(await reply({ id: 7 }, 200), ['prove'])
    assert.deepEqual(await reply({ id: 7 }, 200, [atom('authorization', 'hm-t', 'header')]), [])
    for (const [body, status] of [
      [{ id: 9 }, 200],
      [{}, 401],
      [{}, 302],
      [{ id: 7 }, 503],
    ] as const)
      assert.deepEqual(await reply(body, status), ['refute'], String(status))
  })
})
