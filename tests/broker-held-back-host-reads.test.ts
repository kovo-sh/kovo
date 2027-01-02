/**
 * A request the broker held back never left Kovo, so a question the host asks an app with it is still open (<2s, one
 * in-memory `app-a`, no socket):
 *   (a) the identity baseline of an origin that was cooling down is asked once the origin takes requests again;
 *   (b) so is the one read that tells an own account from an unrelated row with the same number;
 *   (c) clean twins: a question the app did answer is asked once;
 *   (d) a request that is held back after the app answered its first hop is never called unsent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  BrokerThrottled,
  type PublicAddress,
} from '../src/server/boundary/transport/broker-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'

const ORIGIN = 'https://app-a.example'
const TOKENS = { owner: 'owner_tok_aaaa', member: 'member_tok_cccc' } as const
const IDS = { owner: 2, member: 3 } as const
type User = keyof typeof TOKENS

/** One run against `app-a`. `/limited/*` answers 429, `/down` 502; `recordStatus`: what `/api/users/<id>` answers. */
function startRun(t: TestContext, { verifyPath = null as string | null, recordStatus = 200 } = {}) {
  let clock = 1_800_000_000_000
  const runId = `run-${randomUUID()}`
  const wire: string[] = []
  const persona = (handle: User): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret: TOKENS[handle], canaryMarkers: [] },
    ...(verifyPath === null ? {} : { verifyPath }),
  })
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 200 },
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([
      ['owner', persona('owner')],
      ['member', persona('member')],
    ]),
  }
  const address: PublicAddress = { address: '93.184.216.34', family: 4 }
  const reauth = async () => {
    await holds.throttled()
    return { kind: 'refreshed' } as const
  }
  const broker = new SealedRunBroker({
    reauth,
    runtime: liveRuntimeAtWall(() => clock),
    storage: {
      insertSecondOrderCanary: () => assert.fail('no canary'),
      event: () => {},
    } as unknown as SecondOrderStore,
    resolve: async () => [address],
    circuit5xxThreshold: 3,
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1]
      const user = (Object.keys(TOKENS) as User[]).find(u => TOKENS[u] === token)
      wire.push(`${options?.method ?? 'GET'} ${url.pathname}`)
      const headers = { 'content-type': 'application/json' }
      const reply = (status: number, body: unknown) => ({
        ...{ status, headers, body: JSON.stringify(body) },
      })
      if (url.pathname.startsWith('/limited/'))
        return { status: 429, headers: { ...headers, 'retry-after': '60' }, body: '{}' }
      if (url.pathname === '/down') return reply(502, {})
      if (url.pathname === '/api/expired') return reply(401, { detail: 'expired' })
      const record = (id: number) => ({ id, username: `user${id}`, email: `user${id}@a.example` })
      const own = /^\/api\/users\/(me|\d+)$/.exec(url.pathname)?.[1]
      if (own === undefined) return reply(200, { ok: true })
      if (user === undefined) return reply(401, { detail: 'unauthenticated' })
      if (own === 'me') return reply(200, record(IDS[user]))
      return recordStatus === 200 ? reply(200, record(Number(own))) : reply(recordStatus, {})
    },
  })
  t.after(() => broker.disposeRun(runId))
  const send = async (who: User | null, method: 'GET' | 'PATCH', pathAndQuery: string) => {
    const { status } = await broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin: ORIGIN, method, pathAndQuery, runId, assignmentId: 'a1', timeoutMs: 1_000 },
        ...(who === null ? {} : { persona: who }),
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    return status
  }
  const holds = {
    /** Two throttled routes: the whole origin has to wait for a minute. */
    throttled: async () => {
      for (const path of ['/limited/one', '/limited/two'])
        assert.equal(await send(null, 'GET', path), 429)
    },
    /** The third 502 in a row opens the circuit of the origin. */
    circuit_open: async () => {
      for (const _ of [1, 2]) assert.equal(await send(null, 'GET', '/down'), 502)
      await assert.rejects(send(null, 'GET', '/down'), BrokerCircuitOpen)
    },
  }
  /** How often `line` reached the app since the last look at it. */
  const sent = (line: string) => wire.splice(0).filter(one => one === line).length
  return { send, holds, sent, wait: (ms: number) => void (clock += ms) }
}

const HELD = { throttled: BrokerThrottled, circuit_open: BrokerCircuitOpen } as const

describe('a question of the host that was held back stays open', () => {
  for (const hold of ['throttled', 'circuit_open'] as const) {
    it(`(a) the identity baseline, ${hold}`, async t => {
      const run = startRun(t, { verifyPath: '/api/users/me' })
      await run.holds[hold]()
      await assert.rejects(
        run.send('member', 'GET', '/api/items'),
        (e: unknown) => e instanceof HELD[hold] && e.wire === 'unsent',
      )
      assert.equal(run.sent('GET /api/users/me'), 0, 'nothing reached the app')
      run.wait(61_000)
      assert.equal(await run.send('member', 'GET', '/api/items'), 200)
      assert.ok(run.sent('GET /api/users/me') > 0, 'the app was asked who each caller is')
      assert.equal(await run.send('member', 'GET', '/api/items'), 200)
      assert.equal(run.sent('GET /api/users/me'), 0, 'and it is asked once')
    })

    it(`(b) the read of an own record, ${hold}`, async t => {
      const run = startRun(t)
      for (const who of ['owner', 'member'] as const)
        assert.equal(await run.send(who, 'GET', '/api/users/me'), 200)
      await run.holds[hold]()
      await assert.rejects(run.send('member', 'PATCH', '/api/timesheets/3'), BrokerDenied)
      assert.equal(run.sent('GET /api/users/3'), 0, 'nothing reached the app')
      run.wait(61_000)
      assert.equal(await run.send('member', 'PATCH', '/api/timesheets/3'), 200)
      assert.equal(run.sent('GET /api/users/3'), 1)
      await assert.rejects(run.send('member', 'PATCH', '/api/users/3'), BrokerDenied)
    })
  }

  it('(c) clean twin: an own record the app refused is not read again, and the veto stands', async t => {
    const run = startRun(t, { recordStatus: 404 })
    for (const who of ['owner', 'member'] as const)
      assert.equal(await run.send(who, 'GET', '/api/users/me'), 200)
    for (const reads of [1, 0]) {
      await assert.rejects(run.send('member', 'PATCH', '/api/timesheets/3'), BrokerDenied)
      assert.equal(run.sent('GET /api/users/3'), reads)
      run.wait(61_000)
    }
  })

  it('(d) the retry after a new sign-in, held back: the app had the request before', async t => {
    const run = startRun(t)
    await assert.rejects(
      run.send('member', 'GET', '/api/expired'),
      (e: unknown) => e instanceof BrokerThrottled && e.wire === 'sent',
    )
    assert.equal(run.sent('GET /api/expired'), 1)
  })
})
