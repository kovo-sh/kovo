/**
 * A request the broker held back got no answer, so a question the host asks an app with it is still open (<2s, one
 * in-memory `app-a`, no socket):
 *   (a) the identity baseline of an origin that was cooling down is asked once the origin takes requests again;
 *   (b) so is the one read that tells an own account from an unrelated row with the same number;
 *   (c) clean twins: a question the app did answer is asked once;
 *   (d) a request that is held back after the app answered its first hop is never called unsent;
 *   (e) two identity pages, one held back: the answered one is settled at once and never asked again, and the held one
 *       is asked once, when the hold ends;
 *   (f) a read whose turn never came while a proof held the app was not sent either, so it is asked again;
 *   (g) a bug of Kovo is no stop of Kovo: the baseline that met it is reported as failed and not asked again and again.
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
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  IDENTITY_BASELINE_EVENT,
  IDENTITY_BASELINE_FAILED_EVENT,
  type IdentityBaselineInput,
  IdentityBaselines,
} from '../src/server/boundary/transport/broker-identity-baseline.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { err, ok } from '../src/server/core/fx/result.ts'
import { KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { ORIGIN_QUIESCE_WAIT_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'https://app-a.example'
const TOKENS = { owner: 'owner_tok_aaaa', member: 'member_tok_cccc' } as const
const IDS = { owner: 2, member: 3 } as const
type User = keyof typeof TOKENS

/** One run against `app-a`. `/limited/*` answers 429, `/down` 502; `recordStatus`: what `/api/users/<id>` answers. */
function startRun(
  t: TestContext,
  { verifyPath = null as string | Readonly<Record<User, string>> | null, recordStatus = 200 } = {},
) {
  let clock = 1_800_000_000_000
  const runId = `run-${randomUUID()}`
  const wire: string[] = []
  const stored = realRunStore(t.after.bind(t), { runs: [runId] })
  const live = liveRuntimeAtWall(() => clock)
  let isLimited = true
  let isHeld = false
  const persona = (handle: User): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret: TOKENS[handle], canaryMarkers: [] },
    ...(verifyPath === null
      ? {}
      : { verifyPath: typeof verifyPath === 'string' ? verifyPath : verifyPath[handle] }),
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
    storage: stored.store,
  }
  const address: PublicAddress = { address: '93.184.216.34', family: 4 }
  const reauth = async () => {
    await holds.throttled()
    return { kind: 'refreshed' } as const
  }
  const broker = new SealedRunBroker({
    reauth,
    // Once a proof holds the app, the longest wait for a turn is over at once.
    runtime: {
      ...live,
      schedule: (ms, fire, liveness) =>
        live.schedule(isHeld && ms === ORIGIN_QUIESCE_WAIT_MAX_MS ? 20 : ms, fire, liveness),
    },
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
      if (url.pathname.startsWith('/limited/') && isLimited)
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
  const send = async (
    who: User | null,
    method: 'GET' | 'PATCH',
    pathAndQuery: string,
    lease: { readonly leaseToken?: string } = {},
  ) => {
    const { status } = await broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin: ORIGIN, method, pathAndQuery, runId, assignmentId: 'a1', timeoutMs: 1_000 },
        ...lease,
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
  const wait = (ms: number) => void (clock += ms)
  /** A proof of another worker keeps every other request away from the app until `end`. */
  const proof = async () => {
    const scope = { runId, assignmentId: 'proof', origin: ORIGIN }
    const leaseToken = valueOf(await broker.acquireQuiesceHold(scope, null, 'exclusive_burst'))
    isHeld = true
    return { leaseToken, end: () => void broker.releaseQuiesceLease(runId, leaseToken) }
  }
  const liftLimit = () => void (isLimited = false)
  return { send, holds, sent, wire, wait, events: stored.events, proof, liftLimit }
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

  it('TP twin: an own record the app gave out is read once, and the write to another row leaves', async t => {
    const run = startRun(t)
    for (const who of ['owner', 'member'] as const)
      assert.equal(await run.send(who, 'GET', '/api/users/me'), 200)
    for (const reads of [1, 0]) {
      const before = run.wire.length
      assert.equal(await run.send('member', 'PATCH', '/api/timesheets/3'), 200)
      const now = run.wire.slice(before)
      assert.equal(now.filter(line => line === 'GET /api/users/3').length, reads)
      assert.equal(now.filter(line => line === 'PATCH /api/timesheets/3').length, 1)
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

  it('(f) the read of an own record that got no turn is asked again', async t => {
    const run = startRun(t)
    for (const who of ['owner', 'member'] as const)
      assert.equal(await run.send(who, 'GET', '/api/users/me'), 200)
    const proof = await run.proof()
    await assert.rejects(run.send('member', 'PATCH', '/api/timesheets/3'), BrokerDenied)
    assert.equal(run.sent('GET /api/users/3'), 0, 'nothing reached the app')
    proof.end()
    assert.equal(await run.send('member', 'PATCH', '/api/timesheets/3'), 200)
    assert.equal(run.sent('GET /api/users/3'), 1)
  })

  it('(f) the identity baseline that got no turn is asked once the proof is over', async t => {
    const run = startRun(t, { verifyPath: '/api/users/me' })
    const proof = await run.proof()
    await assert.rejects(run.send('member', 'GET', '/api/items'), { code: 'wait_timeout' })
    assert.equal(run.wire.length, 0, 'nothing reached the app')
    assert.equal(run.events(IDENTITY_BASELINE_FAILED_EVENT).length, 0)
    proof.end()
    assert.equal(await run.send('member', 'GET', '/api/items'), 200)
    assert.equal(run.sent('GET /api/users/me'), 6)
  })

  it('(g) the hold of another worker on a request is a bug, reported once by the baseline', async t => {
    const run = startRun(t, { verifyPath: '/api/users/me' })
    const { leaseToken } = await run.proof()
    for (const _ of [1, 2])
      await assert.rejects(
        run.send('member', 'GET', '/api/items', { leaseToken }),
        /lease_worker_mismatch/,
      )
    assert.equal(run.events(IDENTITY_BASELINE_FAILED_EVENT).length, 1)
    assert.equal(run.wire.length, 0)
  })

  for (const held of ['member', 'owner'] as const)
    it(`(e) one of two identity pages, that of ${held}`, async t => {
      const verifyPath = { owner: '/api/users/me', member: '/api/users/me', [held]: '/limited/me' }
      const run = startRun(t, { verifyPath })
      assert.equal(await run.send(null, 'GET', '/limited/me'), 429)
      const count = async () => {
        const before = run.wire.length
        for (const _ of [1, 2, 3]) assert.equal(await run.send('member', 'GET', '/api/items'), 200)
        const now = run.wire.slice(before)
        return ['GET /api/users/me', 'GET /limited/me'].map(l => now.filter(w => w === l).length)
      }
      // Both accounts and a visitor, each asked twice.
      assert.deepEqual(await count(), [6, 0], 'the answered page is asked once, the held one never')
      run.liftLimit()
      run.wait(61_000)
      assert.deepEqual(await count(), [0, 6], 'then the held page alone, once')
    })
})

describe('(e) what an identity page settles', () => {
  const origin = toCanonicalOrigin(ORIGIN)
  assert.ok(origin)
  const signedIn = (handle: User, verifyPath: string): ResolvedPersona => ({
    ...{ id: handle, handle, roleLabel: handle, originAllowlist: [ORIGIN], verifyPath },
    ...{ authKind: 'bearer', headerName: null, secret: TOKENS[handle], canaryMarkers: [] },
  })
  const personas = new Map([
    ['owner', signedIn('owner', '/first')],
    ['member', signedIn('member', '/second')],
  ])
  const refusal = {
    kind: 'throttled',
    origin: ORIGIN,
    retryAfterMs: 60_000,
    detail: 'test',
  } as const

  /** Ask the baseline once per entry of `rounds`, which names the held pages; what each round asked, settled and said. */
  async function askRounds(
    rounds: readonly (readonly string[])[],
    settle: (round: number) => void = () => {},
  ) {
    const baselines = new IdentityBaselines(liveRuntimeAtWall(() => 0))
    const out = []
    for (const [round, held] of rounds.entries()) {
      const asked = new Set<string>()
      const settled: string[] = []
      const events: unknown[] = []
      const x = {
        ...{ origin: origin!, personas },
        from: {
          ...({ method: 'GET', hopCustody: 'host_choreography' } as const),
          ...{ origin: ORIGIN, pathAndQuery: '/' },
          egress: { plane: 'script_http', roundId: null } as const,
        },
        event: (kind: string, _message: string, { pages, read }: Record<string, unknown>) =>
          void events.push({ kind, pages, read }),
      }
      const input: IdentityBaselineInput = {
        ...x,
        ask: async ({ request: { pathAndQuery } }) => {
          if (held.includes(pathAndQuery)) return err({ refusal, wire: 'unsent' })
          asked.add(pathAndQuery)
          return ok({ status: 200, body: '{"id":"a"}', exchange: { setCookies: [] } })
        },
        releaseVisitorJar: () => {},
        note: () => {},
        settlePersona: async ({ handle }, page) => {
          settled.push(`${handle} ${page.pathAndQuery}`)
          settle(round)
        },
      }
      await baselines.ensure('run-a', x, () => input, new AbortController().signal)
      out.push({ asked: [...asked], settled, events })
    }
    return out
  }
  const READ = { kind: IDENTITY_BASELINE_EVENT, pages: 1, read: 1 }
  const FIRST = { asked: ['/first'], settled: ['owner /first', 'member /first'], events: [READ] }
  const SECOND = {
    asked: ['/second'],
    settled: ['owner /second', 'member /second'],
    events: [READ],
  }
  const NOTHING = { asked: [], settled: [], events: [] }

  it('does not wait for the other page, whichever is held', async () => {
    const second = ['/second']
    assert.deepEqual(await askRounds([second, second, [], []]), [FIRST, NOTHING, SECOND, NOTHING])
    const first = ['/first']
    assert.deepEqual(await askRounds([first, first, [], []]), [SECOND, NOTHING, FIRST, NOTHING])
  })

  it('a failure to settle closes only the answered page', async () => {
    const [one, two, three] = await askRounds([['/second'], [], []], round => {
      if (round === 0) throw new RangeError('broken')
    })
    assert.deepEqual(one?.asked, ['/first'])
    assert.deepEqual([two, three], [SECOND, NOTHING])
  })

  it('a stop of the run while settling leaves every page open', async () => {
    const [one, two] = await askRounds([['/second'], []], round => {
      if (round === 0)
        throw new KillSwitchTrippedError({
          ...{ active: true, reason: 'stop', trippedBy: 'test' },
          ...{ trippedAt: 1, tenantId: null, generation: 1 },
        })
    })
    assert.deepEqual(one?.asked, ['/first'])
    assert.deepEqual(two?.asked, ['/first', '/second'])
  })
})
