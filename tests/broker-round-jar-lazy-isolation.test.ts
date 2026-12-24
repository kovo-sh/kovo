/**
 * C93 M1 session-jar policy over a real `RequestBroker` + in-process transport:
 *
 * - a stateless session-labelled dispatch (no seed jar, CSRF bind or run-scoped opt-in) binds no table jar
 *   (`broker.session_jar.lazy_skipped`) and joins the table only when its response writes custody;
 * - a late-custody jar keeps its dispatch-time (empty) seed snapshot: a seed jar minted while it was in flight never
 *   leaks into it, and two in-flight lazy dispatches of one key merge into one jar;
 * - past `MAX_JARS_PER_ASSIGNMENT` only stateless jars are evicted (`broker.session_jar.evicted`); an all-pinned table
 *   fails closed with `jar_budget_exhausted` (pre-send at dispatch, post-capture on late custody) and keeps every
 *   live session.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { MAX_JARS_PER_ASSIGNMENT } from '../src/server/run-safety-budgets.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { runScopeKey } from '../src/server/boundary/transport/broker-jar-scope.ts'

const ORIGIN = 'https://app.lazy-jar.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-c93-jars'

interface Hop {
  readonly path: string
  readonly cookie: string
}

/** `/set/<name>/<value>` answers `Set-Cookie: <name>=<value>`; `/hold/...` additionally waits for `release()`. */
function target() {
  const wire: Hop[] = []
  const held: Array<() => void> = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    wire.push({ path: url.pathname, cookie })
    const [, verb, name, value] = url.pathname.split('/')
    if (verb === 'hold') await new Promise<void>(resolve => held.push(resolve))
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if ((verb === 'set' || verb === 'hold') && name && value)
      headers['set-cookie'] = `${name}=${value}; Path=/; Secure; HttpOnly`
    return { status: 200, headers, body: '{"ok":true}' }
  }
  const release = () => held.splice(0).forEach(resolve => resolve())
  return { wire, transport, release, heldCount: () => held.length }
}

function harness() {
  const t = target()
  const events: Array<{ kind: string; detail: Record<string, unknown> | undefined }> = []
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: t.transport as never,
    storage: {
      event: (_run: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
        void events.push({ kind, detail }),
    } as never,
  })
  const send = (path: string, extra: Partial<BrokerHttpRequest> = {}) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null } as const,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: path,
        runId: RUN,
        assignmentId: 'a1',
        ...extra,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const kinds = (kind: string) => events.filter(e => e.kind === `broker.session_jar.${kind}`)
  const jars = () => brokerRunStateCounts(broker, RUN).sessionJars
  return { ...t, broker, send, kinds, jars, close: () => broker.closeTransport() }
}

/** Resolves once `n` held requests are parked on the target. */
async function untilHeld(h: ReturnType<typeof harness>, n: number): Promise<void> {
  for (let i = 0; i < 200 && h.heldCount() < n; i += 1) await new Promise(r => setImmediate(r))
  assert.equal(h.heldCount(), n, `${n} dispatches are in flight`)
}

describe('C93 M1 lazy session-jar isolation', () => {
  test('a stateless session-labelled dispatch binds no jar until its response writes custody', async () => {
    const h = harness()
    try {
      await h.send('/plain', { session: 'r1-0' })
      assert.equal(h.jars(), 0, 'no custody, no table jar')
      assert.equal(h.kinds('lazy_skipped').length, 1)
      assert.equal(h.kinds('lazy_skipped')[0]?.detail?.session, 'r1-0')

      await h.send('/set/sid/LATE_ROUND_COOKIE', { session: 'r1-0' })
      assert.equal(h.jars(), 1, 'late custody joins the table')
      await h.send('/plain', { session: 'r1-0' })
      assert.match(h.wire.at(-1)?.cookie ?? '', /sid=LATE_ROUND_COOKIE/)
      await h.send('/plain', { session: 'r1-1' })
      assert.equal(h.wire.at(-1)?.cookie ?? '', '', 'a sibling round never sees it')
    } finally {
      h.close()
    }
  })

  test('late custody keeps the dispatch-time snapshot and merges in-flight siblings of one key', async () => {
    const h = harness()
    try {
      // Probe round dispatched with no setup seed jar, then the setup jar is minted while it is in flight.
      const probe = h.send('/hold/probe_c/PROBE_VAL', { session: 's', sessionGroupRole: 'probe' })
      await untilHeld(h, 1)
      await h.send('/set/setup_sid/SETUP_VAL', { session: 's', sessionGroupRole: 'setup' })
      h.release()
      await probe
      await h.send('/plain', { session: 's', sessionGroupRole: 'probe' })
      const probeCookie = h.wire.at(-1)?.cookie ?? ''
      assert.match(probeCookie, /probe_c=PROBE_VAL/)
      assert.doesNotMatch(probeCookie, /setup_sid/, 'a seed minted after dispatch never leaks in')

      // Two in-flight lazy dispatches of one round key both learn a cookie: both land in one jar.
      const a = h.send('/hold/ca/VAL_A', { session: 'm' })
      const b = h.send('/hold/cb/VAL_B', { session: 'm' })
      await untilHeld(h, 2)
      h.release()
      await Promise.all([a, b])
      await h.send('/plain', { session: 'm' })
      const merged = h.wire.at(-1)?.cookie ?? ''
      assert.match(merged, /ca=VAL_A/)
      assert.match(merged, /cb=VAL_B/)
    } finally {
      h.close()
    }
  })

  test('only stateless jars are evicted past the ceiling; an all-pinned table fails closed', async () => {
    const h = harness()
    try {
      // Stateless eager jars (CSRF-bound, no custody) are evictable with telemetry.
      for (let i = 0; i <= MAX_JARS_PER_ASSIGNMENT; i += 1)
        await h.send('/plain', { session: `idle${i}`, csrfBind: true })
      assert.equal(h.jars(), MAX_JARS_PER_ASSIGNMENT)
      assert.equal(h.kinds('evicted').length, 1)
      assert.equal(
        h.kinds('evicted')[0]?.detail?.session,
        'idle0',
        'least-recently-used stateless jar',
      )
      h.broker.purgeSessionJars({ kind: 'run', runId: runScopeKey(RUN) }, undefined)

      for (let i = 0; i < MAX_JARS_PER_ASSIGNMENT; i += 1)
        await h.send(`/set/k/LIVE_${i}`, { session: `live${i}` })
      assert.equal(h.jars(), MAX_JARS_PER_ASSIGNMENT)

      const sent = h.wire.length
      await assert.rejects(
        h.send('/set/k/X', { session: 'over', csrfBind: true }),
        (err: Error) => {
          assert.equal((err as { reasonCode?: string }).reasonCode, 'jar_budget_exhausted')
          return true
        },
      )
      assert.equal(
        h.wire.length,
        sent,
        'dispatch-time exhaustion fails closed before any wire byte',
      )

      await assert.rejects(h.send('/set/k/LATE', { session: 'over' }), (err: Error) => {
        assert.equal((err as { reasonCode?: string }).reasonCode, 'jar_budget_exhausted')
        return true
      })
      const phases = h.kinds('budget_exhausted').map(e => e.detail?.phase)
      assert.deepEqual(phases, ['dispatch', 'late_custody'])
      assert.equal(h.kinds('evicted').length, 1, 'no live jar was evicted')

      await h.send('/plain', { session: 'live0' })
      assert.match(h.wire.at(-1)?.cookie ?? '', /k=LIVE_0/, 'the oldest live session survives')
      assert.equal(h.jars(), MAX_JARS_PER_ASSIGNMENT)
    } finally {
      h.close()
    }
  })
})

describe('session jar torn down while its exchange is in flight', () => {
  test('a run purge mid-flight: the late settle never resurrects the jar or merges into a fresh sibling', async () => {
    const h = harness()
    try {
      const held = h.send('/hold/sid/TORN_VAL', { session: 't', csrfBind: true })
      await untilHeld(h, 1)
      assert.equal(h.jars(), 1)
      h.broker.purgeSessionJars({ kind: 'run', runId: runScopeKey(RUN) }, undefined)
      await h.send('/set/fresh/FRESH_VAL', { session: 't', csrfBind: true })
      h.release()
      await held
      assert.equal(h.jars(), 1, 'only the fresh sibling jar is in the table')
      await h.send('/plain', { session: 't' })
      const cookie = h.wire.at(-1)?.cookie ?? ''
      assert.match(cookie, /fresh=FRESH_VAL/)
      assert.doesNotMatch(cookie, /TORN_VAL/, 'torn-down custody never rides a later dispatch')
      const dropped = h.kinds('torn_down_settle')
      assert.equal(dropped.length, 1)
      assert.equal(dropped[0]?.detail?.cause, 'run_purged')
    } finally {
      h.close()
    }
  })

  test('a scope revoke mid-flight drops tabled and lazily-skipped jars alike', async () => {
    const h = harness()
    try {
      const tabled = h.send('/hold/sid/TABLED_VAL', { session: 'a', csrfBind: true })
      const lazy = h.send('/hold/sid/LAZY_VAL', { session: 'b' })
      await untilHeld(h, 2)
      h.broker.revokeScope(RUN, 7)
      h.release()
      await Promise.all([tabled, lazy])
      assert.equal(h.jars(), 0, 'neither in-flight jar rejoins the table')
      for (const session of ['a', 'b']) {
        await h.send('/plain', { session })
        assert.equal(h.wire.at(-1)?.cookie ?? '', '', `session ${session} starts clean`)
      }
      assert.deepEqual(
        h.kinds('torn_down_settle').map(e => e.detail?.cause),
        ['scope_revoked', 'scope_revoked'],
      )
    } finally {
      h.close()
    }
  })

  test('a round release mid-flight keeps the late round cookie out of the table', async () => {
    const h = harness()
    try {
      const held = h.send('/hold/sid/ROUND_VAL', { session: 'r9', csrfBind: true })
      await untilHeld(h, 1)
      assert.equal(h.broker.releaseRoundSessionJar(RUN, 'r9'), 1)
      h.release()
      await held
      assert.equal(h.jars(), 0)
      assert.equal(h.kinds('torn_down_settle')[0]?.detail?.cause, 'round_released')
    } finally {
      h.close()
    }
  })
})
