/**
 * C99 M2 run-scoped jar purge (`JarPurgeScope`) over a real `RequestBroker` + in-process transport: an out-of-scope
 * deny for Run A purges only Run A's custody for that origin (`broker.session_jar.run_origin_purged`), a deny carrying
 * no run id purges only the `default` run, and run disposal never reaches a sibling run's jars.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  Grant,
  PublicAddress,
} from '../src/server/boundary/transport/broker.ts'
import { runScopeKey } from '../src/server/boundary/transport/broker-jar-scope.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://app.run-scoped-jar.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN_A = 'run-a-scoped-jar'
const RUN_B = 'run-b-scoped-jar'

interface Event {
  readonly runId: string | null
  readonly kind: string
  readonly detail: Record<string, unknown> | undefined
}

function harness() {
  const wire: Array<{ path: string; cookie: string }> = []
  const events: Event[] = []
  const denied = new Set<string>()
  const transport = async (
    url: URL,
    _a: unknown,
    _s: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    wire.push({ path: url.pathname, cookie })
    const [, verb, name, value] = url.pathname.split('/')
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (verb === 'set' && name && value)
      headers['set-cookie'] = `${name}=${value}; Path=/; Secure; HttpOnly`
    return { status: 200, headers, body: '{"ok":true}' }
  }
  const grantFor = (run: string): Grant => ({
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN && !denied.has(run),
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  })
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
    storage: {
      event: (runId: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
        void events.push({ runId, kind, detail }),
    } as never,
  })
  const send = (run: string | undefined, path: string) => {
    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      assignmentId: 'a1',
      session: 'jar',
      ...(run === undefined ? {} : { runId: run }),
    }
    return broker.executeHttp(req, grantFor(run ?? 'default'), AbortSignal.timeout(5_000))
  }
  const cookieSentBy = async (run: string | undefined): Promise<string> => {
    await send(run, '/plain')
    return wire.at(-1)?.cookie ?? ''
  }
  const purged = () => events.filter(e => e.kind === 'broker.session_jar.run_origin_purged')
  return { broker, send, cookieSentBy, denied, purged, close: () => broker.closeTransport() }
}

describe('C99 M2 run-scoped session-jar purge', () => {
  test('Run A out-of-scope deny purges only Run A custody; Run B jars stay intact', async () => {
    const h = harness()
    try {
      await h.send(RUN_A, '/set/sid/RUN_A_VAL')
      await h.send(RUN_B, '/set/sid/RUN_B_VAL')
      h.denied.add(RUN_A)
      await assert.rejects(h.send(RUN_A, '/plain'), BrokerDenied)
      h.denied.delete(RUN_A)

      assert.equal(await h.cookieSentBy(RUN_A), '', 'Run A origin custody was purged')
      assert.match(await h.cookieSentBy(RUN_B), /sid=RUN_B_VAL/, 'Run B jar rides on untouched')
      assert.equal(brokerRunStateCounts(h.broker, RUN_B).sessionJars, 1)
      const [event, ...rest] = h.purged()
      assert.equal(rest.length, 0)
      assert.equal(event?.runId, RUN_A)
      assert.deepEqual(event?.detail, {
        runId: RUN_A,
        origin: ORIGIN,
        jars: 1,
        cookies: 1,
        csrfTokens: 0,
      })
    } finally {
      h.close()
    }
  })

  test('a deny carrying no run id purges only the default run, never a named run', async () => {
    const h = harness()
    try {
      await h.send(undefined, '/set/sid/DEFAULT_VAL')
      await h.send(RUN_B, '/set/sid/RUN_B_VAL')
      h.denied.add('default')
      await assert.rejects(h.send(undefined, '/plain'), BrokerDenied)
      h.denied.delete('default')

      assert.equal(await h.cookieSentBy(undefined), '')
      assert.match(await h.cookieSentBy(RUN_B), /sid=RUN_B_VAL/)
      assert.equal(h.purged()[0]?.runId, null, 'default-run telemetry carries no run id')
    } finally {
      h.close()
    }
  })

  test('run disposal and revokeScope stay inside their run; shutdown spans every run', async () => {
    const h = harness()
    try {
      await h.send(RUN_A, '/set/sid/RUN_A_VAL')
      await h.send(RUN_B, '/set/sid/RUN_B_VAL')
      h.broker.revokeScope(RUN_A, 1)
      assert.equal(brokerRunStateCounts(h.broker, RUN_A).sessionJars, 0)
      assert.equal(
        brokerRunStateCounts(h.broker, RUN_B).sessionJars,
        1,
        'revokeScope never reaches Run B',
      )

      await h.send(RUN_A, '/set/sid/RUN_A_VAL')
      h.broker.purgeSessionJars({ kind: 'run', runId: runScopeKey(RUN_A) }, undefined)
      assert.equal(brokerRunStateCounts(h.broker, RUN_A).sessionJars, 0)
      assert.equal(
        brokerRunStateCounts(h.broker, RUN_B).sessionJars,
        1,
        'run purge never reaches Run B',
      )

      h.broker.purgeSessionJars({ kind: 'all_runs_shutdown' }, undefined)
      assert.equal(brokerRunStateCounts(h.broker, RUN_B).sessionJars, 0)
      assert.equal(h.purged().length, 0, 'only run_origin purges emit the origin telemetry')
    } finally {
      h.close()
    }
  })
})
