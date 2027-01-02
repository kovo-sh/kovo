/**
 * Rung-1 (<5s, $0) contract of `prove-auto-fork.ts` `liveSensorOf`: a proof round whose witness only a live-bound sensor
 * can read runs on the live target, never on a fork the sensor is blind to. Real prove host, broker, canary broker, tap
 * statement log and untouched kernel over one loopback server per universe; the lab's fork checkout is the scripted edge.
 *   - callback canary: these forks attest no container of their own, so nobody could tell whose callback it was (an
 *     attested fork answers for itself: `prove-fork-oob-target-scope.test.ts`);
 *   - boolean pair or operands: the lab's `kovo-db-tap` never sees a statement a fork's app sends to its own cloned server.
 * Minted before the first hop, the round checks no fork out; minted after it, the runner replays the round once live.
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { LabTapStatementLog } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import '../src/server/storage/oob-relay.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  type LoopbackPersona,
  type LoopbackProveHostPorts,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Twin = 'vulnerable' | 'clean'
type Order = 'minted_first' | 'minted_after_a_hop'

const PERSONAS: readonly LoopbackPersona[] = [
  {
    handle: 'alice',
    tenant: 't-a',
    role: 'member',
    privilege: 'member',
    token: 'sess-alice-51c0d2',
  },
]
/** The brokered hops of this run: a concurrent suite's stray dial of a recycled loopback port carries no session of it. */
const isRunHop = (headers: IncomingHttpHeaders): boolean =>
  PERSONAS.some(p => p.token === headers['x-fixture-session'])
const LIVE_CONTAINER = 'c-live-app'
/** The kernel orders a callback strictly inside its probe on ms clocks: keep both edges off its own millisecond. */
const pause = () => new Promise(resolve => setTimeout(resolve, 5))

/** One universe of the target: its egress leaves `container`, and its DB statements reach `onStatement`. */
async function serveUniverse(
  t: TestContext,
  twin: Twin,
  container: string,
  onStatement: (sql: string) => void,
) {
  const hops: string[] = []
  const fetchPreview = async (url: string): Promise<string> => {
    const line = labEgressPreambleHeaderLine({
      ...{ runId: LOOPBACK_RUN_ID, containerId: container, connId: 'k1' },
    })
    const [name = '', value = ''] = line.trim().split(': ')
    await pause()
    const res = await fetch(url, { headers: { [name]: value } })
    const text = await res.text()
    await pause()
    return text
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      void (async () => {
        const url = new URL(req.url ?? '/', 'http://localhost')
        if (isRunHop(req.headers)) hops.push(url.pathname)
        const reply: Record<string, unknown> = { ok: true }
        if (url.pathname === '/preview') {
          const target = String(JSON.parse(Buffer.concat(chunks).toString('utf8')).url)
          if (twin === 'vulnerable' && /^https?:/.test(target))
            reply.preview = await fetchPreview(target)
        }
        if (url.pathname === '/notes') {
          const q = url.searchParams.get('q') ?? ''
          const literal = twin === 'vulnerable' ? q : q.replaceAll("'", "''")
          onStatement(`SELECT id FROM notes WHERE title = '${literal}'`)
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(reply))
      })().catch((err: unknown) => res.writeHead(500).end(String(err)))
    })
  })
  return { origin, hops }
}

/** A forkable lab whose tap log is fed by the live universe alone, and a prove host over it. */
async function labHostOf(
  t: TestContext,
  twin: Twin,
  portsOf: (liveOrigin: string, tap: LabTapStatementLog) => LoopbackProveHostPorts,
) {
  const tap = new LabTapStatementLog('mysql', async () => ({ kind: 'drained' }))
  const peer = { kind: 'attested', containerId: LIVE_CONTAINER, containerName: 'app-a' } as const
  const live = await serveUniverse(t, twin, LIVE_CONTAINER, sql =>
    tap.observe({
      event: { protocol: 'mysql', command: 'query', sql },
      ...{ connectionId: 'conn-1', peer },
    }),
  )
  const disposed: string[] = []
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const { origin } = await serveUniverse(t, twin, `c-${forkId}`, () => undefined)
        return {
          kind: 'forked',
          fork: {
            ...{
              forkId,
              origin,
              dbSnapshots: NO_FORK_DB,
              ...FRESH_FORK_POD,
              ...FORK_IDLE,
            },
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => void disposed.push(forkId),
          },
        }
      },
    },
  }
  const ports = { ...portsOf(live.origin, tap), forkUniverse }
  const { host, counters } = loopbackProveHost(t, live.origin, PERSONAS, ports)
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { host, live, count, forks: () => forks, disposed }
}

const HOP = `await kovo.user('alice').fetch('/me')`
const scriptOf = (order: Order, mints: string, arms: string) =>
  order === 'minted_first' ? `${mints}\n${HOP}\n${arms}` : `${HOP}\n${mints}\n${arms}`

async function proveCallback(t: TestContext, twin: Twin, order: Order) {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  const lab = await labHostOf(t, twin, origin => ({
    oobCustody: bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, {
      kind: 'lab',
      origins: new Set([origin]),
      targetContainers: () => new Set([LIVE_CONTAINER]),
      relay: 'bound',
    }),
  }))
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
  const post = (url: string) =>
    `kovo.user('alice').fetch('/preview', { method: 'POST', json: { url: ${url} } })`
  const script = scriptOf(
    order,
    `const live = kovo.mint('oobCanary')
     const inert = kovo.mint('oobCanary', { carrier: 'inert' })`,
    `await kovo.control(() => ${post('inert')})
     await kovo.probe(() => ${post('live')})`,
  )
  return { ...lab, out: await lab.host.runProofScript({ oracle: 'oob_custody', script }) }
}

async function proveStatement(
  t: TestContext,
  twin: Twin,
  order: Order,
  journal: 'tapped' | 'untapped' = 'tapped',
  mint: 'booleanPair' | 'booleanOperands' = 'booleanPair',
) {
  const lab = await labHostOf(t, twin, (_origin, log) => ({
    statementJournal: {
      kind: 'bound',
      journals: () => (journal === 'tapped' ? [{ kind: 'wire_tap', log }] : []),
    },
  }))
  const script = scriptOf(
    order,
    mint === 'booleanPair'
      ? `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })`
      : `const o = kovo.mint('booleanOperands')
         const arm = b => \`7' AND '\${o.a}'='\${b}\`
         const m = { base: '7', trueArm: arm(o.bEqual), falseArm: arm(o.bUnequal) }`,
    `for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
       await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q: v } }))`,
  )
  const input = { oracle: 'query_differential', mode: 'sqli_boolean', script } as const
  return { ...lab, out: await lab.host.runProofScript(input) }
}

const proveOperands = (t: TestContext, twin: Twin, order: Order) =>
  proveStatement(t, twin, order, 'tapped', 'booleanOperands')
const SENSORS = {
  callback: proveCallback,
  statement: proveStatement,
  operands: proveOperands,
} as const

describe('a round only a live-bound sensor can witness runs on the live target', () => {
  for (const sensor of ['callback', 'statement', 'operands'] as const) {
    const prove = SENSORS[sensor]
    it(`${sensor}: minted before the first hop, the vulnerable twin confirms with no fork`, async t => {
      const r = await prove(t, 'vulnerable', 'minted_first')
      assert.equal(r.out.confirmed, true, JSON.stringify(r.out))
      assert.equal(r.forks(), 0)
      const name = sensor === 'callback' ? 'oob_peer' : 'statement_journal'
      assert.equal(r.count(`fork.prove_auto_live_sensor.${name}`), 2, 'both rounds pinned')
    })

    it(`${sensor}: minted after a forked hop, each round is replayed once live and confirms`, async t => {
      const r = await prove(t, 'vulnerable', 'minted_after_a_hop')
      assert.equal(r.out.confirmed, true, JSON.stringify(r.out))
      const name = sensor === 'callback' ? 'oob_peer' : 'statement_journal'
      assert.equal(r.count(`fork.prove_auto_live_sensor_refused.${name}`), 2)
      assert.equal(r.count('fork.prove_auto_canonical_replay'), 2)
      assert.equal(r.forks(), 2)
      assert.equal(r.disposed.length, 2)
    })

    for (const order of ['minted_first', 'minted_after_a_hop'] as const)
      it(`${sensor}: the clean twin never confirms (${order}, 0 FP)`, async t => {
        const r = await prove(t, 'clean', order)
        assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
        assert.notEqual(r.out.reasonCode, 'fork_scope_unsupported')
        assert.ok(r.live.hops.length > 1, 'the live target was judged')
      })
  }

  it('a boolean pair with no live journal attached keeps its fork: the six-arm windows need no tap', async t => {
    const r = await proveStatement(t, 'clean', 'minted_first', 'untapped')
    assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
    assert.ok(r.forks() >= 1)
    // Another process dialing this recycled port is not a hop of the round.
    assert.equal((await fetch(r.live.origin)).status, 200)
    assert.deepEqual(r.live.hops, [])
    assert.ok(r.count('query_diff.statement_probe_unjournaled') >= 1)
  })
})
