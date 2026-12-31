/**
 * Whose callbacks an explore round on a lab fork credits (<5s, $0): the real `runExploreScript` over the real broker fork
 * dial, a real `CanaryBroker` and loopback servers for the live target, its fork and a second approved origin. Each server
 * fetches a posted URL as the containers a case names, under the host-signed preamble the lab's egress sink injects.
 *
 *   - The app or a sibling worker of the round's own fork lands, also once an explicit `kovo.fork()` is over.
 *   - Another fork or the live stack never answers for a forked exchange, and stays counted.
 *   - Without a sink that names the fork's senders, or without a lab relay, silence is said to prove nothing.
 *   - A hop of the same round to a second approved origin stays on the live target, whose containers answer for it.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { labEgressPreambleHeaderLine } from '../../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { requireCanonicalOrigin } from '../../src/server/core/ports/floor-and-load.ts'
import type { ForkOobPeers } from '../../src/server/core/ports/fork-oob-peers.ts'
import { renderExploreRun } from '../../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import type { LabForkPort } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import '../../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { forkUniverseOf } from '../helpers/coupon-fork-lab.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { boundForkUniverse, independentForks } from '../helpers/fork-db-ports.ts'
import { forkableAtS0 } from '../helpers/forkable-at-s0.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'org_a', tenant: 'tenant-a', role: 'admin', token: 'sess-org-a-4b1f0c' },
]

/** Full engine ids: fork A's app and its worker, another fork's app, and the live target's app. */
const [P1, S1, P2, LIVE] = ['a1', 'b2', 'c3', 'd4'].map(b => b.repeat(32)) as [
  string,
  string,
  string,
  string,
]
const FORK_A: ForkOobPeers = { kind: 'attested', containerIds: new Set([P1, S1]) }
const NO_SINK: ForkOobPeers = { kind: 'unattributed', reason: 'no_egress_sink' }

/** Fetch `url` the way container `containerId` reaches the broker through the lab's egress sink. */
async function callBackAs(containerId: string, url: string): Promise<void> {
  const attribution = {
    runId: LOOPBACK_RUN_ID,
    containerId,
    connId: randomBytes(8).toString('hex'),
  }
  const [name = '', value = ''] = labEgressPreambleHeaderLine(attribution).trim().split(': ')
  const res = await fetch(url, { headers: { [name]: value }, signal: AbortSignal.timeout(2_000) })
  await res.text()
}

/** An importer that queues a posted URL; the containers in `senders` have fetched it before it answers. */
async function importer(t: TestContext, senders: readonly string[]) {
  const received: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const { url } = JSON.parse(raw) as { url: string }
      received.push(url)
      void Promise.all(senders.map(id => callBackAs(id, url))).then(
        () => res.writeHead(202, { 'content-type': 'application/json' }).end('{"queued":true}'),
        () => res.writeHead(500).end(),
      )
    })
  })
  return { origin, received }
}

interface Case {
  /** The containers that fetch a URL posted to the round's fork. */
  readonly forkSenders: readonly string[]
  readonly oobPeers: ForkOobPeers
  readonly relay?: 'bound' | 'absent'
}

const importAt = (path: string, url = "kovo.mint('oobCanary')") =>
  `await kovo.user('org_a').fetch('${path}', { method: 'POST', json: { url: ${url} } })`

/** Run one explore script on a lab whose every fork is `forkSenders`' importer; the live stack fetches as {@link LIVE}. */
async function explore(
  t: TestContext,
  { forkSenders, oobPeers, relay = 'bound' }: Case,
  scriptOf: (secondOrigin: string) => string,
) {
  const [live, second, fork] = await Promise.all([
    importer(t, [LIVE]),
    importer(t, [LIVE]),
    importer(t, forkSenders),
  ])
  const broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const disposed: string[] = []
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const dispose = async () => void disposed.push('fork-a')
      const universe = forkUniverseOf('fork-a', fork.origin, dispose)
      return { kind: 'forked', fork: { ...universe, oobPeers } }
    }),
  }
  const { host } = loopbackProveHost(t, live.origin, PERSONAS, {
    allowedOrigins: [live.origin, second.origin].map(o => requireCanonicalOrigin(o)),
    forkUniverse: boundForkUniverse(port),
    oobCustody: bindBrokerOobCustody(broker, LOOPBACK_RUN_ID, live.origin, {
      ...{ kind: 'lab', origins: new Set([live.origin]), relay },
      targetContainers: () => new Set([LIVE]),
    }),
  })
  const out = await host.runExploreScript({ script: scriptOf(second.origin), timeoutMs: 4_000 })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  assert.ok(out.sensors !== undefined)
  assert.equal(out.sensors.universe, 'fork')
  assert.deepEqual(live.received, [], 'no hop of the round reached the live target')
  assert.deepEqual(disposed, ['fork-a'])
  return {
    ...{ sensors: out.sensors, ids: out.exchanges.map(e => e.exchangeId) },
    ...{ text: renderExploreRun('r1', out), atFork: fork.received, atSecond: second.received },
  }
}

const SILENT = { kind: 'minted_silent', liveCount: 1 } as const
const CREDITED = { kind: 'credited' } as const

describe('an explore round on a booted lab fork', () => {
  test("TP-1: the callback of the fork's app lands on the exchange that carried it", async t => {
    const r = await explore(t, { forkSenders: [P1], oobPeers: FORK_A }, () => importAt('/import'))
    assert.equal(r.atFork.length, 1)
    const { digest, oobCredit, unadmittedOobCallbacks } = r.sensors
    assert.ok(digest.oob.kind === 'landed', JSON.stringify(digest.oob))
    assert.deepEqual(
      digest.oob.hits.map(h => h.exchangeId),
      r.ids,
    )
    assert.deepEqual([oobCredit, unadmittedOobCallbacks], [CREDITED, 0])
    assert.match(r.text, /^ {2}oob: callback landed for #1 \(\w+\)$/m)
    assert.doesNotMatch(r.text, /not evidence of silence|does not admit/)
  })

  test("TP-2: a sibling worker's callback still lands once an explicit kovo.fork() is over", async t => {
    const script = `await kovo.fork(async () => { ${importAt('/import')} })`
    const r = await explore(t, { forkSenders: [S1], oobPeers: FORK_A }, () => script)
    assert.equal(r.atFork.length, 1)
    const { digest, oobCredit, unadmittedOobCallbacks } = r.sensors
    assert.ok(digest.oob.kind === 'landed', JSON.stringify(digest.oob))
    assert.deepEqual(
      digest.oob.hits.map(h => h.exchangeId),
      r.ids,
    )
    assert.deepEqual([oobCredit, unadmittedOobCallbacks], [CREDITED, 0])
  })

  for (const [who, stranger] of [
    ['another fork', P2],
    ['the live stack', LIVE],
  ] as const)
    test(`CT-1: a fork that never fetches is silent though ${who} hits its token`, async t => {
      const r = await explore(t, { forkSenders: [stranger], oobPeers: FORK_A }, () =>
        importAt('/import'),
      )
      assert.equal(r.atFork.length, 1)
      const { digest, oobCredit, unadmittedOobCallbacks } = r.sensors
      assert.deepEqual([digest.oob, oobCredit, unadmittedOobCallbacks], [SILENT, CREDITED, 1])
      assert.match(r.text, /^ {2}oob: no credited callback on 1 live oobCanary mint\(s\)$/m)
      assert.match(r.text, /1 callback\(s\) came from a peer the host does not admit/)
    })

  for (const [what, over, reason, said] of [
    [
      'a fork no sink names the senders of',
      { oobPeers: NO_SINK },
      'fork_no_egress_sink',
      'this fork has no host egress sink: not evidence of silence',
    ],
    [
      'a lab without a relay',
      { oobPeers: FORK_A, relay: 'absent' },
      'lab_relay_absent',
      'lab relay absent: not evidence of silence',
    ],
  ] as const)
    test(`CT-2: on ${what}, silence is no evidence and no peer is credited`, async t => {
      const quiet = await explore(t, { forkSenders: [], ...over }, () => importAt('/import'))
      const { digest, oobCredit, unadmittedOobCallbacks } = quiet.sensors
      assert.deepEqual(
        [digest.oob, oobCredit, unadmittedOobCallbacks],
        [SILENT, { kind: 'uncredited', reason }, 0],
      )
      assert.ok(quiet.text.includes(`on 1 live oobCanary mint(s) (${said})\n`), quiet.text)

      const called = await explore(t, { forkSenders: [P1], ...over }, () => importAt('/import'))
      assert.deepEqual(called.sensors.digest.oob, SILENT)
      assert.equal(called.sensors.unadmittedOobCallbacks, 1)
    })

  test('a hop to a second approved origin is answered by the live target, beside a forked one', async t => {
    const both = (second: string) => `${importAt('/import')}\n${importAt(`${second}/import`)}`
    const landed = await explore(t, { forkSenders: [P1], oobPeers: FORK_A }, both)
    assert.deepEqual([landed.atFork.length, landed.atSecond.length], [1, 1])
    const { oob } = landed.sensors.digest
    assert.ok(oob.kind === 'landed', JSON.stringify(oob))
    assert.deepEqual(
      oob.hits.map(h => h.exchangeId),
      landed.ids,
    )
    assert.equal(landed.sensors.unadmittedOobCallbacks, 0)

    // The live stack answers for the second hop alone, never for the forked one.
    const crossed = await explore(t, { forkSenders: [LIVE], oobPeers: FORK_A }, both)
    const split = crossed.sensors.digest.oob
    assert.ok(split.kind === 'landed', JSON.stringify(split))
    assert.deepEqual(
      split.hits.map(h => h.exchangeId),
      [crossed.ids[1]],
    )
    assert.equal(crossed.sensors.unadmittedOobCallbacks, 1)
  })
})
