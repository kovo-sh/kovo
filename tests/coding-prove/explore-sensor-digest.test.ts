/**
 * An explore round's sensors (<5s, $0): `kovo.mint('oobCanary')` is a real callback URL of the run's broker, the host
 * reads what its sensors saw before any `afterEach` runs, and the model reads it in the round's output. The target is a
 * real loopback server; its clean twin never fetches. No explore round reaches the kernel or the process mint oracle.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type {
  ExploreSensorFacts,
  HostSensorDigest,
} from '../../src/server/core/ports/host-sensor-digest.ts'
import type { ExploreScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  renderExploreOutput,
  renderExploreRun,
} from '../../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { renderExploreSensors } from '../../src/server/engine/coding-swarm/kovo-run-explore-sensors.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import { defaultHostMintedOracle } from '../../src/server/proof-receipt.ts'
import '../../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../../src/server/verify/coding-prove/oob/carrier-mint.ts'
import {
  OOB_DIRECT_TARGET,
  type OobTargetScope,
} from '../../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'org_a', tenant: 'tenant-a', role: 'admin', token: 'sess-org-a-4b1f0c' },
]

const IMPORT = (url: string) =>
  `await kovo.user('org_a').fetch('/import', { method: 'POST', json: { url: ${url} } })`

/** A target that imports a posted URL (`vulnerable`) or only stores it, a real broker, and the real prove host. */
async function lab(
  t: TestContext,
  target: 'vulnerable' | 'never_fetches',
  scope: OobTargetScope = OOB_DIRECT_TARGET,
) {
  const received: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const { url } = JSON.parse(raw || '{}') as { url?: string }
      if (url !== undefined) received.push(url)
      const fetched =
        target === 'vulnerable' && url !== undefined
          ? fetch(url, { signal: AbortSignal.timeout(2_000) }).then(
              r => r.text(),
              () => '',
            )
          : Promise.resolve('')
      void fetched.then(() => {
        res.writeHead(202, { 'content-type': 'application/json' })
        res.end('{"queued":true}')
      })
    })
  })
  const broker = new CanaryBroker()
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const kernelCalls: string[] = []
  const kernel = new Proxy(
    { ...createKernel() },
    {
      get(real, key, self) {
        const member: unknown = Reflect.get(real, key, self)
        if (typeof member !== 'function') return member
        return (...args: unknown[]): unknown => {
          kernelCalls.push(String(key))
          return Reflect.apply(member, real, args)
        }
      },
    },
  )
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    kernel,
    oobCustody: bindBrokerOobCustody(broker, LOOPBACK_RUN_ID, origin, scope),
  })
  const explore = async (script: string) => {
    const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out
  }
  return { explore, received, counters, kernelCalls }
}

const oobOf = (out: ExploreScriptOutcome) => out.sensors?.digest.oob

/** How many entries each map and set of the process mint oracle holds. */
const oracleSizes = () =>
  Object.values(defaultHostMintedOracle).flatMap(v =>
    v instanceof Map || v instanceof Set ? [v.size] : [],
  )

describe('oobCanary in an explore round', () => {
  test('TP twin: it is a real callback URL, and its landed callback is shown on the exchange that carried it', async t => {
    const l = await lab(t, 'vulnerable')
    const out = await l.explore(IMPORT("kovo.mint('oobCanary')"))
    assert.match(l.received[0]!, /^http:\/\/127\.0\.0\.1:\d+\/r\//)
    const { exchangeId } = out.exchanges[0]!
    const oob = oobOf(out)
    assert.ok(oob?.kind === 'landed', JSON.stringify(oob))
    assert.deepEqual(
      oob.hits.map(h => h.exchangeId),
      [exchangeId],
    )
    const text = renderExploreRun('r1', out)
    assert.match(
      text,
      /^sensors \(.*an observation, not a proof\):\n {2}oob: callback landed for #1 \(/m,
    )
    assert.ok(!text.includes(l.received[0]!), 'the callback URL never leaves the host')
    assert.equal(l.counters.get('coding_prove.explore.sensor_digest_emitted'), 1)
  })

  test('clean twin: a target that never fetches, and a fetched inert control, show no landed callback', async t => {
    const quiet = await lab(t, 'never_fetches')
    const out = await quiet.explore(IMPORT("kovo.mint('oobCanary')"))
    assert.deepEqual(oobOf(out), { kind: 'minted_silent', liveCount: 1 })
    assert.match(
      renderExploreRun('r1', out),
      /no credited callback on 1 live oobCanary mint\(s\)$/m,
    )

    const fetching = await lab(t, 'vulnerable')
    const inert = await fetching.explore(IMPORT("kovo.mint('oobCanary', { carrier: 'inert' })"))
    assert.deepEqual(oobOf(inert), { kind: 'none' })
    assert.doesNotMatch(renderExploreRun('r1', inert), /sensors/)
  })

  test('the sensors are read before afterEach: a callback only the cleanup triggers is not shown', async t => {
    const l = await lab(t, 'vulnerable')
    const out = await l.explore(`
      const url = kovo.mint('oobCanary')
      afterEach(async () => { ${IMPORT('url')} })
    `)
    assert.equal(l.received.length, 1, 'the cleanup did reach the target')
    assert.deepEqual(oobOf(out), { kind: 'minted_silent', liveCount: 1 })
  })

  test('a callback from a peer that is not the live target is counted, never credited nor hidden', async t => {
    const l = await lab(t, 'vulnerable', {
      ...{ kind: 'lab', origins: new Set<string>(), relay: 'bound' },
      targetContainers: () => new Set(['c-target']),
    })
    const out = await l.explore(IMPORT("kovo.mint('oobCanary')"))
    assert.deepEqual(oobOf(out), { kind: 'minted_silent', liveCount: 1 })
    assert.ok(out.sensors!.unadmittedOobCallbacks > 0)
    assert.match(
      renderExploreRun('r1', out),
      /callback\(s\) came from a peer the host does not admit/,
    )
  })

  test('without a broker the mint stays an inert string and no sensor line appears', async t => {
    const { origin } = await listenDisposable(t, (_req, res) => void res.end('{}'))
    const { host } = loopbackProveHost(t, origin, PERSONAS)
    const out = await host.runExploreScript({ script: `kovo.mint('oobCanary')` })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(oobOf(out), { kind: 'none' })
    assert.doesNotMatch(renderExploreRun('r1', out), /sensors/)
  })
})

test('a landed callback stays an observation: no kernel call, no settled round, no process oracle entry', async t => {
  const l = await lab(t, 'vulnerable')
  const before = oracleSizes()
  assert.ok(before.length > 0)
  const out = await l.explore(IMPORT("kovo.mint('oobCanary')"))
  assert.equal(oobOf(out)?.kind, 'landed')
  assert.deepEqual(l.kernelCalls, [])
  assert.deepEqual(oracleSizes(), before)
  assert.equal(l.counters.get('coding_prove.sensors.digest_sealed'), undefined)
  for (const key of ['confirmed', 'receiptId', 'tier2'])
    assert.equal(Object.hasOwn(out, key), false, key)
})

describe('rendering', () => {
  const QUIET: HostSensorDigest = {
    oob: { kind: 'none' },
    browserExec: { kind: 'none' },
    fsSentinel: { kind: 'none' },
    dbDiff: { kind: 'none' },
  }
  const facts = (
    digest: Partial<HostSensorDigest>,
    oobCredit: ExploreSensorFacts['oobCredit'] = { kind: 'credited' },
  ): ExploreSensorFacts => ({
    ...{ digest: { ...QUIET, ...digest }, universe: 'fork', oobCredit, unadmittedOobCallbacks: 0 },
  })
  const lines = (f: ExploreSensorFacts) => renderExploreSensors(f, id => `#${id}`).slice(1)

  test('an unarmed round renders nothing; every armed sensor states what it saw', () => {
    assert.deepEqual(
      renderExploreSensors(undefined, id => id),
      [],
    )
    assert.deepEqual(
      renderExploreSensors(facts({}), id => id),
      [],
    )
    const seen: readonly [Partial<HostSensorDigest>, RegExp][] = [
      [{ oob: { kind: 'landed_unattributed' } }, /not exactly one exchange carried its token/],
      [{ browserExec: { kind: 'unobserved' } }, /read no page armed .*not evidence of silence/],
      [{ browserExec: { kind: 'minted_silent' } }, /no page executed/],
      [{ browserExec: { kind: 'fired', navigationIds: ['nav-1'] } }, /executed in nav-1/],
      [{ fsSentinel: { kind: 'planted' } }, /no response disclosed/],
      [
        { fsSentinel: { kind: 'landed', entries: 1 } },
        /1 dropped entry\(s\) carry the write nonce/,
      ],
      [{ fsSentinel: { kind: 'unexpected_entry', entries: 2 } }, /2 entry\(s\) .*none carrying/],
      [{ fsSentinel: { kind: 'disclosed', exchangeIds: ['2'] } }, /disclosed by #2/],
    ]
    for (const [digest, expected] of seen) {
      const [line, ...rest] = lines(facts(digest))
      assert.match(line ?? '', expected)
      assert.deepEqual(rest, [])
    }
  })

  test('silence is caveated exactly when the host could credit no callback', () => {
    const silent = { oob: { kind: 'minted_silent', liveCount: 1 } } as const
    const said = 'oob: no credited callback on 1 live oobCanary mint(s)'
    const uncredited = (reason: 'fork_no_egress_sink' | 'lab_relay_absent') =>
      lines(facts(silent, { kind: 'uncredited', reason }))
    assert.deepEqual(lines(facts(silent)), [`  ${said}`])
    assert.deepEqual(uncredited('fork_no_egress_sink'), [
      `  ${said} (this fork has no host egress sink: not evidence of silence)`,
    ])
    assert.deepEqual(uncredited('lab_relay_absent'), [
      `  ${said} (lab relay absent: not evidence of silence)`,
    ])
  })

  test('--json carries the raw sensor facts of an armed round only', () => {
    const doc = (sensors: ExploreSensorFacts) => {
      const plane = { hostDir: '/nonexistent', mountedAt: '/kovo-shared' }
      const out: ExploreScriptOutcome = {
        ...{ ok: true, exitCode: 0, consoleLines: [], notes: [], exchanges: [] },
        ...{ browserExchanges: 0, sensors },
      }
      const text = renderExploreOutput('r1', out, plane as never, true)
      return (JSON.parse(text) as { sensors?: unknown }).sensors
    }
    const armed = facts({ browserExec: { kind: 'fired', navigationIds: ['nav-1'] } })
    assert.deepEqual(doc(armed), armed)
    assert.equal(doc(facts({})), undefined)
  })
})
