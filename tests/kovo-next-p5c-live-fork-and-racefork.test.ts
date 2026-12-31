/**
 * Rung-1 (<5s, $0) contract of KOVO-NEXT-P5C: live `kovo.fork()` / `kovo.sync` race twins over the run's lab fork universe
 * (`ProveHostCore.forkUniverse`, the `LabRunner.forkPortFor` shape), untouched kernels judging every round:
 *   (1) canonical-origin fork dial on the real broker: a fork hop keeps its canonical URL, `Host` and `Origin` while
 *       its socket dials the fork's loopback forwarder (`broker-fork-dial.ts`, canonical headers);
 *   (2) a `kovo.sync` `kovo.probe` race end to end through a real in-process seam + broker: each twin on its own fresh fork of `S_0`,
 *       stamped `freshStateId = fork:<forkId>`; the vulnerable check-then-act twin confirms, the clean twin never does,
 *       and the live target sees no race hop;
 *   (3) `kovo.fork` chain ablation isolation over a real prove host core + run fact log + kernel composite: the decoy
 *       runs on the probe fork right before its real hop, so a value-gated consumer confirms while a value-blind AND a
 *       state-gated value-blind clean twin never do (0 FP); the round's one fork is disposed;
 *   (4) fail closed: a fork round runs its whole wire on one fork — no fork universe, a non-HTTP plane after fork use, and
 *       entry after a live exchange all reject, a nested or second `kovo.fork` reuses the fork; straddling chains refuse.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  brokerForkDialOf,
  forkDialedWire,
} from '../src/server/boundary/transport/broker-fork-dial.ts'
import type { WireRequest } from '../src/server/boundary/transport/spi.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { forkableAtS0, remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { processHostOrderClock } from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  appendChainHop,
  bindChainValueFromHop,
  declareRoundChain,
} from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import { chainPlaneBindPortsOf } from '../src/server/verify/coding-prove/prove-chain-plane-capture.ts'
import { settleChainReceipt } from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  assertCanonicalUniverse,
  chainForkScopeRefusalOf,
  forkFreshStateOf,
  releaseRoundFork,
  runInFork,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import {
  bindRecordedEvidence,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { boundForkUniverse, independentForks } from './helpers/fork-db-ports.ts'
import {
  assertRacedForks,
  couponApp,
  couponForkPort,
  forkUniverseOf,
  listen,
  MEMBER,
  RACE_TWINS,
} from './helpers/coupon-fork-lab.ts'
import {
  activeDialOf,
  UNREAD_FORK_SESSION,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

describe('P5C canonical-origin fork dial on the broker', () => {
  const logical = 'http://127.0.0.1:4100'
  const wire = (headers?: Record<string, string>): WireRequest => ({
    protocol: 'h1',
    url: new URL(`${logical}/api/x?y=1`),
    address: { address: '127.0.0.1', family: 4 },
    deadline: new AbortController().signal,
    auditOrigin: logical,
    // Never dialed here: only the fork dial reads this wire.
    admitted: { hop: { dial: { kind: 'fork' } } } as unknown as WireRequest['admitted'],
    options: headers ? { method: 'POST', headers } : { method: 'GET' },
  })
  const dial = {
    forkId: 'kovo_fork_00000000000000a1',
    loopbackOrigin: 'http://127.0.0.1:4200',
    canonicalOrigin: logical,
    s0Epoch: null,
    templateId: null,
  }

  it('dials the fork forwarder while Host / Origin / Referer stay canonical', () => {
    const fork = brokerForkDialOf({ origin: logical, forkDial: dial })
    assert.ok(fork)
    const headers = { Origin: logical, Referer: `${logical}/form`, Cookie: 'sid=1' }
    const out = forkDialedWire(wire(headers), fork)
    assert.ok(out && out.protocol === 'h1')
    assert.equal(out.url.href, 'http://127.0.0.1:4200/api/x?y=1')
    assert.deepEqual(out.options.headers, { ...headers, Host: '127.0.0.1:4100' })
    // A header-less hop still gets its canonical Host pinned (the transport would default it to the dialed authority).
    const bare = forkDialedWire(wire(), fork)
    assert.ok(bare && bare.protocol === 'h1')
    assert.deepEqual(bare.options.headers, { Host: '127.0.0.1:4100' })
  })

  it('no fork dial is the canonical dial; one off loopback or addressed at its forwarder is refused', () => {
    assert.equal(brokerForkDialOf({ origin: logical }), null)
    for (const over of [
      { loopbackOrigin: 'http://10.0.0.7:4200' },
      { loopbackOrigin: 'http://localhost:4200' },
      { loopbackOrigin: 'https://127.0.0.1:4200' },
      { loopbackOrigin: 'http://[::1]:4200' },
      { loopbackOrigin: logical },
    ])
      assert.throws(
        () => brokerForkDialOf({ origin: logical, forkDial: { ...dial, ...over } }),
        /Fork dial refused/,
        over.loopbackOrigin,
      )
    for (const canonicalOrigin of [
      'http://app-a.test:4100',
      'https://127.0.0.1:4100',
      'http://localhost:4200',
    ])
      assert.throws(
        () => brokerForkDialOf({ origin: canonicalOrigin, forkDial: { ...dial, canonicalOrigin } }),
        /needs a loopback canonical origin/,
        canonicalOrigin,
      )
    // A target on port 80 names no port: its hop is dialed at the forwarder and keeps the canonical `Host`.
    const unsaidPort = 'http://127.0.0.1'
    const onDefault = brokerForkDialOf({
      origin: unsaidPort,
      forkDial: { ...dial, canonicalOrigin: unsaidPort },
    })!
    const dialed = forkDialedWire({ ...wire(), url: new URL(`${unsaidPort}/api/x`) }, onDefault)!
    assert.equal(dialed.url.href, 'http://127.0.0.1:4200/api/x')
    assert.equal(dialed.options.headers?.['Host'], '127.0.0.1')
    const fork = brokerForkDialOf({ origin: logical, forkDial: dial })!
    const direct: WireRequest = { ...wire(), url: new URL('http://127.0.0.1:4200/api/x') }
    assert.throws(() => forkDialedWire(direct, fork), /not addressable/)
  })
})

describe('P5C a kovo.sync probe race through a real seam + broker (kernel judges)', () => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    it(`${twin} twin ${twin === 'vulnerable' ? 'confirms' : 'never confirms (0 FP)'} on two fresh forks`, async t => {
      const liveLog: string[] = []
      let canonical = ''
      const live = await listen(
        t,
        couponApp(twin, () => canonical, liveLog),
      )
      canonical = new URL(live.origin).host
      const forks = couponForkPort(t, twin, () => canonical)
      const rt = await createSeamScanRuntime({
        target: live.origin,
        personas: MEMBER,
        forkUniverse: boundForkUniverse(forks.port),
      })
      t.after(() => rt.dispose())
      const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script: RACE_TWINS })
      assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
      if (twin === 'clean')
        assert.match(out.reasonCode ?? '', /serial_twin_race_parallel_within_limit/)
      // One fork per twin and one that met the race per settled round, distinct and all disposed; each served the SAME
      // S_0 code, yet the twins settle as distinct fresh states (fork:<forkId>): a served-value identity alone would read as one shared state.
      const { checkouts } = forks.ledger
      assertRacedForks(forks.ledger)
      assert.equal(new Set(checkouts).size, checkouts.length)
      assert.deepEqual([...forks.ledger.disposed].sort(), [...checkouts].sort())
      assert.equal(
        liveLog.filter(l => l !== 'GET /').length,
        0,
        `live target untouched: ${liveLog.join(',')}`,
      )
    })
  }

  it('twins of a run bound to no lab run in order on the live target (each setup serves a new code)', async t => {
    const liveLog: string[] = []
    const live = await listen(
      t,
      couponApp('vulnerable', () => canonicalOf(live.origin), liveLog),
    )
    const forkUniverse = remoteForkUniverse()
    const rt = await createSeamScanRuntime({ target: live.origin, personas: MEMBER, forkUniverse })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script: RACE_TWINS })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(liveLog.includes('POST /redeem'), liveLog.join(','))
  })

  for (const lab of ['checkout_throws', 'refuses_after_forking'] as const)
    it(`twins on a forkable lab whose checkout fails (${lab}) never write to the live target`, async t => {
      const liveLog: string[] = []
      const live = await listen(
        t,
        couponApp('vulnerable', () => canonicalOf(live.origin), liveLog),
      )
      const { port } = couponForkPort(t, 'vulnerable', () => canonicalOf(live.origin))
      let calls = 0
      const flaky: LabForkPort = {
        ...port,
        fork: async (signal, need) => {
          if (lab === 'checkout_throws') throw new Error('container start failed')
          if (++calls === 1) return port.fork(signal, need)
          return { kind: 'unavailable', reason: 'run_disposed' }
        },
      }
      const rt = await createSeamScanRuntime({
        target: live.origin,
        personas: MEMBER,
        forkUniverse: boundForkUniverse(flaky),
      })
      t.after(() => rt.dispose())
      const prove = () =>
        rt.kernel.runProofScript({ oracle: 'serial_twin_race', script: RACE_TWINS })
      // `refuses_after_forking`: the first proof forks once, then the second one's first checkout is already refused.
      for (const out of [await prove(), await prove()]) {
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.reasonCode, 'fork_unavailable', JSON.stringify(out))
      }
      assert.deepEqual(
        liveLog.filter(l => l.startsWith('POST')),
        [],
      )
    })
})

const canonicalOf = (origin: string) => new URL(origin).host

// ---------------------------------------------------------------------------------------------------------------
// kovo.fork chain ablation isolation (real prove host core, run fact log, kernel composite)
// ---------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4319'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])
const REJECTED: RoundExecutionResult = Object.freeze({
  confirmed: false,
  reasonCode: 'cross_surface_pivot_requires_composite_dag',
  failedStage: 'terminal_impact',
  hint: 'single-hop rejection',
})

/**
 * `/issue` mints a token in its universe; `/act?token=`: `gated` serves only a token its own universe issued
 * (value-causal), `blind` any token (value-blind clean twin), `state_gated` any token once its universe issued one
 * (state-gated value-blind clean twin: only a decoy sent in the universe that served `/issue` tells it apart).
 */
type ActMode = 'gated' | 'blind' | 'state_gated'

function chainHarness(act: ActMode, forkUniverse: 'bound' | 'unavailable' = 'bound') {
  const clock = processHostOrderClock()
  const factLog = new HostFactLog({ runId: 'p5c', orderClock: clock })
  let wall = 0
  const tick = () => (wall = Math.max(Date.now(), wall + 1))
  const universes = new Map<string, { issued: string[]; hits: string[] }>([
    ['live', { issued: [], hits: [] }],
  ])
  const forks = { checkouts: [] as string[], disposed: [] as string[] }
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      universes.set(forkId, { issued: [], hits: [] })
      forks.checkouts.push(forkId)
      const origin = `http://127.0.0.1:${41000 + forks.checkouts.length}`
      return {
        kind: 'forked',
        fork: forkUniverseOf(forkId, origin, async () => void forks.disposed.push(forkId)),
      }
    }),
  }
  let seq = 0
  const counters: string[] = []
  const send: CodingProveHostOptions['send'] = async (persona, req, _signal, custody) => {
    const url = new URL(req.url)
    assert.equal(url.origin, ORIGIN, 'every hop keeps its canonical URL')
    const universe = universes.get(req.forkDial?.forkId ?? 'live')
    assert.ok(universe, `dialed a live universe (${req.forkDial?.forkId ?? 'live'})`)
    const startedAt = tick()
    const token = url.searchParams.get('token')
    universe.hits.push(`${url.pathname}${token ? `:${token}` : ''}`)
    let [status, body] = [404, '{"error":"not_found"}']
    if (url.pathname === '/issue') {
      const issued = randomBytes(16).toString('hex')
      universe.issued.push(issued)
      ;[status, body] = [200, JSON.stringify({ token: issued })]
    } else if (url.pathname === '/act') {
      const ok =
        act === 'blind' ||
        (act === 'state_gated' && universe.issued.length > 0) ||
        (token !== null && universe.issued.includes(token))
      ;[status, body] = ok ? [200, '{"done":true}'] : [403, '{"error":"forbidden"}']
    }
    const exchangeId = `p5c:x${++seq}`
    const method = (req.method ?? 'GET').toUpperCase()
    const pathAndQuery = `${url.pathname}${url.search}`
    const authed = PERSONAS.some(p => p.id === persona)
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      ...{ exchangeId, method, url: url.href, origin: url.origin, pathAndQuery, status },
      requestHeaders: {
        ...(req.headers ?? {}),
        ...(authed ? { authorization: `Bearer unit-${persona}` } : {}),
      },
      rawRequestBody: req.body ?? null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: authed ? persona : null,
      actorTenant: authed ? 't-a' : null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      startedAt,
      endedAt: tick(),
    })
    return {
      status,
      headers: { 'content-type': 'application/json', 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(recording.evidence)
  const universePort: ProveForkUniversePort =
    forkUniverse === 'bound'
      ? boundForkUniverse(port)
      : { kind: 'unavailable', reason: 'test_no_lab_fork' }
  const core = buildProveHostCore({
    ...ports,
    forkUniverse: universePort,
    runId: 'p5c',
    targetOrigin: ORIGIN,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { core, state, universes, forks, counters }
}

type ChainHarness = ReturnType<typeof chainHarness>

const hop = (h: ChainHarness, url: string, persona = 'alice') =>
  dispatchExchange(h.core, h.state, persona, { url, method: 'GET' })

/** An anonymous issue (bind `/token`), then alice acts on it: one value edge whose consumer's decoy runs first. */
async function issueThenAct(h: ChainHarness) {
  const issued = await hop(h, '/issue', 'anonymous')
  appendChainHop(h.state, issued)
  const ports = { maskMinted: (t: string) => t, plane: chainPlaneBindPortsOf(h.core, h.state) }
  const token = bindChainValueFromHop(h.state, issued, '/token', undefined, ports)
  appendChainHop(h.state, await hop(h, `/act?token=${token}`))
}

/** The same chain inside `kovo.fork` (the sandbox's call trampoline is a direct call here). */
async function forkedChain(h: ChainHarness) {
  declareRoundChain(h.state, [], () => {})
  await runInFork(
    h.core,
    h.state,
    () => issueThenAct(h),
    fn => Promise.resolve(fn()),
  )
  // The round's end (`runIsolatedRound`): the probe fork outlives its scope for the settlement, never the round.
  await releaseRoundFork(h.state, h.core)
}

describe('P5C kovo.fork chain ablation (paired vulnerable / clean twins)', () => {
  it('a value-gated consumer confirms; its decoy ran on the probe fork, right before the real hop', async () => {
    const h = chainHarness('gated')
    await forkedChain(h)
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
    const [probe] = h.forks.checkouts
    assert.ok(probe && h.forks.checkouts.length === 1, 'the decoy checks no second fork out')
    assert.deepEqual(h.forks.disposed, [probe])
    const { hits, issued } = h.universes.get(probe)!
    assert.equal(hits.length, 3, hits.join(','))
    assert.equal(hits[0], '/issue')
    assert.match(hits[1]!, /^\/act:/)
    assert.notEqual(hits[1], `/act:${issued[0]}`, 'the decoy goes first, without the chain value')
    assert.equal(hits[2], `/act:${issued[0]}`)
    assert.equal(h.universes.get('live')!.hits.length, 0, 'the live target saw no chain hop')
    const scopes = h.state.fork.scopes
    assert.deepEqual(
      scopes.map(s => [s.role, s.forkId]),
      Array(3).fill(['probe', probe]),
    )
  })

  for (const act of ['blind', 'state_gated'] as const) {
    it(`a ${act} clean twin never confirms (0 FP)`, async () => {
      const h = chainHarness(act)
      await forkedChain(h)
      const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
      assert.equal(out.confirmed, false, out.hint ?? '')
      assert.ok(h.counters.includes('coding_prove.chain_ablation_sent'))
    })
  }

  it('a round that already touched the live target cannot enter a fork; a straddling chain refuses', async () => {
    const h = chainHarness('gated')
    declareRoundChain(h.state, [], () => {})
    // A live-only plane ran first: the round is pinned to the live target.
    assertCanonicalUniverse(h.state, 'kovo.ws')
    appendChainHop(h.state, await hop(h, '/issue', 'anonymous'))
    await assert.rejects(
      runInFork(
        h.core,
        h.state,
        () => 1,
        fn => Promise.resolve(fn()),
      ),
      /fork_scope_unsupported/,
    )
    assert.equal(h.forks.checkouts.length, 0)
    const probe = (exchangeId: string, forkId = 'p1') => ({
      exchangeId,
      forkId,
      role: 'probe' as const,
      s0Epoch: null,
      session: UNREAD_FORK_SESSION,
    })
    const ids = ['a', 'b']
    assert.equal(chainForkScopeRefusalOf([], ids, ['d']), null)
    assert.equal(chainForkScopeRefusalOf([probe('a'), probe('b'), probe('d')], ids, ['d']), null)
    const race = {
      ...{ exchangeId: 'a', forkId: 'r1', role: 'race_parallel' as const },
      s0Epoch: null,
      session: UNREAD_FORK_SESSION,
    }
    for (const [split, hops, decoys] of [
      [[probe('b')], ids, []],
      [[probe('a'), probe('b', 'p2')], ids, []],
      [[probe('d')], ['a'], ['d']],
      [[probe('a')], ['a'], ['d']],
      [[probe('a'), probe('d', 'p2')], ['a'], ['d']],
      [[race], ['a'], []],
    ] as const)
      assert.match(chainForkScopeRefusalOf(split, hops, decoys) ?? '', /one probe fork/)
  })
})

describe('P5C fail-closed fork scope', () => {
  it('no fork universe and a non-HTTP plane inside a fork reject; a nested or second kovo.fork reuses the fork', async () => {
    const off = chainHarness('gated', 'unavailable')
    await assert.rejects(
      runInFork(
        off.core,
        off.state,
        () => 1,
        fn => Promise.resolve(fn()),
      ),
      (err: Error & { reasonCode?: string }) => err.reasonCode === 'fork_unavailable',
    )
    const h = chainHarness('gated')
    const inner = await runInFork(
      h.core,
      h.state,
      async () => {
        assert.throws(() => assertCanonicalUniverse(h.state, 'kovo.ws'), /fork_scope_unsupported/)
        const nested = await runInFork(
          h.core,
          h.state,
          () => 2,
          fn => Promise.resolve(fn()),
        )
        assert.equal(nested, 2)
        return 'done'
      },
      fn => Promise.resolve(fn()),
    )
    assert.equal(inner, 'done')
    assert.equal(h.forks.checkouts.length, 1)
    assert.deepEqual(h.forks.disposed, [], 'held for the settlement')
    assert.equal(activeDialOf(h.state.fork).kind, 'fork', 'later hops stay on the round fork')
    assert.throws(() => assertCanonicalUniverse(h.state, 'kovo.ws'), /fork_scope_unsupported/)
    await hop(h, '/issue', 'anonymous')
    const second = await runInFork(
      h.core,
      h.state,
      () => 3,
      fn => Promise.resolve(fn()),
    )
    assert.equal(second, 3)
    assert.equal(h.forks.checkouts.length, 1)
    assert.equal(h.universes.get('live')!.hits.length, 0)
    await releaseRoundFork(h.state, h.core)
    await releaseRoundFork(h.state, h.core)
    assert.deepEqual(h.forks.disposed, h.forks.checkouts, 'disposed once, with the round')
    await assert.rejects(hop(h, '/issue', 'anonymous'), /fork_scope_unsupported/)
  })

  it('a race run straddling universes or twins binds no fork fresh state', () => {
    const scopes = [
      { exchangeId: 'a', forkId: 'f1', role: 'race_parallel' as const },
      { exchangeId: 'b', forkId: 'f1', role: 'race_parallel' as const },
      { exchangeId: 'c', forkId: 'f2', role: 'race_serial' as const },
    ].map(s => ({ ...s, s0Epoch: null, session: UNREAD_FORK_SESSION }))
    const run = (...ids: string[]) => ids.map(exchangeId => ({ exchangeId }))
    assert.deepEqual(forkFreshStateOf(scopes, run('a', 'b')), {
      kind: 'forked',
      freshStateId: 'fork:f1',
    })
    assert.deepEqual(forkFreshStateOf(scopes, run('a', 'c')), { kind: 'split' })
    assert.deepEqual(forkFreshStateOf(scopes, run('a', 'x')), { kind: 'split' })
    assert.deepEqual(forkFreshStateOf(scopes, run('x', 'y')), { kind: 'unforked' })
  })
})
