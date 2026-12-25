/**
 * Rung-1 (<5s, $0) contract of KOVO-NEXT-P5C: live `kovo.fork()` / `kovo.prove({ twins })` over the run's lab fork universe
 * (`ProveHostCore.forkUniverse`, the `LabRunner.forkPortFor` shape), untouched kernels judging every round:
 *   (1) canonical-origin fork dial on the real broker: a fork hop keeps its canonical URL, `Host` and `Origin` while
 *       its socket dials the fork's loopback forwarder (`exchangeOriginRemapOf`, `preserve_logical`);
 *   (2) `kovo.prove({ twins: 'race' })` end to end through a real in-process seam + broker: each twin on its own fresh fork of `S_0`,
 *       stamped `freshStateId = fork:<forkId>`; the vulnerable check-then-act twin confirms, the clean twin never does,
 *       and the live target sees no race hop;
 *   (3) `kovo.fork` chain ablation isolation over a real prove host core + run fact log + kernel composite: the decoy
 *       runs on a sibling fork that replays the probe fork's earlier hops, so a value-gated consumer confirms while a
 *       value-blind AND a state-gated value-blind clean twin never do (0 FP); a diverged replay refuses the chain; the
 *       decoy never reaches the probe universe; every fork is disposed;
 *   (4) fail closed: a fork round runs its whole wire on one fork — no fork universe, a non-HTTP plane after fork use, and
 *       entry after a live exchange all reject, a nested or second `kovo.fork` reuses the fork; straddling chains refuse.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { exchangeOriginRemapOf } from '../src/server/boundary/transport/broker-origin-remap.ts'
import type { WireRequest } from '../src/server/boundary/transport/spi.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { forkableAtS0, remoteForkUniverse } from './helpers/forkable-at-s0.ts'
import type {
  LabForkPort,
  LabForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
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
import { boundForkUniverse, pooledFork } from './helpers/fork-db-ports.ts'
import { activeDialOf } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

type Twin = 'vulnerable' | 'clean'

/** One fake fork checkout: a host-minted id, a loopback origin and its teardown (the `LabForkUniverse` shape). */
function forkUniverseOf(
  forkId: string,
  origin: string,
  dispose: () => Promise<void>,
): LabForkUniverse {
  const connection = {
    engine: 'sqlite',
    container: `kovo-lab-fork-${forkId}`,
    file: `/data/${forkId}.db`,
  } as const
  return pooledFork(
    {
      forkId,
      backend: 'sqlite_tmpfs',
      origin,
      containerName: connection.container,
      fsSentinel: { kind: 'not_mounted' },
      connections: [connection],
    },
    dispose,
  )
}

describe('P5C canonical-origin fork dial on the broker', () => {
  const logical = 'http://127.0.0.1:4100'
  const wire = (headers?: Record<string, string>): WireRequest => ({
    protocol: 'h1',
    url: new URL(`${logical}/api/x?y=1`),
    address: { address: '127.0.0.1', family: 4 },
    deadline: new AbortController().signal,
    auditOrigin: logical,
    // Never dialed here: only the remap reads this wire.
    admitted: { hop: { dial: { kind: 'fork' } } } as unknown as WireRequest['admitted'],
    options: headers ? { method: 'POST', headers } : { method: 'GET' },
  })
  const dial = {
    forkId: 'kovo_fork_00000000000000a1',
    loopbackOrigin: 'http://127.0.0.1:4200',
    canonicalOrigin: logical,
  }

  it('dials the fork forwarder while Host / Origin / Referer stay canonical', () => {
    const remap = exchangeOriginRemapOf(undefined, { origin: logical, forkDial: dial })
    assert.ok(remap)
    const headers = { Origin: logical, Referer: `${logical}/form`, Cookie: 'sid=1' }
    const out = remap.remapWire(wire(headers))
    assert.ok(out && out.protocol === 'h1')
    assert.equal(out.url.href, 'http://127.0.0.1:4200/api/x?y=1')
    assert.deepEqual(out.options.headers, { ...headers, Host: '127.0.0.1:4100' })
    // A header-less hop still gets its canonical Host pinned (the transport would default it to the dialed authority).
    const bare = remap.remapWire(wire())
    assert.ok(bare && bare.protocol === 'h1')
    assert.deepEqual(bare.options.headers, { Host: '127.0.0.1:4100' })
  })

  it('no fork dial keeps the grant remap; a fork dial beside a grant remap or off loopback is refused', () => {
    assert.equal(exchangeOriginRemapOf(undefined, { origin: logical }), undefined)
    const grant = exchangeOriginRemapOf(undefined, { origin: logical, forkDial: dial })
    assert.throws(
      () => exchangeOriginRemapOf(grant, { origin: logical, forkDial: dial }),
      /Fork dial refused/,
    )
    const remote = { ...dial, loopbackOrigin: 'http://10.0.0.7:4200' }
    assert.throws(
      () => exchangeOriginRemapOf(undefined, { origin: logical, forkDial: remote }),
      /loopback/,
    )
    const fork = exchangeOriginRemapOf(undefined, { origin: logical, forkDial: dial })!
    const direct: WireRequest = { ...wire(), url: new URL('http://127.0.0.1:4200/api/x') }
    assert.throws(() => fork.remapWire(direct), /not addressable/)
  })
})

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** One coupon universe: `vulnerable` checks-then-sets the redeemed flag across an await. Codes are `S_0`-seeded. */
function couponApp(twin: Twin, canonicalHost: () => string, log: string[]) {
  const coupons = new Map<string, { balance: number; redeemed: boolean }>()
  let minted = 0
  return async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    // The fork serves the canonical virtual host only: a dial that leaked the forwarder authority is misrouted.
    if (req.headers.host !== canonicalHost()) return json(res, 421, { error: 'misdirected' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    log.push(`${req.method} ${url.pathname}`)
    if (req.method === 'POST' && url.pathname === '/coupons') {
      // Deterministic per universe: every fresh fork of S_0 serves the SAME first code (only the fork tells twins apart).
      const code = `cpn-s0-seeded-${String(++minted).padStart(6, '0')}`
      coupons.set(code, { balance: 100, redeemed: false })
      return json(res, 201, { code })
    }
    if (url.pathname === '/coupon') {
      const c = coupons.get(url.searchParams.get('code') ?? '')
      return c ? json(res, 200, { coupon: { balance: c.balance } }) : json(res, 404, {})
    }
    if (req.method === 'POST' && url.pathname === '/redeem') {
      const c = coupons.get(String((JSON.parse(raw) as { code: unknown }).code))
      if (!c) return json(res, 404, {})
      const seen = c.redeemed
      if (twin === 'clean') c.redeemed = true
      await sleep(25)
      if (seen) return json(res, 409, { error: 'already_redeemed' })
      c.redeemed = true
      c.balance -= 10
      return json(res, 200, { ok: true })
    }
    return json(res, 404, {})
  }
}

type Handler = ReturnType<typeof couponApp>

async function listen(t: Pick<TestContext, 'after'>, handle: Handler) {
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => void handle(req, res, raw).catch(() => json(res, 500, {})))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  let closing: Promise<void> | null = null
  const close = () =>
    (closing ??= new Promise<void>(r => {
      server.close(() => r())
      server.closeAllConnections()
    }))
  t.after(close)
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

/** A loopback fork universe port: every `fork()` boots a fresh coupon universe (`S_0`) on its own forwarder origin. */
function couponForkPort(t: Pick<TestContext, 'after'>, twin: Twin, canonicalHost: () => string) {
  const ledger = {
    checkouts: [] as string[],
    disposed: [] as string[],
    logs: new Map<string, string[]>(),
  }
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const log: string[] = []
      ledger.logs.set(forkId, log)
      const server = await listen(t, couponApp(twin, canonicalHost, log))
      ledger.checkouts.push(forkId)
      const dispose = async () => {
        ledger.disposed.push(forkId)
        await server.close()
      }
      return { kind: 'forked', fork: forkUniverseOf(forkId, server.origin, dispose) }
    },
  }
  return { port, ledger }
}

const RACE_TWINS = `
  kovo.bind({ params: { statePath: '/coupon/balance' } })
  const principal = kovo.personas.find(p => p.authenticated)
  const read = c => kovo.http(principal.id, '/coupon?code=' + c.code)
  const redeem = c => () => kovo.http(principal.id, '/redeem', { method: 'POST', json: { code: c.code } })
  await kovo.prove({
    twins: 'race',
    setup: () => kovo.http(principal.id, '/coupons', { method: 'POST', json: {} }).then(r => r.json()),
    before: read,
    probe: c => kovo.sync([redeem(c), redeem(c), redeem(c)]),
    after: read,
  })
`
const MEMBER = {
  member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-1' } },
}

describe("P5C kovo.prove({ twins: 'race' }) through a real seam + broker (kernel judges)", () => {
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
      // Two distinct fresh forks per settled round, all disposed; each served the SAME S_0 code, yet the twins settle
      // as distinct fresh states (fork:<forkId>): a served-value identity alone would read as one shared state.
      const { checkouts } = forks.ledger
      assert.ok(checkouts.length >= 2 && checkouts.length % 2 === 0, checkouts.join(','))
      assert.equal(new Set(checkouts).size, checkouts.length)
      assert.deepEqual([...forks.ledger.disposed].sort(), [...checkouts].sort())
      for (const id of forks.ledger.checkouts)
        assert.ok(forks.ledger.logs.get(id)!.includes('POST /redeem'))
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
        fork: async signal => {
          if (lab === 'checkout_throws') throw new Error('container start failed')
          if (++calls === 1) return port.fork(signal)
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
 * (state-gated value-blind clean twin: only a sibling that replayed `/issue` tells it apart). `flaky_issue`: `/issue`
 * answers 200 once per process, 409 after (a sibling replay diverges).
 */
type ActMode = 'gated' | 'blind' | 'state_gated' | 'flaky_issue'

function chainHarness(act: ActMode, forkUniverse: 'bound' | 'unavailable' = 'bound') {
  const clock = processHostOrderClock()
  const factLog = new HostFactLog({ runId: 'p5c', orderClock: clock })
  let wall = 0
  const tick = () => (wall = Math.max(Date.now(), wall + 1))
  const universes = new Map<string, { issued: string[]; hits: string[] }>([
    ['live', { issued: [], hits: [] }],
  ])
  const forks = { checkouts: [] as string[], disposed: [] as string[] }
  let issues = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      universes.set(forkId, { issued: [], hits: [] })
      forks.checkouts.push(forkId)
      const origin = `http://127.0.0.1:${41000 + forks.checkouts.length}`
      return {
        kind: 'forked',
        fork: forkUniverseOf(forkId, origin, async () => void forks.disposed.push(forkId)),
      }
    },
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
      if (act === 'flaky_issue' && issues++ > 0) [status, body] = [409, '{"error":"busy"}']
      else {
        const issued = randomBytes(16).toString('hex')
        universe.issued.push(issued)
        ;[status, body] = [200, JSON.stringify({ token: issued })]
      }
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

describe('P5C kovo.fork chain ablation isolation (paired vulnerable / clean twins)', () => {
  it('a value-gated consumer confirms; its decoy ran on a replayed sibling, never on the probe fork', async () => {
    const h = chainHarness('gated')
    await forkedChain(h)
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, true, `${out.hint ?? ''} ${h.counters.join(',')}`)
    const [probe, sibling] = h.forks.checkouts
    assert.ok(probe && sibling && h.forks.checkouts.length === 2)
    assert.deepEqual([...h.forks.disposed].sort(), [...h.forks.checkouts].sort())
    const probeHits = h.universes.get(probe)!.hits
    const siblingHits = h.universes.get(sibling)!.hits
    assert.equal(probeHits.length, 2, `probe universe: real hops only (${probeHits.join(',')})`)
    assert.equal(siblingHits[0], '/issue', 'the sibling replays the earlier probe-fork hop first')
    assert.equal(siblingHits.length, 2)
    assert.equal(h.universes.get('live')!.hits.length, 0, 'the live target saw no chain hop')
    const scopes = h.state.fork.scopes
    assert.deepEqual(
      scopes.map(s => [s.role, s.forkId]),
      [
        ['probe', probe],
        ['ablation', sibling],
        ['probe', probe],
      ],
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

  it('a sibling replay that answers another status leaves the ablation unsent and refuses the chain', async () => {
    const h = chainHarness('flaky_issue')
    await forkedChain(h)
    assert.ok(h.counters.includes('coding_prove.fork.replay_diverged'))
    assert.ok(h.counters.includes('coding_prove.chain_ablation_not_sent.fork_replay_diverged'))
    const out = settleChainReceipt(h.core, h.state, REJECTED, 'bfla')
    assert.equal(out.confirmed, false)
    assert.match(`${out.reasonCode} ${out.hint ?? ''}`, /chain_ablation_unsent/)
    assert.deepEqual([...h.forks.disposed].sort(), [...h.forks.checkouts].sort())
  })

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
    })
    const ablation = (exchangeId: string, forkId: string) => ({
      exchangeId,
      forkId,
      role: 'ablation' as const,
    })
    assert.equal(chainForkScopeRefusalOf([], ['a', 'b'], ['d']), null)
    assert.equal(
      chainForkScopeRefusalOf([probe('a'), probe('b'), ablation('d', 's1')], ['a', 'b'], ['d']),
      null,
    )
    assert.match(
      chainForkScopeRefusalOf([probe('b')], ['a', 'b'], []) ?? '',
      /one kovo\.fork\(\) probe fork/,
    )
    assert.match(chainForkScopeRefusalOf([ablation('d', 's1')], ['a'], ['d']) ?? '', /live target/)
    assert.match(
      chainForkScopeRefusalOf([probe('a'), ablation('d', 'p1')], ['a'], ['d']) ?? '',
      /own sibling fork/,
    )
    const race = { exchangeId: 'a', forkId: 'r1', role: 'race_parallel' as const }
    assert.match(chainForkScopeRefusalOf([race], ['a'], []) ?? '', /one kovo\.fork\(\) probe fork/)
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
    ]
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
