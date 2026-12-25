/**
 * ABN-W1 receipt + drain (< 2s, pure + in-process; no network):
 *   1. bounded terminal receipt citations: an over-cap round (a 120-poll round included) selects at most 32
 *      custody-bearing exchanges (every anchor: target, controls, role-field bindings; then the newest role-tagged and
 *      same-route reads; off-route exploration never cited over the cap, with the uncited count surfaced), on the
 *      single-hop AND the v8 family path; anchors over the `ProofReceipt` bound still reject with the typed
 *      `receipt_citations_over_cap` BEFORE the kernel (a control is never dropped); an over-long hypothesis is
 *      clamped in-band to 1200 chars;
 *   2. round-close OOB drain: a lab target with no egress relay fails fast with `oob_callback_base_unroutable` (no
 *      drain-window wait); a host-loopback callback base handed to a non-loopback target origin settles
 *      `oob_callback_base_unroutable` only after the WHOLE drain window recorded zero callbacks (a host-local target
 *      addressed by LAN IP or `*.localhost` whose callback arrives asynchronously is always drained, never lost); the
 *      drained callbacks come back in host receipt order, and the drain owns the ONE in-window re-settle loop;
 *      `attestRoundOobCustody` settles the same way and every attest of a round settles inside its ONE drain window
 *      (never a fresh window per attest);
 *   3. `peerAttestation`: a live `oob_custody` callback whose lab egress preamble is forged / foreign-run / attested
 *      to another run is never `hmacVerified`; on a `lab` target only a preamble attested to THIS run from a live
 *      target container admits (a missing preamble, no verdict, or a runner / proxy container fails closed); a
 *      `direct` target keeps a preamble-less callback admitted on the token's own HMAC binding.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { attestRoundOobCustody } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { proofReceiptSchema } from '../src/server/proof-receipt.ts'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import {
  drainOobRound,
  oobRoundDrainReject,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  OOB_DIRECT_TARGET,
  peerAttestationAdmits,
  type OobTargetScope,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type {
  ProveOobCallback,
  ProveOobCustodyPort,
  ProveOobMint,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  openOobDrainWindow,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
  type HostOobCarrierCustody,
  type HostOobCollectorCustody,
  type HostOobPeerAttestation,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { causalOobVerdict } from './helpers/oob-boundary-causal-replay.ts'

// ---------------------------------------------------------------------------------------------------------------------
// 1. Bounded terminal receipt citations
// ---------------------------------------------------------------------------------------------------------------------

const SIGNING_KEY = 'oob-receipt-citations-and-drain-key-0123456789abcdef'
const ORIGIN = 'http://127.0.0.1:9'
const DOC_PATH = '/api/v1/files/f_1'
const MEMBER: ImpactStep['actor'] = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}

interface Hop {
  readonly id: string
  readonly status: number
  readonly roleTag: string | undefined
  /** Request path (default `DOC_PATH`, the probe's route). */
  readonly path?: string
}

/** One control, one probe, then `extra` untagged repeated reads (n = extra + 2 recorded exchanges). */
const hopsOf = (extra: number): readonly Hop[] => [
  { id: 'x-ctl', status: 403, roleTag: 'control' },
  { id: 'x-prb', status: 200, roleTag: 'probe' },
  ...Array.from({ length: extra }, (_, i) => ({ id: `x-r${i}`, status: 200, roleTag: undefined })),
]

function recorded(h: Hop, i: number): HostTranscriptEntry {
  const step: ImpactStep = {
    id: h.id,
    arm: 'probe',
    method: 'GET',
    status: h.status,
    actor: MEMBER,
    route: h.path ?? DOC_PATH,
    pathAndQuery: h.path ?? DOC_PATH,
    requestHeaders: { authorization: 'Bearer member-a-token' },
    json: h.status < 300 ? { id: 'f_1', body: 'x' } : { error: 'denied' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: h.id,
    step,
    seq: i + 1,
    timestampMs: 1_000 + i * 10,
    actorPersona: MEMBER.handle,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const roundExchange = (h: Hop): TerminalEvidenceExchange => ({
  exchangeId: h.id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: h.path ?? DOC_PATH,
  status: h.status,
  actorPersona: 'member_a',
  actorRole: 'member',
  roleTag: h.roleTag,
})

function settle(
  hops: readonly Hop[],
  opts: {
    hypothesis?: string
    oob?: { oobEventIds: string[]; carrierExchangeId: string }
    oracle?: string
  } = {},
) {
  const real = createKernel()
  const calls: TerminalOraclePointerRef[] = []
  const kernel: typeof real = {
    ...real,
    evaluateTerminalOracle: (factLog, ref, policy) => {
      calls.push(ref)
      return real.evaluateTerminalOracle(factLog, ref, policy)
    },
  }
  const factLog = HostFactLog.fromTranscript({ entries: hops.map(recorded) })
  const res = settleTerminalOracle(
    {
      kernel,
      evidence: { kind: 'recorded', factLog, recordedIds: new Set(hops.map(h => h.id)) },
      runId: 'receipt-citations-run',
      kernelVulnClassOf: () => 'path_traversal',
    },
    {
      oracle: opts.oracle ?? 'path_traversal',
      ...(opts.hypothesis === undefined ? {} : { hypothesis: opts.hypothesis }),
    },
    hops.map(roundExchange),
    DOC_PATH,
    opts.oob ?? null,
  )
  const ref = calls[0]
  const receipt = ref?.kind === 'single_hop' ? (ref.receipt as Record<string, unknown>) : null
  const v8Input = ref?.kind === 'v8_family' ? (ref.rawInput as Record<string, unknown>) : null
  return { res, calls, receipt, v8Input }
}

describe('bounded terminal receipt citations', () => {
  it('pre-fix premise: the kernel schema rejects 33 cited ids and a 1201-char claimedDelta', () => {
    const base = {
      vulnClass: 'path_traversal',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: DOC_PATH },
      claimedDelta: 'x',
    }
    const ids = (n: number) => Array.from({ length: n }, (_, i) => `id-${i}`)
    assert.equal(proofReceiptSchema.safeParse({ ...base, exchangeIds: ids(32) }).success, true)
    assert.equal(proofReceiptSchema.safeParse({ ...base, exchangeIds: ids(33) }).success, false)
    assert.equal(proofReceiptSchema.safeParse({ ...base, oobEventIds: ids(17) }).success, false)
    const long = { ...base, claimedDelta: 'y'.repeat(1201) }
    assert.equal(proofReceiptSchema.safeParse(long).success, false)
  })

  it('a 33-exchange round selects 32 custody exchanges: anchors kept, the oldest same-route read uncited', () => {
    const { res, calls, receipt } = settle(hopsOf(31))
    assert.equal(calls.length, 1, 'the selected receipt reaches the kernel')
    const ids = receipt?.['exchangeIds'] as string[]
    assert.equal(ids.length, 32)
    assert.deepEqual(
      ids.slice(0, 3),
      ['x-ctl', 'x-prb', 'x-r1'],
      'anchors kept; the oldest poll dropped',
    )
    assert.equal(ids.at(-1), 'x-r30', 'the newest poll is cited')
    assert.notEqual(res.reasonCode, 'receipt_citations_over_cap')
    assert.doesNotMatch(res.reasonCode, /receipt_unbuildable/)
  })

  it('a 120-poll round settles cleanly through the kernel with 32 citations, identical to its newest 30 polls', () => {
    const { res, calls, receipt } = settle(hopsOf(118))
    assert.equal(calls.length, 1)
    const ids = receipt?.['exchangeIds'] as string[]
    assert.equal(ids.length, 32)
    assert.deepEqual(
      ids.slice(2),
      Array.from({ length: 30 }, (_, i) => `x-r${88 + i}`),
    )
    assert.notEqual(res.reasonCode, 'receipt_citations_over_cap')
    assert.doesNotMatch(res.reasonCode, /receipt_unbuildable/)
    if (res.confirmed) assert.equal(res.receipt?.['uncitedExchanges'], 88)
    else assert.match(res.hint ?? '', /left 88 non-anchor exchange\(s\) uncited/)
  })

  it('a 32-exchange round reaches the kernel with every citation and is never receipt_unbuildable', () => {
    const { res, receipt } = settle(hopsOf(30))
    assert.ok(receipt, 'single-hop kernel call')
    assert.equal((receipt['exchangeIds'] as unknown[]).length, 32)
    assert.notEqual(res.reasonCode, 'receipt_citations_over_cap')
    assert.doesNotMatch(res.reasonCode, /receipt_unbuildable/)
  })

  it('an over-cap round cites only its custody-bearing exchanges, in round order', () => {
    const explore = Array.from({ length: 40 }, (_, i): Hop => ({
      ...{ id: `x-e${i}`, status: 200, roleTag: undefined, path: `/api/v1/explore/${i}` },
    }))
    const custody = hopsOf(2)
    const { res, calls, receipt } = settle([
      ...custody.slice(0, 2),
      ...explore,
      ...custody.slice(2),
    ])
    assert.equal(calls.length, 1, 'the custody-bearing receipt reaches the kernel')
    assert.deepEqual(receipt?.['exchangeIds'], ['x-ctl', 'x-prb', 'x-r0', 'x-r1'])
    if (res.confirmed) assert.equal(res.receipt?.['uncitedExchanges'], 40)
    else assert.match(res.hint ?? '', /left 40 non-anchor exchange\(s\) uncited/)
    // Leaving off-route exploration uncited never changes the kernel verdict of the custody-bearing round.
    const bare = settle(custody).res
    assert.equal(res.confirmed, bare.confirmed)
    assert.equal(res.reasonCode, bare.reasonCode)
  })

  it('role-tagged custody over the bound selects 32: anchors plus the newest tagged reads', () => {
    const tagged = Array.from({ length: 33 }, (_, i): Hop => ({
      ...{ id: `x-a${i}`, status: 200, roleTag: 'afterRead', path: `/api/v1/read/${i}` },
    }))
    const { res, calls, receipt } = settle([...hopsOf(0), ...tagged])
    assert.equal(calls.length, 1)
    const ids = receipt?.['exchangeIds'] as string[]
    assert.equal(ids.length, 32)
    // The first afterRead is its tag's kernel role-field binding (an anchor); the newest 29 fill the rest.
    assert.deepEqual(ids.slice(0, 4), ['x-ctl', 'x-prb', 'x-a0', 'x-a4'])
    assert.equal(ids.at(-1), 'x-a32')
    assert.notEqual(res.reasonCode, 'receipt_citations_over_cap')
  })

  it('anchors over the bound (33 role:control twins + the probe) still reject before the kernel (never dropped)', () => {
    const controls = Array.from({ length: 33 }, (_, i): Hop => ({
      ...{ id: `x-c${i}`, status: 403, roleTag: 'control' },
    }))
    const { res, calls } = settle([...controls, { id: 'x-prb', status: 200, roleTag: 'probe' }])
    assert.equal(res.reasonCode, 'receipt_citations_over_cap')
    assert.match(
      res.confirmed === false ? (res.hint ?? '') : '',
      /recorded 34 exchanges the receipt must cite/,
    )
    assert.equal(calls.length, 0, 'a control that may carry the veto is never dropped')
  })

  it('a v8 family round routes through the same <= 32 selector (never the raw ref list)', () => {
    const family = createKernel().terminalOracles.listRegisteredV8Families()[0]
    assert.ok(family, 'at least one registered v8 family')
    const { calls, v8Input } = settle(hopsOf(40), { oracle: family })
    assert.equal(calls.length, 1, 'the bounded v8 call reaches the kernel')
    const ids = v8Input?.['exchangeIds'] as string[]
    assert.equal(ids.length, 32)
    assert.deepEqual(ids.slice(0, 2), ['x-ctl', 'x-prb'])
    assert.equal(ids.at(-1), 'x-r39')
  })

  it('17 attested OOB event ids reject receipt_citations_over_cap before the kernel', () => {
    const oobEventIds = Array.from({ length: 17 }, (_, i) => `oob-${i}`)
    const { res, calls } = settle(hopsOf(0), { oob: { oobEventIds, carrierExchangeId: 'x-prb' } })
    assert.equal(res.reasonCode, 'receipt_citations_over_cap')
    assert.match(
      res.confirmed === false ? (res.hint ?? '') : '',
      /17 OOB callback events.*at most 16/,
    )
    assert.equal(calls.length, 0)
  })

  it('an over-long hypothesis is clamped in-band to the schema length (never receipt_unbuildable)', () => {
    const { res, receipt } = settle(hopsOf(0), { hypothesis: `  ${'h'.repeat(5_000)}  ` })
    const delta = String(receipt?.['claimedDelta'])
    assert.ok(delta.length <= 1200, `${delta.length}`)
    assert.ok(delta.endsWith(' [clamped from 5000 chars]'), delta.slice(-40))
    assert.doesNotMatch(res.reasonCode, /receipt_unbuildable/)
  })

  it('a short or blank hypothesis passes through trimmed (blank falls back to Verified <oracle>)', () => {
    assert.equal(
      settle(hopsOf(0), { hypothesis: ' read f_1 ' }).receipt?.['claimedDelta'],
      'read f_1',
    )
    assert.equal(
      settle(hopsOf(0), { hypothesis: '   ' }).receipt?.['claimedDelta'],
      'Verified path_traversal',
    )
  })
})

const CONTROL = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const LIVE = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const RUN = 'abn-w1-oob-peer-run'

/** A recorded inert control -> live probe round and its host collector; both arms' callbacks carry `peer`. */
function oobArmsRound(
  peer: HostOobPeerAttestation | undefined,
  controlCalledBack = true,
  at: { readonly origin: string; readonly liveBase: string } = {
    origin: ORIGIN,
    liveBase: 'https://oob.example.test',
  },
) {
  const t0 = Date.now() - 60_000
  const log = new HostFactLog({ runId: RUN })
  let seq = 0
  const send = (exchangeId: string, startedAt: number, url: string) =>
    log.recordExchange({
      ...{ exchangeId, seq: ++seq, origin: at.origin, method: 'POST', pathAndQuery: '/hooks' },
      status: 202,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"queued":true}',
      ...{ startedAt, endedAt: startedAt + 10, durationMs: 10 },
      ...{ actor: 'bob', actorTenant: 't-a', actorPrivilege: 'member' as const },
    })
  send('ex-control', t0, `https://${CONTROL}.invalid/`)
  send('ex-probe', t0 + 100, `${at.liveBase}/${LIVE}`)
  const hit = {
    protocol: 'https',
    echoScan: 'whole' as const,
    ...(peer ? { peerAttestation: peer } : {}),
  }
  const custody: Record<string, HostOobCarrierCustody> = {
    [CONTROL]: {
      ...{ role: 'inert', issuedAtMs: t0, sends: 1, observedUntilMs: t0 + 50 },
      hits: controlCalledBack ? [{ ...hit, receivedAtMs: t0 + 20 }] : [],
    },
    [LIVE]: {
      ...{ role: 'live', issuedAtMs: t0 + 100, sends: 1, observedUntilMs: t0 + 1_000 },
      hits: [{ ...hit, receivedAtMs: t0 + 105 }],
    },
  }
  const collector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: Uint8Array.from({ length: 32 }, (_, i) => i * 7 + 1),
    targetScope: OOB_DIRECT_TARGET,
    carriersIn: value => [CONTROL, LIVE].filter(t => value.includes(t)),
    custodyOf: token => {
      const held = custody[token]
      return held ? { kind: 'held', custody: held } : { kind: 'absent', reason: 'not_minted' }
    },
    addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
    listenerDropsBetween: () => [],
  }
  const mints: readonly ProveOobMint[] = [
    { token: CONTROL, carrier: 'inert', value: `https://${CONTROL}.invalid/` },
    { token: LIVE, carrier: 'live', value: `${at.liveBase}/${LIVE}` },
  ]
  return { log, collector, mints }
}

// ---------------------------------------------------------------------------------------------------------------------
// 2. Round-close OOB drain
// ---------------------------------------------------------------------------------------------------------------------

type BoundPort = Extract<ProveOobCustodyPort, { kind: 'bound' }>
type DrainBound = Parameters<BoundPort['drainOobEvents']>[1]

/** A fake bound port answering every drain with `answer(tokens, bound)`; records each drain call. */
function fakePort(
  answer: (tokens: readonly string[], bound: DrainBound) => ProveOobCallback[],
  collector: HostOobCollectorCustody | null = null,
  targetScope: OobTargetScope = OOB_DIRECT_TARGET,
) {
  const drains: { tokens: readonly string[]; deadlineMs: number }[] = []
  /** What the broker holds on `tokens` at a snapshot (a read past every deadline). */
  const callbacksOn = (tokens: readonly string[]) =>
    answer(tokens, { deadlineMs: 0, signal: AbortSignal.abort() })
  const port = {
    kind: 'bound',
    internalSentinel: () => ({ kind: 'unavailable', reason: 'not_bound' }),
    mintOobCallback: () => assert.fail('no mint in a drain test'),
    drainOobEvents: async (tokens: readonly string[], bound: DrainBound) => {
      drains.push({ tokens, deadlineMs: bound.deadlineMs })
      return answer(tokens, bound)
    },
    snapshot: () =>
      collector
        ? { ...collector, capturedAtMs: Date.now(), callbacksOn }
        : assert.fail('the drain never takes the snapshot itself'),
    targetScope,
  } as unknown as BoundPort
  return { port, drains, callbacksOn }
}

const mint = (token: string, base: string): ProveOobMint => ({
  token,
  carrier: 'live',
  value: `${base}/c/${token}`,
})
const LOOPBACK_ARMS = [
  mint('tok-p', 'http://127.0.0.1:7001'),
  mint('tok-c', 'http://127.0.0.1:7001'),
]
const cb = (token: string, receivedAtMs: number): ProveOobCallback => ({
  token,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
})

async function drainWith(
  { port, callbacksOn }: Pick<ReturnType<typeof fakePort>, 'port' | 'callbacksOn'>,
  armMints: readonly ProveOobMint[],
  probeOrigin: string,
  custody: 'held' | 'missing' = 'held',
) {
  using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(2_000)
  let captures = 0
  const t0 = Date.now()
  const out = await drainOobRound({
    port,
    armMints,
    probeOrigin,
    drain: openOobDrainWindow(AbortSignal.timeout(5_000)),
    capture: () => {
      captures++
      return custody === 'held'
        ? { kind: 'captured', watch: { callbacks: callbacksOn(armMints.map(m => m.token)) } }
        : { kind: 'custody_absent', reason: 'never_sent' }
    },
    settle: { run: () => 'settled', pendingMs: () => null },
  })
  return { out, captures, elapsedMs: Date.now() - t0 }
}

/** A booted lab's scope: forwarder `http://127.0.0.1:3000`, app + worker sidecar containers (never the proxy). */
const labScope = (
  relay: 'bound' | 'absent',
  containers: () => readonly string[] = () => ['c-app', 'c-worker'],
): OobTargetScope => ({
  kind: 'lab',
  origins: new Set(['http://127.0.0.1:3000']),
  targetContainers: () => new Set(containers()),
  relay,
})

describe('round-close OOB drain', () => {
  it('a host-loopback base and a non-loopback target with no callback over the whole window settle unroutable', async () => {
    const fake = fakePort(() => [])
    const { out, captures } = await drainWith(fake, LOOPBACK_ARMS, 'http://app-a.lab.test:3000')
    assert.deepEqual(out, {
      kind: 'unroutable',
      loopbackBases: ['http://127.0.0.1:7001'],
      probeOrigin: 'http://app-a.lab.test:3000',
    })
    assert.ok(out.kind === 'unroutable')
    const [code, hint] = oobRoundDrainReject(out)
    assert.equal(code, 'oob_callback_base_unroutable')
    assert.match(hint, /127\.0\.0\.1:7001.*app-a\.lab\.test:3000.*KOVO_CANARY_PUBLIC_URL/)
    assert.equal(fake.drains.length, 1, 'one bounded arm drain; the verdict reads the snapshot')
    assert.notEqual(
      fake.drains[0]?.deadlineMs,
      0,
      'the whole registered window is waited out first',
    )
    assert.equal(captures, 1)
  })

  it('a host-local target by LAN IP or *.localhost with an async callback fake.drains it (no zero-wait verdict)', async () => {
    for (const origin of ['http://192.168.1.20:3000', 'http://app.localhost:3000']) {
      // The callback lands only once the bounded drain waits: a zero-wait read would see nothing.
      const fake = fakePort(tokens => (fake.drains.length === 0 ? [] : tokens.map(t => cb(t, 9))))
      const { out, captures } = await drainWith(fake, LOOPBACK_ARMS, origin)
      assert.equal(out.kind, 'drained', origin)
      assert.ok(out.kind === 'drained' && out.callbacks.length >= 1, origin)
      assert.notEqual(
        fake.drains[0]?.deadlineMs,
        0,
        `${origin}: the first read is the bounded drain`,
      )
      assert.equal(captures, 1)
    }
  })

  it('a loopback target or a non-loopback callback base never fails fast', async () => {
    for (const [arms, origin] of [
      [LOOPBACK_ARMS, 'http://127.0.0.1:3000'],
      [
        [mint('tok-p', 'https://oob.example.test'), mint('tok-c', 'https://oob.example.test')],
        'http://app-a.lab.test',
      ],
      [
        [mint('tok-p', 'http://127.0.0.1:7001'), mint('tok-c', 'https://oob.example.test')],
        'http://app-a.lab.test',
      ],
    ] as const) {
      const fake = fakePort((tokens, bound) =>
        bound.deadlineMs === 0 ? [] : tokens.map(t => cb(t, 9)),
      )
      const { out } = await drainWith(fake, arms, origin)
      assert.equal(out.kind, 'drained', origin)
      assert.equal(fake.drains[0]?.deadlineMs !== 0, true, 'first read is the bounded drain')
    }
  })

  it('drained callbacks come back in host receipt order, independent of broker poll order', async () => {
    const fake = fakePort(() => [
      cb('tok-p', 30),
      cb('tok-c', 10),
      cb('tok-b', 30),
      cb('tok-a', 20),
    ])
    const { out } = await drainWith(fake, LOOPBACK_ARMS, 'http://127.0.0.1:3000')
    assert.ok(out.kind === 'drained')
    assert.deepEqual(
      out.callbacks.map(c => `${c.receivedAtMs}:${c.token}`),
      ['10:tok-c', '20:tok-a', '30:tok-b', '30:tok-p'],
    )
  })

  it('no broker custody over the probe token rejects oob_probe_custody_missing after the drain', async () => {
    const fake = fakePort(tokens => tokens.map(t => cb(t, 1)))
    const { out } = await drainWith(fake, LOOPBACK_ARMS, 'http://127.0.0.1:3000', 'missing')
    assert.deepEqual(out, { kind: 'custody_missing', reason: 'never_sent' })
    assert.equal(
      out.kind === 'custody_missing' && oobRoundDrainReject(out)[0],
      'oob_probe_custody_missing',
    )
    assert.equal(fake.drains.length, 1)
  })
})

describe('round-close OOB drain: lab scope and the one re-settle loop', () => {
  it('a lab target with no egress relay fails fast oob_callback_base_unroutable (no broker read, no wait)', async () => {
    const fake = fakePort(() => [cb('tok-p', 5)], null, labScope('absent'))
    const { out, captures } = await drainWith(fake, LOOPBACK_ARMS, 'http://127.0.0.1:3000')
    assert.deepEqual(out, {
      kind: 'lab_unrelayed',
      bases: ['http://127.0.0.1:7001'],
      probeOrigin: 'http://127.0.0.1:3000',
    })
    assert.ok(out.kind === 'lab_unrelayed')
    const [code, hint] = oobRoundDrainReject(out)
    assert.equal(code, 'oob_callback_base_unroutable')
    assert.match(hint, /127\.0\.0\.1:3000 is a lab container.*KOVO_CANARY_RELAY_SOCKET/)
    assert.equal(fake.drains.length, 0, 'no drain-window wait')
    assert.equal(captures, 0)
  })

  it('a relayed lab target, or an origin outside the lab, fake.drains normally', async () => {
    for (const [scope, origin] of [
      [labScope('bound'), 'http://127.0.0.1:3000'],
      [labScope('absent'), 'http://127.0.0.1:4999'],
    ] as const) {
      const fake = fakePort(tokens => tokens.map(t => cb(t, 9)), null, scope)
      const { out } = await drainWith(fake, LOOPBACK_ARMS, origin)
      assert.equal(out.kind, 'drained', origin)
    }
  })

  it('the drain re-settles while the settlement still needs control-watch time inside its window', async () => {
    const { port, callbacksOn } = fakePort(tokens => tokens.map(t => cb(t, 9)))
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(2_000)
    const run = async (pendingMs: (n: number) => number | null) => {
      let runs = 0
      const out = await drainOobRound({
        ...{ port, armMints: LOOPBACK_ARMS },
        ...{
          probeOrigin: 'http://127.0.0.1:3000',
          capture: () => ({
            kind: 'captured',
            watch: { callbacks: callbacksOn(['tok-p', 'tok-c']) },
          }),
        },
        drain: openOobDrainWindow(AbortSignal.timeout(5_000)),
        settle: { run: () => ++runs, pendingMs },
      })
      assert.ok(out.kind === 'drained')
      return out.settled
    }
    assert.equal(
      await run(n => (n < 3 ? 5 : null)),
      3,
      'two in-window waits, then the verdict stands',
    )
    assert.equal(
      await run(() => 60_000),
      1,
      'a wait past the drain window keeps the current settlement',
    )
  })
})

/** Attest one recorded OOB round (`oobArmsRound`) through `attestRoundOobCustody` on `port`, inside `drain`. */
function attestArmsRound(
  port: BoundPort,
  round: ReturnType<typeof oobArmsRound>,
  drain: ReturnType<typeof openOobDrainWindow>,
  rung: Parameters<typeof attestRoundOobCustody>[0]['rung'] = { kind: 'script' },
) {
  const recordedRefs = round.log.orderedExchanges().map(f => f.exchangeId)
  return attestRoundOobCustody({
    ...{ port, runId: RUN, oracle: 'oob_custody', mode: undefined, mints: round.mints },
    evidence: { kind: 'recorded', factLog: round.log, recordedIds: new Set(recordedRefs) },
    ...{ recordedRefs, readbackRefs: [], drain, rung },
    // The round's monotonic host order: one send / done tick pair per recorded exchange.
    hostOrder: id => {
      const i = recordedRefs.indexOf(id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
    causalCore: {
      kernel: createKernel(),
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: undefined,
    },
  })
}

describe('attestRoundOobCustody: one round drain', () => {
  it('a host-loopback base and a non-loopback target with no callback over the window settle unroutable', async () => {
    const round = oobArmsRound(ATTESTED, true, {
      origin: 'http://app-a.lab.test:3000',
      liveBase: 'http://127.0.0.1:7001/c',
    })
    const { port, drains } = fakePort(() => [], round.collector)
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(50)
    const out = await attestArmsRound(port, round, openOobDrainWindow(AbortSignal.timeout(5_000)))
    assert.ok(out.kind === 'drain_rejected', out.kind)
    assert.deepEqual(out.witness, {
      kind: 'unroutable',
      loopbackBases: ['http://127.0.0.1:7001'],
      probeOrigin: 'http://app-a.lab.test:3000',
    })
    assert.equal(oobRoundDrainReject(out.witness)[0], 'oob_callback_base_unroutable')
    assert.equal(drains.length, 1, 'one bounded arm drain; the verdict reads the snapshot')
    assert.notEqual(drains[0]?.deadlineMs, 0, 'the whole registered window is waited out first')
  })

  it('a minted rung awaits only its own carrier, never an earlier one that stayed silent', async () => {
    const round = oobArmsRound(ATTESTED)
    const { port, drains } = fakePort(() => [], round.collector)
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(50)
    const drain = openOobDrainWindow(AbortSignal.timeout(5_000))
    const minted: ProveOobMint = { token: 'tok-rung', carrier: 'json', value: 'http://b/tok-rung' }
    await attestArmsRound(port, round, drain)
    await attestArmsRound(port, round, drain, { kind: 'minted', mint: minted })
    assert.deepEqual(
      drains.map(d => d.tokens),
      [[LIVE], ['tok-rung']],
    )
  })

  it('every attest of a round drains inside its ONE window (never a fresh window per attest)', async () => {
    const round = oobArmsRound(ATTESTED)
    const { port, drains } = fakePort(
      // The drained probe callback carries the same run-bound egress attestation as the collector hit.
      tokens =>
        tokens
          .filter(t => t === LIVE)
          .map(t => ({ ...cb(t, Date.now()), peerAttestation: ATTESTED })),
      round.collector,
    )
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(2_000)
    const drain = openOobDrainWindow(AbortSignal.timeout(5_000))
    const first = await attestArmsRound(port, round, drain)
    const second = await attestArmsRound(port, round, drain)
    assert.deepEqual(second, first, 'a re-attest over the same recorded round settles identically')
    const bounded = drains.filter(d => d.deadlineMs !== 0)
    assert.equal(bounded.length, 2, 'one bounded drain per attest')
    for (const d of bounded) assert.equal(d.deadlineMs, drain.bound.deadlineMs)
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// 3. peerAttestation -> oob_custody hmacVerified
// ---------------------------------------------------------------------------------------------------------------------

const ATTESTED: HostOobPeerAttestation = { kind: 'attested', runId: RUN, containerId: 'c-app' }
const LAB = labScope('bound')
/** `[name, verdict, admits on a direct target, admits on a lab target]`. */
const VERDICTS: readonly [string, HostOobPeerAttestation | undefined, boolean, boolean][] = [
  ['no verdict', undefined, true, false],
  ['attested to this run (app container)', ATTESTED, true, true],
  ['attested to this run (worker sidecar)', { ...ATTESTED, containerId: 'c-worker' }, true, true],
  [
    'attested to this run (runner / proxy container)',
    { ...ATTESTED, containerId: 'c-proxy' },
    true,
    false,
  ],
  ['missing preamble', { kind: 'unattested', reason: 'missing' }, true, false],
  ['forged preamble', { kind: 'unattested', reason: 'forged' }, false, false],
  ['foreign-run preamble', { kind: 'unattested', reason: 'foreign_run' }, false, false],
  [
    'attested to another run',
    { kind: 'attested', runId: 'other-run', containerId: 'c-app' },
    false,
    false,
  ],
]
const SCOPES = [
  ['direct', OOB_DIRECT_TARGET, 2],
  ['lab', LAB, 3],
] as const

describe('peerAttestation wiring into oob_custody arms', () => {
  it('the admission truth table (lab: fail closed on a missing preamble, no verdict, or a non-target container)', () => {
    for (const [scopeName, scope, col] of SCOPES)
      for (const row of VERDICTS)
        assert.equal(peerAttestationAdmits(row[1], RUN, scope), row[col], `${scopeName}: ${row[0]}`)
  })

  it('a lab reads its target containers live: a restarted container id admits, the replaced one never does', () => {
    let ids: readonly string[] = ['c-app']
    const scope = labScope('bound', () => ids)
    assert.equal(peerAttestationAdmits(ATTESTED, RUN, scope), true)
    ids = ['c-app-restarted']
    assert.equal(peerAttestationAdmits(ATTESTED, RUN, scope), false)
    assert.equal(
      peerAttestationAdmits({ ...ATTESTED, containerId: 'c-app-restarted' }, RUN, scope),
      true,
    )
  })

  it('the broker collector carries each hit preamble verdict as recorded (absent stays absent)', () => {
    const token = 'kovo-canary-dddddddddddddddddddddddddddddddd'
    const forged: HostOobPeerAttestation = { kind: 'unattested', reason: 'forged' }
    const broker = {
      checkCanary: () => ({
        found: true,
        hits: [
          { protocol: 'http', timestamp: 10, peerAttestation: forged },
          { protocol: 'http', timestamp: 11 },
          { protocol: 'http', timestamp: 12, peerAttestation: ATTESTED },
        ],
      }),
      carrierRoleOf: () => 'live',
      redirectSentinelOf: () => null,
      addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
      listenerDropsBetween: () => [],
    } as unknown as HostOobBrokerView
    const fact = {
      exchangeId: 'e1',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: `/hooks?u=${token}`,
      requestHeaders: {},
      startedAt: 5,
    } as never
    const custody = hostOobCollectorFromBroker(
      broker,
      RUN,
      () => [fact],
      OOB_DIRECT_TARGET,
    ).custodyOf(token)
    // No capture bound cut any of these hits: each echo scan read the whole callback.
    assert.ok(custody.kind === 'held')
    assert.deepEqual(custody.custody.hits, [
      { protocol: 'http', receivedAtMs: 10, peerAttestation: forged, echoScan: 'whole' },
      { protocol: 'http', receivedAtMs: 11, echoScan: 'whole' },
      { protocol: 'http', receivedAtMs: 12, peerAttestation: ATTESTED, echoScan: 'whole' },
    ])
  })

  /** Inert control -> live probe; both arms' callbacks carry `peer`. */
  function arms(
    peer: HostOobPeerAttestation | undefined,
    scope: OobTargetScope,
    controlCalledBack = true,
  ) {
    const round = oobArmsRound(peer, controlCalledBack)
    const collector = { ...round.collector, targetScope: scope }
    const { request } = assembleOobCustodyFromTrace(
      'ssrf',
      round.log.orderedExchanges(),
      collector,
      RUN,
    )
    if (request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
    return request.input
  }

  it('a live probe callback is hmacVerified iff its preamble verdict admits it; inert control hits always veto', () => {
    for (const [scopeName, scope, col] of SCOPES)
      for (const row of VERDICTS) {
        const [name, peer] = row
        const input = arms(peer, scope)
        assert.deepEqual(
          input.probe.oobHits.map(h => h.hmacVerified),
          [row[col]],
          `${scopeName}: ${name}`,
        )
        assert.deepEqual(
          input.inertControl?.oobHits.map(h => h.hmacVerified),
          [true],
          `${scopeName}: ${name}: an inert control hit keeps its veto`,
        )
      }
  })

  it('kernel: only an admitted probe callback passes the hit stage (refused peers stop at oob_self_hit)', () => {
    for (const [scopeName, scope, col] of SCOPES)
      for (const row of VERDICTS) {
        const input = arms(row[1], scope, false)
        const ctrl = input.inertControl
        assert.ok(ctrl)
        // The causal listener watch is the probe token's broker watch (the producer's one watch close).
        const watched = { ...ctrl, observedUntilMs: input.probe.observedUntilMs }
        const v = causalOobVerdict({ ...input, inertControl: watched })
        assert.equal(v.confirmed, false, `${scopeName}: ${row[0]}`)
        // A blind external callback alone is not a boundary: an admitted hit reaches that later stage; a refused
        // peer is never an external connection hit (`oob_self_hit`).
        const want = row[col] ? 'oob_external_blind_webhook_only' : 'oob_self_hit'
        assert.equal(v.reasonCode, want, `${scopeName}: ${row[0]}`)
      }
  })
})
