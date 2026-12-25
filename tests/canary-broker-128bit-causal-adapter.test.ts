/**
 * @kernel
 * C100 W0 (`w0-canary-128b`): every `CanaryBroker` carrier is a full-width `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`
 * (128-bit) CSPRNG digest, the wire grammar extracts exactly that width (never a truncated prefix, never a longer hex
 * run), and custody is exact ledger membership. A broker-minted token therefore clears the causal kernel's 128-bit
 * host-canary bar through `kernel.evaluateCausalProof` (`adaptOobCustody`), while the Row-12 clean twins stay
 * `confirmed: false`: a 96-bit truncated token, a stored webhook trigger without the Tier-A listener address-class
 * attestation, a missing benign control twin, and a sandboxed opaque-origin frame (`adaptBrowserExec`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import {
  secondOrderPattern,
  tokenPattern,
} from '../src/server/boundary/transport/canary-broker-callback.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  adaptBrowserExec,
  type BrowserExecEvidence,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { evaluateCausalProof, type CausalProofSpec } from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../src/server/run-safety-budgets.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const RUN = 'run-c100-canary-128b'
const HEX_DIGITS = TYPED_STATE_DELTA_ENTROPY_BAR_BITS / 4
const FULL_WIDTH = /^kovo-canary-[0-9a-f]+$/
const MARKER = /^gn2o_[0-9a-f]+$/

/** The broker digest (the hex run after the grammar prefix). */
const digestOf = (token: string): string => token.slice(token.lastIndexOf('-') + 1)

function freshBroker(): CanaryBroker {
  return new CanaryBroker()
}

describe('CanaryBroker mints full-width 128-bit carriers', () => {
  test('every live token and second-order marker carries exactly the registered 128 bits', () => {
    assert.equal(TYPED_STATE_DELTA_ENTROPY_BAR_BITS, 128)
    const broker = freshBroker()
    const seen = new Set<string>()
    for (let i = 0; i < 64; i += 1) {
      const { token } = broker.mintCanary(RUN, `carrier-${i}`)
      assert.match(token, FULL_WIDTH)
      assert.equal(digestOf(token).length * 4, TYPED_STATE_DELTA_ENTROPY_BAR_BITS)
      seen.add(token)
      const { marker } = broker.mintSecondOrderCanary({ runId: RUN })
      assert.match(marker, MARKER)
      assert.equal(marker.slice('gn2o_'.length).length * 4, TYPED_STATE_DELTA_ENTROPY_BAR_BITS)
      seen.add(marker)
    }
    assert.equal(seen.size, 128, 'no two carriers of one broker collide')
    broker.closeOob()
  })

  test('the inert control twin and readback carriers are full width too', () => {
    const broker = freshBroker()
    const inert = broker.issueInertToken(RUN, 'control')
    assert.equal(digestOf(inert.token).length, HEX_DIGITS)
    assert.equal(inert.url, `https://${inert.token}.invalid/`)
    broker.closeOob()
  })
})

describe('wire grammar extracts the whole minted token, never a prefix', () => {
  test('a minted token round-trips through the grammar verbatim in path, host, and query positions', () => {
    const broker = freshBroker()
    const { token } = broker.mintCanary(RUN, 'grammar')
    for (const carrier of [`/c/${token}`, `${token}.oob.example.test`, `?u=${token}&x=1`])
      assert.equal(tokenPattern.exec(carrier)?.[0], token)
    const { marker } = broker.mintSecondOrderCanary({ runId: RUN })
    assert.equal(secondOrderPattern.exec(`/c/${marker}`)?.[0], marker)
    broker.closeOob()
  })

  test('a truncated (96-bit) or over-long hex run is not a broker token', () => {
    const broker = freshBroker()
    const { token } = broker.mintCanary(RUN, 'width')
    const truncated = token.slice(0, token.length - 8)
    assert.equal(tokenPattern.exec(`/c/${truncated}`), null)
    assert.equal(
      tokenPattern.exec(`/c/${token}abcd`),
      null,
      'never a 128-bit prefix of a longer run',
    )
    assert.equal(secondOrderPattern.exec('/c/gn2o_0123abcd'), null, 'legacy 32-bit marker')
    assert.deepEqual(brokerCanaryOf(truncated), { kind: 'model_supplied' })
    assert.deepEqual(brokerCanaryOf(token), {
      kind: 'host_minted',
      value: token,
      entropyBits: TYPED_STATE_DELTA_ENTROPY_BAR_BITS,
    })
    broker.closeOob()
  })
})

describe('custody is exact full-width ledger membership', () => {
  test('only the minted token itself (same run) resolves; a prefix-shaped forgery never does', () => {
    const broker = freshBroker()
    const { token } = broker.mintCanary(RUN, 'custody')
    assert.equal(broker.carrierRoleOf(token, RUN), 'live')
    assert.equal(broker.carrierRoleOf(token, 'run-c100-foreign'), null)
    const flipped = `${token.slice(0, -1)}${token.endsWith('0') ? '1' : '0'}`
    const forged = `kovo-canary-${'a'.repeat(HEX_DIGITS)}`
    for (const unminted of [flipped, forged, token.slice(0, token.length - 8), 'kovo-canary-'])
      assert.equal(broker.carrierRoleOf(unminted, RUN), null, unminted.length.toString())
    const inert = broker.issueInertToken(RUN, 'control')
    assert.equal(broker.carrierRoleOf(inert.token, RUN), 'inert')
    broker.closeOob()
  })
})

// ---- broker tokens through `kernel.evaluateCausalProof` (`oob_custody` -> `adaptOobCustody`) ----

const kernel = createKernel()
const ORIGIN = 'http://127.0.0.1:4999'
const LISTENER = 'http://collector.test/r'

interface Ex {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly at: number
  readonly status?: number
}
function factsOf(exs: readonly Ex[]) {
  const log = new HostFactLog()
  for (const [i, e] of exs.entries())
    log.recordExchange({
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: e.path,
      status: e.status ?? 200,
      actor: e.who,
      requestHeaders: { 'content-type': 'application/json', cookie: `sid=${e.who}` },
      rawRequestBody: JSON.stringify(e.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"ok":true}',
      startedAt: e.at,
      durationMs: 10,
    })
  return log.orderedExchanges()
}

const attested = (token: string, receivedAtMs: number): ProveOobCallback => ({
  token,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
  peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-app' },
})

/** Probe and control carriers as the broker mints them; `width` truncates both (sub-bar twin). */
function brokerCarriers(width: 'full' | 'truncated_96') {
  const broker = freshBroker()
  const cut = (t: string) => (width === 'full' ? t : t.slice(0, t.length - 8))
  const probe = cut(broker.mintCanary(RUN, 'probe').token)
  const control = cut(broker.issueInertToken(RUN, 'control').token)
  broker.closeOob()
  return { probe, control }
}

/** The prove host's monotonic per-round order (`roundHostOrder`): one send / done tick pair per fact, in round order. */
/** Synthetic recorded facts carry no broker wire-auth custody: the producer's plane names that host reason. */
const UNPROJECTED = { kind: 'unprojected', reason: 'broker_unprojected' } as const
function withRoundOrder(
  round: Omit<OobCausalHostRound, 'hostOrder' | 'wireAuthCustody'>,
): OobCausalHostRound {
  const ids = round.facts.map(f => f.exchangeId)
  const hostOrder: OobCausalHostRound['hostOrder'] = id => {
    const i = ids.indexOf(id)
    return i < 0
      ? { sentOrder: null, doneOrder: null }
      : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
  }
  return { ...round, hostOrder, wireAuthCustody: () => UNPROJECTED }
}

function directRound(width: 'full' | 'truncated_96'): OobCausalHostRound {
  const { probe, control } = brokerCarriers(width)
  return withRoundOrder({
    runId: RUN,
    facts: factsOf([
      {
        id: 'ex-control',
        who: 'attacker',
        path: '/api/fetch',
        body: { url: `https://${control}.invalid/` },
        at: 1000,
      },
      {
        id: 'ex-probe',
        who: 'attacker',
        path: '/api/fetch',
        body: { url: `${LISTENER}/${probe}` },
        at: 2000,
      },
    ]),
    probe: { canary: brokerCanaryOf(probe), token: probe, exchangeId: 'ex-probe' },
    control: {
      kind: 'sent',
      carrier: { canary: brokerCanaryOf(control), token: control, exchangeId: 'ex-control' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: [attested(probe, 2100)],
    watchUntilMs: 2500,
    addressClass: 'unattested',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    // P2-2B-Pre-5k2: a direct-trigger callback confirms only on a K4 tier the kernel derives from sealed receipts
    // (here a run-shared IMDS sentinel hit after the control's listener watch closed).
    boundary: {
      kind: 'broker_custody',
      runId: RUN,
      spentTokens: [],
      readback: { kind: 'none' },
      sentinelReceipts: [
        {
          token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
          tokenRunId: RUN,
          receiptKind: 'imds_hit',
          protocol: 'http',
          receivedAtMs: 9000,
          servedSecretSha256: 'c0ffee'.padEnd(64, '0'),
        },
      ],
      directInternal: { kind: 'none' },
    },
  })
}

/** A webhook store later fired by another principal's sync trigger (`stored_trigger`). */
function webhookRound(addressClass: OobCausalHostRound['addressClass']): OobCausalHostRound {
  const { probe, control } = brokerCarriers('full')
  return withRoundOrder({
    runId: RUN,
    facts: factsOf([
      {
        id: 'cx-write',
        who: 'attacker',
        path: '/api/webhooks',
        body: { url: `https://${control}.invalid/` },
        at: 100,
        status: 201,
      },
      { id: 'cx-trigger', who: 'owner', path: '/api/notes/n-1/sync', body: {}, at: 200 },
      {
        id: 'ex-write',
        who: 'attacker',
        path: '/api/webhooks',
        body: { url: `${LISTENER}/${probe}` },
        at: 300,
        status: 201,
      },
      { id: 'ex-trigger', who: 'owner', path: '/api/notes/n-1/sync', body: {}, at: 400 },
    ]),
    probe: { canary: brokerCanaryOf(probe), token: probe, exchangeId: 'ex-write' },
    control: {
      kind: 'sent',
      carrier: { canary: brokerCanaryOf(control), token: control, exchangeId: 'cx-write' },
    },
    window: { kind: 'stored_trigger', probeTrigger: 'ex-trigger', controlTrigger: 'cx-trigger' },
    callbacks: [attested(probe, 450)],
    watchUntilMs: 900,
    addressClass,
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
    boundary: imdsTierCustody(RUN),
  })
}

function settle(round: OobCausalHostRound) {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed', JSON.stringify(arming))
  if (arming.kind !== 'armed') throw new Error('unreachable')
  return settleOobCustodyCausal(
    {
      kernel,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: undefined,
    },
    arming,
  )
}
function rejectReason(round: OobCausalHostRound): string {
  const result = settle(round)
  assert.equal(result.ok, false)
  if (result.ok) throw new Error('unreachable')
  assert.equal(result.confirmed, false)
  return 'reason' in result.unsat ? result.unsat.reason : `obligation:${result.unsat.cause.kind}`
}

describe('broker 128-bit carriers through evaluateCausalProof (oob_custody)', () => {
  test('TP: a full-width broker probe + inert twin confirms a direct-trigger callback', () => {
    const result = settle(directRound('full'))
    assert.equal(result.ok, true, JSON.stringify(result))
    assert.equal(result.family, 'oob_custody')
  })

  test('TP: a webhook store fired by another principal confirms under the Tier-A address attestation', () => {
    const result = settle(webhookRound('disjoint_public_external_private_internal'))
    assert.equal(result.ok, true, JSON.stringify(result))
  })

  test('FP: the same carriers truncated to 96 bits are never a host mint', () => {
    assert.equal(rejectReason(directRound('truncated_96')), 'address_not_host_minted')
    // Even a host-minted ADT claiming the pre-C100 96-bit width stays below the kernel's 128-bit canary floor.
    const round = directRound('truncated_96')
    const sub = (t: string) => ({ kind: 'host_minted', value: t, entropyBits: 96 }) as const
    const control = round.control.kind === 'sent' ? round.control.carrier : null
    assert.ok(control)
    const claimed: OobCausalHostRound = {
      ...round,
      probe: { ...round.probe, canary: sub(round.probe.token) },
      control: { kind: 'sent', carrier: { ...control, canary: sub(control.token) } },
    }
    assert.equal(rejectReason(claimed), 'oob_canary_not_host_minted')
  })

  test('FP Row 12: a webhook callback without the Tier-A listener address-class attestation', () => {
    assert.equal(rejectReason(webhookRound('unattested')), 'oob_address_class_unattested')
  })

  test('FP: no benign control twin never confirms', () => {
    const round: OobCausalHostRound = { ...directRound('full'), control: { kind: 'missing' } }
    assert.equal(rejectReason(round), 'oob_control_missing')
  })
})

// ---- Row 12 browser twin: a sandboxed opaque-origin frame never attests execution ----

const APP = 'https://app.example.test'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const plane = (who: string): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: APP,
  cookie: `sid=${who}`,
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
/** A 129-code-point binary host mint: exactly the 128-bit typed-delta entropy bar. */
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
const NOTE = '/api/notes/n-1'
const getNote = (who: string, code: string): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane(who),
  ...jsonRes(200, { id: 'n-1', code }),
})
const patchNote = (who: string, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  // c60-79499b0bb3: every write plants the host sink nonce beside the delta mint (the nonce the witness fires).
  requestBody: JSON.stringify({ code: MINT, note: SINK_NONCE }),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
})

function browserEvidence(frame: 'app_origin' | 'opaque_origin') {
  const exchanges = [
    {
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
      requestBody: '{"code":"0"}',
      ...jsonRes(201, { id: 'n-1', code: '0' }),
    },
    getNote('owner', '0'),
    // P2-2A6: the browser's silent clean twin (the same page, same principal, before the probe write).
    {
      method: 'GET',
      pathAndQuery: '/notes/n-1',
      requestHeaders: { ...plane('owner'), accept: 'text/html' },
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<!doctype html><title>note</title>',
    },
    patchNote('peer', 403),
    patchNote('attacker', 200),
    getNote('owner', MINT),
    {
      method: 'GET',
      pathAndQuery: '/notes/n-1',
      requestHeaders: { ...plane('owner'), accept: 'text/html' },
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<!doctype html><title>note</title>',
    },
  ].map((r, i) => ({ origin: APP, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 }))
  // Gap 2A H1: the third-tenant peer's own served write (`session_capability` custody); appended last, so arms 0-6 hold.
  const facts = buildEvidenceFactGraph({
    exchanges: withPeerSelfSuccess(exchanges, ['ex-4']),
  }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  const sink = {
    kind: 'typed_state_delta',
    entityOrigin: { kind: 'served_create' },
    create: arms[0]!,
    entityPath: ENTITY,
    fieldPath: FIELD,
    hostMints: MINTS,
    rounds: [{ mintId: 'm-1', baseline: arms[1]!, write: arms[4]!, readback: arms[5]! }],
    otherWrites: [],
  } as const
  const spec: CausalProofSpec<'cross_tenant'> = {
    claim: { dimension: 'cross_tenant', probe: arms[4]! },
    control: { kind: 'peer_denied', ctrl: arms[3]!, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: arms[0]!,
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect: sink,
    premises: [],
  }
  const e: BrowserExecEvidence<'cross_tenant'> = {
    family: 'browser_exec',
    boundary: { claim: spec.claim, control: spec.control, entitlement: spec.entitlement },
    sink,
    frame:
      frame === 'app_origin'
        ? { kind: 'app_origin_frame', frameLoad: arms[6]! }
        : { kind: 'opaque_origin_frame' },
    nonce: {
      kind: 'settled_prior',
      executedMintId: 'm-1',
      runtimeOrigin: APP,
      cleanTwin: { kind: 'silent', frameLoad: 'ex-3' },
    },
    sinkCustody: browserSinkCustody(APP, '/notes/n-1', { frameLoad: 'ex-7', twinLoad: 'ex-3' }),
    premises: [],
  }
  return { p, spec, e }
}

describe('browser_exec Row-12 twin through adaptBrowserExec', () => {
  test('TP: the victim app-origin frame executes the probe mint (the evaluator discharge)', () => {
    const { p, spec, e } = browserEvidence('app_origin')
    const r = adaptBrowserExec(e, p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(r, evaluateCausalProof(spec, p))
  })

  test('FP: a sandboxed opaque-origin frame reaches no principal origin and never confirms', () => {
    const { p, e } = browserEvidence('opaque_origin')
    const r = adaptBrowserExec(e, p)
    assert.equal(r.ok, false)
    assert.ok(!r.ok)
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed')
    assert.ok('kind' in r.unsat && r.unsat.kind === 'adapter')
    assert.equal(r.unsat.reason, 'frame_origin_opaque')
  })
})
