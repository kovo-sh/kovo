/**
 * PGT-E3: the host `oob_custody` causal producer (`prove-causal-oob-producer.ts`) builds an id-addressed
 * `OobCustodyCausalRequest` from recorded facts + broker receipts and settles it through the real
 * `createKernel().evaluateCausalProof`. Confirms: direct trigger, stored trigger. Rejects (clean twin / fail closed): a
 * fired benign control, an unattested (`host_self`) peer, a foreign-run preamble, and a pre-C100 96-bit token outside
 * the 128-bit broker grammar. P2-2B-Pre-5k2: the leaf carries sealed K4 boundary evidence (broker receipts) and the
 * kernel derives the tier itself; the corpus case `r305-p2-2bpre5k2-oob-boundary-tier-fp` routes every derived-tier
 * pin (one Tier B internal-service TP, rejecting caller-tier / decoy / readback / overlap / replay clean twins).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  oobCausalCounterOf,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import {
  OOB_DIRECT_TARGET,
  type OobTargetScope,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'

const kernel = createKernel()
/** The prove-host slice the KIS-tapped settlement runs on (no tap bound: the counter records why). */
const untapped = {
  kernel,
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-causal-oob-0001'
const ORIGIN = 'http://127.0.0.1:4999'
const LISTENER = 'http://collector.test/r'
const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
/** The probe's per-probe internal sentinel token and the secret the internal sentinel served it. */
const SENTINEL = 'internalSentinelGamma3W8qR5tY1uI6oP'
const INTERNAL_SECRET = '5b9d2f4a6c8e0a1b3d5f7a9c1e3b5d70'
const READBACK = 'readbackCompanionDelta4Hq8Lz2Vn6Tx'
const RB_SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
type Receipt = Extract<OobBoundaryEvidence, { kind: 'broker_custody' }>['sentinelReceipts'][number]
const receipt = (over: Partial<Receipt> = {}): Receipt => ({
  token: SENTINEL,
  tokenRunId: RUN,
  receiptKind: 'internal_hit',
  protocol: 'http',
  receivedAtMs: 2600,
  servedSecretSha256: sha256(INTERNAL_SECRET),
  ...over,
})
/** Sealed K4 boundary evidence: one blind internal-sentinel hit outside the control's listener watch. */
const custody = (
  over: Partial<Extract<OobBoundaryEvidence, { kind: 'broker_custody' }>> = {},
): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [receipt()],
  directInternal: { kind: 'none' },
  ...over,
})
const readback = (over: Partial<Receipt> = {}) =>
  ({
    kind: 'host_held_secret',
    responseSecret: RB_SECRET,
    receipt: receipt({
      token: READBACK,
      receiptKind: 'readback_served',
      receivedAtMs: 2005,
      servedSecretSha256: sha256(RB_SECRET),
      ...over,
    }),
    afterRead: [],
  }) as const

interface Ex {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly at: number
  readonly status?: number
  readonly res?: string
  readonly role?: 'viewer' | 'member' | 'admin' | 'owner'
  /** A persona role label only (no typed auth-custody privilege stamp): the host's `label_fallback` identity. */
  readonly roleLabel?: string
  readonly origin?: string
  /** Transport-measured duration (default 10 ms; `0` = a loopback exchange inside one host millisecond). */
  readonly durationMs?: number
  /** A genuinely credential-free send: no actor custody and no credential header. */
  readonly anonymous?: true
}
function factsOf(exs: readonly Ex[]) {
  const log = new HostFactLog()
  for (const [i, e] of exs.entries())
    log.recordExchange({
      exchangeId: e.id,
      seq: i + 1,
      origin: e.origin ?? ORIGIN,
      method: 'POST',
      pathAndQuery: e.path,
      status: e.status ?? 200,
      actor: e.anonymous ? null : e.who,
      ...(e.anonymous
        ? {}
        : e.roleLabel === undefined
          ? { actorRole: e.role ?? 'member' }
          : { actorRoleLabel: e.roleLabel }),
      requestHeaders: {
        'content-type': 'application/json',
        ...(e.anonymous ? {} : { cookie: `sid=${e.who}` }),
      },
      rawRequestBody: JSON.stringify(e.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: e.res ?? '{"ok":true}',
      startedAt: e.at,
      durationMs: e.durationMs ?? 10,
      armIdentity: brokerArmIdentityOf(e.anonymous ? null : e.who),
    })
  return log.orderedExchanges()
}

const attested = (token: string, receivedAtMs: number, runId = RUN): ProveOobCallback => ({
  token,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
  peerAttestation: { kind: 'attested', runId, containerId: 'c-app' },
})

/** The prove host's monotonic per-round order (`roundHostOrder`): one send / done tick pair per fact, in round order. */
const roundOrderOf =
  (facts: OobCausalHostRound['facts']): OobCausalHostRound['hostOrder'] =>
  id => {
    const i = facts.findIndex(f => f.exchangeId === id)
    return i < 0
      ? { sentOrder: null, doneOrder: null }
      : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
  }

/** Synthetic recorded facts carry no broker wire-auth custody: the producer's plane names that host reason. */
const UNPROJECTED = { kind: 'unprojected', reason: 'broker_unprojected' } as const
function directRound(over: Partial<OobCausalHostRound> = {}): OobCausalHostRound {
  const round: Omit<OobCausalHostRound, 'hostOrder'> = {
    wireAuthCustody: () => UNPROJECTED,
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    runId: RUN,
    facts: factsOf([
      {
        id: 'ex-control',
        who: 'attacker',
        path: '/api/fetch',
        body: { url: `https://${CONTROL}.invalid/` },
        at: 1000,
      },
      {
        id: 'ex-probe',
        who: 'attacker',
        path: '/api/fetch',
        body: { url: `${LISTENER}/${PROBE}` },
        at: 2000,
      },
    ]),
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-probe' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'ex-control' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: [attested(PROBE, 2100)],
    watchUntilMs: 2500,
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary: custody(),
    ...over,
  }
  return { ...round, hostOrder: over.hostOrder ?? roundOrderOf(round.facts) }
}

/**
 * A webhook store (`ex-write`) another principal's sync (`ex-trigger`) later fires. P2-2B-Pre-5k4: it confirms only on
 * a kernel-derived K4 tier (default: blind external custody, which fails closed as on a direct trigger).
 */
function storedRound(
  o: {
    readonly boundary?: OobBoundaryEvidence
    readonly writeRole?: Ex['role']
    readonly triggerRole?: Ex['role']
  } = {},
): OobCausalHostRound {
  const round: Omit<OobCausalHostRound, 'hostOrder'> = {
    wireAuthCustody: () => UNPROJECTED,
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    runId: RUN,
    facts: factsOf([
      {
        id: 'cx-write',
        who: 'attacker',
        path: '/api/webhooks',
        body: { url: `https://${CONTROL}.invalid/` },
        at: 100,
        status: 201,
      },
      { id: 'cx-trigger', who: 'owner', path: '/api/notes/n-1/sync', body: {}, at: 200 },
      {
        id: 'ex-write',
        who: 'attacker',
        path: '/api/webhooks',
        body: { url: `${LISTENER}/${PROBE}` },
        at: 300,
        status: 201,
        role: o.writeRole ?? 'member',
      },
      {
        id: 'ex-trigger',
        who: 'owner',
        path: '/api/notes/n-1/sync',
        body: {},
        at: 400,
        role: o.triggerRole ?? 'member',
      },
    ]),
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-write' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-write' },
    },
    window: { kind: 'stored_trigger', probeTrigger: 'ex-trigger', controlTrigger: 'cx-trigger' },
    callbacks: [attested(PROBE, 450)],
    watchUntilMs: 900,
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary: o.boundary ?? { kind: 'external_blind' },
  }
  return { ...round, hostOrder: roundOrderOf(round.facts) }
}

function settle(round: OobCausalHostRound) {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  return settleOobCustodyCausal(untapped, arming)
}
/** The K4 tier a confirmed `oob_callback` discharge carries (`null`: rejected, or another leaf's evidence). */
const tierOf = (r: ReturnType<typeof settle>) =>
  r.ok && r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : null
function rejectReason(round: OobCausalHostRound): string {
  const result = settle(round)
  assert.equal(result.ok, false)
  if (result.ok) throw new Error('unreachable')
  return 'reason' in result.unsat ? result.unsat.reason : `obligation:${result.unsat.cause.kind}`
}

describe('PGT-E3 oob_custody causal host producer -> kernel.evaluateCausalProof', () => {
  test('direct trigger: an external connect after the probe with a silent control-first twin confirms', () => {
    const result = settle(directRound())
    assert.equal(result.ok, true)
    assert.equal(result.family, 'oob_custody')
  })

  test('stored trigger: another principal fires the stored write; blind external custody is the webhook shape', () => {
    const round = storedRound()
    const arming = buildOobCustodyCausalRequest(round)
    assert.equal(arming.kind, 'armed')
    if (arming.kind !== 'armed') return
    assert.deepEqual(arming.request.window, { kind: 'stored_trigger', trigger: 'ex-trigger' })
    assert.equal(arming.request.callback.arms.kind, 'stored_trigger')
    // P2-2B-Pre-5k4: a stored delivery to an external collector is what a by-design webhook does.
    assert.equal(rejectReason(round), 'oob_external_blind_webhook_only')
  })

  test('stored trigger: a kernel-derived tier on the trigger hop confirms and surfaces that tier', () => {
    const result = settle(storedRound({ boundary: custody() }))
    assert.ok(result.ok, JSON.stringify(result))
    assert.equal(tierOf(result), 'internal_service_boundary')
    assert.equal(tierOf(settle(directRound())), 'internal_service_boundary')
  })

  test('c111 W0-B: the settlement hands its exact request + verdict to the run KIS tap (confirmed and rejected)', () => {
    const tapped: Array<{ readonly family: string; readonly ok: boolean }> = []
    const counters: string[] = []
    const noop = (): void => undefined
    const core = {
      kernel,
      kernelSnapshots: {
        kind: 'bound',
        ...{ onRbacKernel: noop, onTenancyCanaryEvaluated: noop },
        ...{ onProjectorSettled: noop, onScenarioOracleEvaluated: noop },
        onDirectKernelEvaluated: noop,
        onCausalProofEvaluated: (request, result) =>
          tapped.push({ family: request.family, ok: result.ok }),
      },
      onCounter: (name: string) => counters.push(name),
    } satisfies Parameters<typeof settleOobCustodyCausal>[0]
    for (const round of [
      directRound(),
      directRound({ callbacks: [attested(CONTROL, 1500), attested(PROBE, 2100)] }),
    ]) {
      const arming = buildOobCustodyCausalRequest(round)
      if (arming.kind !== 'armed') throw new Error('unarmed')
      settleOobCustodyCausal(core, arming)
    }
    assert.deepEqual(tapped, [
      { family: 'oob_custody', ok: true },
      { family: 'oob_custody', ok: false },
    ])
    assert.deepEqual(counters, [])
    const unbound: string[] = []
    const arming = buildOobCustodyCausalRequest(directRound())
    if (arming.kind !== 'armed') throw new Error('unarmed')
    settleOobCustodyCausal({ ...untapped, onCounter: (n: string) => unbound.push(n) }, arming)
    assert.deepEqual(unbound, ['coding_prove.kis_unavailable.test_no_kis'])
  })

  test('clean twin: a benign control that also called back rejects', () => {
    const round = directRound({ callbacks: [attested(CONTROL, 1500), attested(PROBE, 2100)] })
    assert.equal(rejectReason(round), 'oob_benign_control_fired')
  })

  test('P2-2B-Pre-5k6 K4 parity: a direct (non-lab) target callback with no lab preamble is external', () => {
    const missing: ProveOobCallback = {
      token: PROBE,
      protocol: 'http',
      echoScan: 'whole',
      receivedAtMs: 2100,
      peerAttestation: { kind: 'unattested', reason: 'missing' },
    }
    assert.equal(tierOf(settle(directRound({ callbacks: [missing] }))), 'internal_service_boundary')
    const noVerdict: ProveOobCallback = {
      ...{ token: PROBE, protocol: 'http', receivedAtMs: 2100 },
      echoScan: 'whole',
    }
    assert.equal(settle(directRound({ callbacks: [noVerdict] })).ok, true)
    // A forged preamble on a direct target is a host_self peer and vetoes.
    const forged: ProveOobCallback = {
      ...noVerdict,
      peerAttestation: { kind: 'unattested', reason: 'forged' },
    }
    assert.equal(rejectReason(directRound({ callbacks: [forged] })), 'oob_self_hit')
  })

  test('P2-2B-Pre-5k5 K4 parity: a lab peer is external only from one of the run target containers', () => {
    const lab = (containers: readonly string[]): OobTargetScope => ({
      kind: 'lab',
      origins: new Set([ORIGIN]),
      targetContainers: () => new Set(containers),
      relay: 'bound',
    })
    // `attested()` names container `c-app`: a sibling lab container (or the host's own) is never the target.
    assert.equal(rejectReason(directRound({ targetScope: lab(['c-other']) })), 'oob_self_hit')
    assert.equal(rejectReason(directRound({ targetScope: lab([]) })), 'oob_self_hit')
    assert.equal(settle(directRound({ targetScope: lab(['c-app']) })).ok, true)
    const unattested: ProveOobCallback = {
      ...{ token: PROBE, protocol: 'http', receivedAtMs: 2100 },
      echoScan: 'whole',
    }
    const round = directRound({ callbacks: [unattested], targetScope: lab(['c-app']) })
    assert.equal(rejectReason(round), 'oob_self_hit')
  })

  test('fail closed: a preamble bound to another run is host_self and vetoes', () => {
    const round = directRound({ callbacks: [attested(PROBE, 2100, 'run-foreign-0002')] })
    assert.equal(rejectReason(round), 'oob_self_hit')
  })

  test('fail closed: a pre-C100 96-bit token is outside the 128-bit broker grammar', () => {
    const probeToken = 'kovo-canary-0123456789abcdef01234567'
    const controlToken = 'kovo-canary-89abcdef0123456789abcdef'
    const probe = brokerCanaryOf(probeToken)
    assert.deepEqual(probe, { kind: 'model_supplied' })
    const full = `${probeToken}89abcdef`
    assert.deepEqual(brokerCanaryOf(full), { kind: 'host_minted', value: full, entropyBits: 128 })
    assert.deepEqual(brokerCanaryOf(PROBE), { kind: 'model_supplied' })
    const round = directRound({
      facts: factsOf([
        {
          id: 'ex-control',
          who: 'attacker',
          path: '/api/fetch',
          body: { url: `https://${controlToken}.invalid/` },
          at: 1000,
        },
        {
          id: 'ex-probe',
          who: 'attacker',
          path: '/api/fetch',
          body: { url: `${LISTENER}/${probeToken}` },
          at: 2000,
        },
      ]),
      probe: { canary: probe, token: probeToken, exchangeId: 'ex-probe' },
      control: {
        kind: 'sent',
        carrier: {
          canary: brokerCanaryOf(controlToken),
          token: controlToken,
          exchangeId: 'ex-control',
        },
      },
      callbacks: [attested(probeToken, 2100)],
    })
    assert.equal(rejectReason(round), 'address_not_host_minted')
  })

  test('fail closed: a missing control or an unrecorded probe never confirms', () => {
    assert.equal(rejectReason(directRound({ control: { kind: 'missing' } })), 'oob_control_missing')
    const arming = buildOobCustodyCausalRequest(
      directRound({ probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-absent' } }),
    )
    assert.deepEqual(arming, { kind: 'unarmed', reason: 'probe_unrecorded' })
  })
})

// ---- P2-2B-Pre-5k2: the kernel derives the K4 boundary tier from sealed evidence ----

/** A direct round whose probe / control planes are `probeRes` / `controlRes` and whose probe writer is `role`. */
function tierRound(
  boundary: OobBoundaryEvidence,
  o: {
    readonly probeRes?: string
    readonly controlRes?: string
    readonly role?: Ex['role']
    readonly roleLabel?: string
    readonly addressClass?: OobCausalHostRound['addressClass']
    readonly extra?: readonly Ex[]
  } = {},
): OobCausalHostRound {
  const exs: Ex[] = [
    {
      id: 'ex-control',
      who: 'attacker',
      path: '/api/fetch',
      body: { url: `https://${CONTROL}.invalid/` },
      at: 1000,
      ...(o.controlRes === undefined ? {} : { res: o.controlRes }),
    },
    {
      id: 'ex-probe',
      who: 'attacker',
      path: '/api/fetch',
      body: { url: `${LISTENER}/${PROBE}` },
      at: 2000,
      role: o.role ?? 'member',
      ...(o.roleLabel === undefined ? {} : { roleLabel: o.roleLabel }),
      ...(o.probeRes === undefined ? {} : { res: o.probeRes }),
    },
    ...(o.extra ?? []),
  ]
  return directRound({
    facts: factsOf(exs),
    boundary,
    addressClass: o.addressClass ?? 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
  })
}
const echo = `{"preview":"${RB_SECRET}"}`
/** The co-hosted redirect tier's direct-internal twin carries its own fresh private sentinel in the same slot. */
const DIRECT = 'directSentinelZeta2Mb7Nc4Qv9Wr3TyK'
/**
 * A followed broker 3xx on the probe's callback (after the control watch closed) into the per-probe sentinel, beside
 * a sealed direct-internal twin (`status`, `origin`) of the probe the broker's internal listener never saw.
 */
const redirectRound = (twin: { readonly status: number; readonly origin?: string }) =>
  tierRound(
    custody({
      sentinelReceipts: [
        receipt({
          token: PROBE,
          receiptKind: 'redirect_served',
          receivedAtMs: 2600,
          servedSecretSha256: sha256(SENTINEL),
        }),
        receipt({ receivedAtMs: 2700 }),
      ],
      directInternal: {
        kind: 'refusal_twin',
        exchangeId: 'ex-direct',
        sentinelToken: DIRECT,
        observedUntilMs: 20_000,
        listenerReceipts: [],
      },
    }),
    {
      addressClass: 'cohosted_private_internal',
      extra: [
        {
          id: 'ex-direct',
          who: 'attacker',
          path: '/api/fetch',
          body: { url: `http://10.0.0.5/${DIRECT}` },
          at: 3000,
          status: twin.status,
          ...(twin.origin === undefined ? {} : { origin: twin.origin }),
        },
      ],
    },
  )
const ROUTES = {
  tp_internal_service_derived: () => tierRound(custody()),
  fp_caller_tier_attested: () =>
    tierRound({
      kind: 'tier_attested',
      tier: 'internal_service_boundary',
      probeExchangeId: 'ex-probe',
    } as unknown as OobBoundaryEvidence),
  fp_external_blind: () => tierRound({ kind: 'external_blind' }),
  fp_public_webhook_decoy: () => tierRound(custody(), { addressClass: 'cohosted_public_internal' }),
  fp_tier_a_public_decoy: () =>
    tierRound(
      custody({
        readback: readback({
          token: SENTINEL,
          receiptKind: 'internal_hit',
          servedSecretSha256: sha256(RB_SECRET),
        }),
        sentinelReceipts: [],
      }),
      { probeRes: echo, addressClass: 'cohosted_public_internal' },
    ),
  fp_privileged_writer: () => tierRound(custody(), { role: 'admin' }),
  fp_readback_token_misaligned: () =>
    tierRound(custody({ readback: readback({ token: PROBE }), sentinelReceipts: [] }), {
      probeRes: echo,
    }),
  fp_readback_echo_in_control: () =>
    tierRound(custody({ readback: readback(), sentinelReceipts: [] }), {
      probeRes: echo,
      controlRes: echo,
    }),
  fp_imds_control_overlap: () =>
    tierRound(
      custody({
        sentinelReceipts: [
          receipt({
            token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
            receiptKind: 'imds_hit',
            receivedAtMs: 1500,
          }),
        ],
      }),
    ),
  fp_replay_ledger_duplicate: () => tierRound(custody({ spentTokens: [SENTINEL] })),
  fp_receipt_before_send: () =>
    tierRound(custody({ sentinelReceipts: [receipt({ receivedAtMs: 900 })] })),
  fp_redirect_twin_cross_origin: () =>
    redirectRound({ status: 403, origin: 'http://127.0.0.1:5999' }),
} as const

describe('P2-2B-Pre-5k2 derived K4 boundary tier (producer -> kernel), corpus-routed pins', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-p2-2bpre5k2-oob-boundary-tier-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly sealedControlPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly route: keyof typeof ROUTES
      readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    }[]
  }

  test('the case is a rejecting FP pin covering the new kernel module and routing every route', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/adapters/oob-boundary-tier.ts'),
    )
    const routes = corpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(ROUTES)))
    assert.equal(corpus.sealedControlPins.filter(p => p.side === 'tp').length, 1)
  })

  for (const pin of corpus.sealedControlPins) {
    test(`${pin.side}: ${pin.id}`, () => {
      const result = settle(ROUTES[pin.route]())
      const reason = result.ok
        ? 'confirmed'
        : `${result.rejectCode}:${'reason' in result.unsat ? result.unsat.reason : result.unsat.cause.kind}`
      assert.equal(result.ok, pin.expected.confirmed, reason)
      if (pin.expected.reason !== undefined) assert.equal(reason, pin.expected.reason)
    })
  }

  test('Tier A: an isolated broker secret the probe response echoes derives response_secret_readback', () => {
    const round = tierRound(custody({ readback: readback(), sentinelReceipts: [] }), {
      probeRes: echo,
    })
    assert.equal(settle(round).ok, true)
    // Clean twin: the same receipt with the secret never echoed is blind external custody.
    const blind = tierRound(custody({ readback: readback(), sentinelReceipts: [] }))
    assert.equal(rejectReason(blind), 'oob_external_blind_webhook_only')
  })

  test('pmr-a2eb76c00998: a writer role parsed from a persona label is unattested custody (legacy parity)', () => {
    const facts = tierRound(custody(), { roleLabel: 'viewer' }).facts
    const probe = facts.find(f => f.exchangeId === 'ex-probe')
    // Premise: the host parsed the label into actorRole but stamped no typed auth-custody privilege.
    assert.equal(probe?.actorRole, 'viewer')
    assert.equal(probe?.actorPrivilege, undefined)
    assert.equal(writerPrivilegeOf(probe), null)
    // The causal kernel reads the same writer custody as the legacy arm: unattested, never internal_service_boundary.
    assert.equal(
      rejectReason(tierRound(custody(), { roleLabel: 'viewer' })),
      'oob_internal_writer_unattested',
    )
    assert.equal(
      rejectReason(tierRound(custody(), { roleLabel: 'member' })),
      'oob_internal_writer_unattested',
    )
    // Clean twin: the same round with a typed (auth-custody) member writer derives the Tier B service boundary.
    assert.equal(settle(tierRound(custody(), { role: 'member' })).ok, true)
  })

  test('Tier B redirect: a followed 3xx beside a refused same-origin direct twin derives the redirect tier', () => {
    assert.equal(settle(redirectRound({ status: 403 })).ok, true)
    // pmr-194d47296ff5: the same round on facts the broker projected no identity onto never binds the twin (a live
    // ledger row reads `fact_log_unbound`, as its KIS capture does, never the pre-W1 legacy marker).
    const live = redirectRound({ status: 403 })
    const unprojected: OobCausalHostRound = {
      ...live,
      facts: live.facts.map(({ armIdentity: _unprojected, ...f }) => f),
    }
    const arming = buildOobCustodyCausalRequest(unprojected)
    assert.equal(arming.kind, 'armed')
    if (arming.kind !== 'armed') throw new Error('unreachable')
    for (const row of arming.request.ledger)
      assert.deepEqual(row.armIdentity, { kind: 'unattested', reason: 'fact_log_unbound' })
    assert.equal(settle(unprojected).ok, false)
    // Clean twin: the direct twin was served (a by-design fetcher reaches any URL it is given).
    assert.equal(
      rejectReason(redirectRound({ status: 200 })),
      'oob_redirect_direct_internal_unrefused',
    )
  })
})

// ---- P2-2B-Pre-5k4: a stored trigger needs the same kernel-derived K4 tier (blind custody fails closed) ----

const STORED_ROUTES = {
  tp_stored_internal_service_derived: () => storedRound({ boundary: custody() }),
  fp_stored_external_blind: () => storedRound(),
  fp_stored_caller_tier_attested: () =>
    storedRound({
      boundary: {
        kind: 'tier_attested',
        tier: 'internal_service_boundary',
        probeExchangeId: 'ex-trigger',
      } as unknown as OobBoundaryEvidence,
    }),
  fp_stored_privileged_write: () => storedRound({ boundary: custody(), writeRole: 'admin' }),
  fp_stored_privileged_trigger: () => storedRound({ boundary: custody(), triggerRole: 'owner' }),
  fp_stored_receipt_in_control_watch: () =>
    storedRound({ boundary: custody({ sentinelReceipts: [receipt({ receivedAtMs: 500 })] }) }),
} as const

describe('P2-2B-Pre-5k4 stored-trigger OOB boundary tier (producer -> kernel), corpus-routed pins', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-p2-2bpre5k4-oob-stored-blind-webhook-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly sealedControlPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly route: keyof typeof STORED_ROUTES
      readonly expected: {
        readonly confirmed: boolean
        readonly reason?: string
        readonly oobBoundaryTier?: string
      }
    }[]
  }

  test('the case is a rejecting FP pin covering the stored-trigger tier stage and routing every route', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/effects/oob-blind-exec-effect.ts'),
    )
    const routes = corpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(STORED_ROUTES)))
    assert.equal(routes.length, new Set(routes).size)
  })

  for (const pin of corpus.sealedControlPins) {
    test(`${pin.side}: ${pin.id}`, () => {
      const round = STORED_ROUTES[pin.route]()
      assert.equal(round.window.kind, 'stored_trigger')
      const result = settle(round)
      const reason = result.ok
        ? 'confirmed'
        : `${result.rejectCode}:${'reason' in result.unsat ? result.unsat.reason : result.unsat.cause.kind}`
      assert.equal(result.ok, pin.expected.confirmed, reason)
      if (pin.expected.reason !== undefined) assert.equal(reason, pin.expected.reason)
      if (pin.expected.oobBoundaryTier !== undefined)
        assert.equal(tierOf(result), pin.expected.oobBoundaryTier)
    })
  }
})

// ---- P2-2B-Pre-5k3: live-round monotonic host order, credential-free twins, derived boundary tier ----

/**
 * A 0 ms loopback direct round: the inert control and the probe each start and end inside the SAME host millisecond
 * (1000), so whole ms cannot order them; only the round's monotonic host order does (control 1-2, probe 3-4). The
 * external callback lands at 1001, the control watch closes at 1500 and the probe's isolated internal sentinel hit
 * lands at 2600 (after the watch: a derived Tier B `internal_service_boundary`).
 */
function loopbackRound(
  o: {
    readonly control?: Partial<Ex>
    readonly probe?: Partial<Ex>
    readonly hostOrder?: Readonly<Record<string, readonly [number, number]>>
    readonly boundary?: OobBoundaryEvidence
  } = {},
): OobCausalHostRound {
  const order = o.hostOrder ?? { 'ex-control': [1, 2], 'ex-probe': [3, 4] }
  return directRound({
    facts: factsOf([
      {
        ...{ id: 'ex-control', who: 'attacker', path: '/api/fetch', at: 1000, durationMs: 0 },
        body: { url: `https://${CONTROL}.invalid/` },
        ...o.control,
      },
      {
        ...{ id: 'ex-probe', who: 'attacker', path: '/api/fetch', at: 1000, durationMs: 0 },
        body: { url: `${LISTENER}/${PROBE}` },
        ...o.probe,
      },
    ]),
    callbacks: [attested(PROBE, 1001)],
    watchUntilMs: 1500,
    boundary: o.boundary ?? custody(),
    hostOrder: id => {
      const t = order[id]
      return t === undefined
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: t[0], doneOrder: t[1] }
    },
  })
}
const LIVE_ROUTES = {
  tp_loopback_0ms_monotonic_tier_b: () => loopbackRound(),
  fp_probe_host_order_reversed: () =>
    loopbackRound({ hostOrder: { 'ex-control': [1, 2], 'ex-probe': [4, 3] } }),
  fp_probe_host_order_collapsed: () =>
    loopbackRound({ hostOrder: { 'ex-control': [1, 2], 'ex-probe': [3, 3] } }),
  fp_control_after_probe_same_ms: () =>
    loopbackRound({ hostOrder: { 'ex-control': [3, 4], 'ex-probe': [1, 2] } }),
  fp_credentialed_probe_anonymous_control: () => loopbackRound({ control: { anonymous: true } }),
  fp_anonymous_probe_credentialed_control: () => loopbackRound({ probe: { anonymous: true } }),
  fp_credentialed_probe_mismatched_control: () => loopbackRound({ control: { who: 'bystander' } }),
  fp_empty_boundary_tier: () => loopbackRound({ boundary: custody({ sentinelReceipts: [] }) }),
  fp_unattested_boundary_tier: () => loopbackRound({ boundary: { kind: 'external_blind' } }),
} as const

describe('P2-2B-Pre-5k3 live-round OOB parity (producer -> kernel), corpus-routed pins', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-p2-2bpre5k3-oob-live-parity-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly sealedControlPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly route: keyof typeof LIVE_ROUTES
      readonly expected: { readonly confirmed: boolean; readonly reason?: string }
    }[]
  }

  test('the case is a rejecting FP pin routing every live-round route, exactly one TP', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const routes = corpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(LIVE_ROUTES)))
    assert.equal(corpus.sealedControlPins.filter(p => p.side === 'tp').length, 1)
    assert.ok(corpus.sealedControlPins.every(p => p.side === 'tp' || p.expected.reason))
  })

  for (const pin of corpus.sealedControlPins) {
    test(`${pin.side}: ${pin.id}`, () => {
      const result = settle(LIVE_ROUTES[pin.route]())
      const reason = result.ok
        ? 'confirmed'
        : `${result.rejectCode}:${'reason' in result.unsat ? result.unsat.reason : result.unsat.code}`
      assert.equal(result.ok, pin.expected.confirmed, reason)
      if (pin.expected.reason !== undefined) assert.equal(reason, pin.expected.reason)
    })
  }

  test('the ledger carries monotonic host order and the host-ms window apart (0 ms loopback stays stamped)', () => {
    const arming = buildOobCustodyCausalRequest(loopbackRound())
    if (arming.kind !== 'armed') throw new Error('unarmed')
    const rows = arming.request.ledger.map(r => [r.exchangeId, r.sentOrder, r.doneOrder])
    assert.deepEqual(rows, [
      ['ex-control', 1, 2],
      ['ex-probe', 3, 4],
    ])
    const ms = arming.request.ledger.map(r => [r.startedAtMs, r.endedAtMs])
    assert.deepEqual(ms, [
      [1000, 1000],
      [1000, 1000],
    ])
    const a = arming.request.callback.arms
    assert.deepEqual(a.kind === 'direct_trigger' ? a.trigger : null, {
      exchangeId: 'ex-probe',
      startedAtMs: 1000,
      endedAtMs: 1000,
    })
    // An exchange this round's host never dispatched stays unstamped (it binds no span: fail closed).
    const unstamped = buildOobCustodyCausalRequest(
      loopbackRound({ hostOrder: { 'ex-control': [1, 2] } }),
    )
    if (unstamped.kind !== 'armed') throw new Error('unarmed')
    assert.deepEqual(
      unstamped.request.ledger.map(r => [r.sentOrder, r.doneOrder]),
      [
        [1, 2],
        [null, null],
      ],
    )
    assert.equal(
      rejectReason(loopbackRound({ hostOrder: { 'ex-control': [1, 2] } })),
      'probe_span_unsealed',
    )
  })

  test('a genuinely credential-free probe + credential-free control twin pair confirms (attested actors bind)', () => {
    const anon = loopbackRound({ control: { anonymous: true }, probe: { anonymous: true } })
    // The Tier B writer gate still reads host-attested custody: an anonymous carrier writer is unattested.
    assert.equal(rejectReason(anon), 'oob_internal_writer_unattested')
    const imds = custody({
      sentinelReceipts: [
        receipt({
          token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
          receiptKind: 'imds_hit',
          receivedAtMs: 2600,
        }),
      ],
    })
    const anonImds = loopbackRound({
      control: { anonymous: true },
      probe: { anonymous: true },
      boundary: imds,
    })
    // The IMDS tier reads the same custody: an anonymous label no sealed wire custody backs is unattested too.
    assert.equal(rejectReason(anonImds), 'oob_internal_writer_unattested')
    // The broker sealed the hop's wire custody: no credential atom, no persona, nothing withheld.
    const sealedAs = (over: Partial<HostWireAuthCustody>): OobCausalHostRound => ({
      ...anonImds,
      wireAuthCustody: () => ({
        kind: 'projected',
        custody: {
          wireCredentialAtoms: [],
          setCookieTransitions: [],
          livenessAblatedAtomHmac: null,
          hostPersonaBinding: { kind: 'unbound' },
          ...over,
        },
      }),
    })
    assert.equal(settle(sealedAs({})).ok, true)
    // A persona credential the broker withheld from the hop is no anonymous visitor.
    assert.equal(
      rejectReason(sealedAs({ livenessAblatedAtomHmac: 'ab'.repeat(32) as WireBindingHmac })),
      'oob_internal_writer_unattested',
    )
    // Same attested persona on both arms keeps binding the sealed principal axis.
    assert.equal(settle(loopbackRound({ boundary: imds })).ok, true)
  })
})

// ---- pmr-c3128b15dcab: the derived K4 tier is a required discharge witness the round counter reads ----

const TIER_WITNESS_ROUTES = {
  tp_direct_derived_tier: () => directRound(),
  tp_stored_derived_tier: () => storedRound({ boundary: custody() }),
  fp_direct_external_blind: () => directRound({ boundary: { kind: 'external_blind' } }),
  fp_stored_caller_tier_attested: () =>
    storedRound({
      boundary: {
        kind: 'tier_attested',
        tier: 'internal_service_boundary',
        probeExchangeId: 'ex-trigger',
      } as unknown as OobBoundaryEvidence,
    }),
} as const

describe('pmr-c3128b15dcab derived-tier witness (producer -> kernel -> counter), corpus-routed pins', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/pmr-oob-derived-tier-witness-c3128b15dcab-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly sealedControlPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly route: keyof typeof TIER_WITNESS_ROUTES
      readonly expected: {
        readonly confirmed: boolean
        readonly reason?: string
        readonly oobBoundaryTier?: string
        readonly counter: string
      }
    }[]
  }

  test('the case is a rejecting FP pin covering the witness seam and routing every route once', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['effect-module-contract.ts', 'oob-blind-exec-effect.ts'])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/causal/effects/${f}`), f)
    const routes = corpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(TIER_WITNESS_ROUTES)))
    assert.equal(routes.length, new Set(routes).size)
  })

  for (const pin of corpus.sealedControlPins) {
    test(`${pin.side}: ${pin.id}`, () => {
      const round = TIER_WITNESS_ROUTES[pin.route]()
      const result = settle(round)
      const reason = result.ok
        ? 'confirmed'
        : `${result.rejectCode}:${'reason' in result.unsat ? result.unsat.reason : result.unsat.cause.kind}`
      assert.equal(result.ok, pin.expected.confirmed, reason)
      if (pin.expected.reason !== undefined) assert.equal(reason, pin.expected.reason)
      assert.equal(tierOf(result), pin.expected.oobBoundaryTier ?? null)
      assert.equal(oobCausalCounterOf(result, round.boundary.kind), pin.expected.counter)
    })
  }
})
