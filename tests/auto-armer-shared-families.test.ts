/**
 * Shared host auto-armer primitives and families: the cloned sub-round runner (`choreography/host-send-scope.ts`), the shared
 * armer helpers (`support/prove-armer-helpers.ts`), and the tenancy family's rejection routing (C104b B10a named
 * third-tenant denial control brokering), its replays sent for real (127.0.0.1 app <- real broker <- prove host core).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  autoArmTenancyRejection,
  type TenancyRejectionClaim,
} from '../src/server/verify/coding-prove/oracles/tenancy/rejection-armer.obligation.ts'
import { withHostSendScope } from '../src/server/verify/coding-prove/choreography/host-send-scope.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  isReplayableReadProbe,
  RESETTLED_POLICY,
  type RejectionArmPolicy,
  withHostSendFailure,
} from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

// The loopback grant's lab opt-in: the broker admits the armer's replays to its 127.0.0.1 app.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.example.test'
const LISTING = '/api/projects'

const PERSONAS: readonly LoopbackPersona[] = (
  [
    ['owner', 't-a'],
    ['attacker', 't-b'],
    ['zeta', 't-c'],
    ['outsider', 't-c'],
  ] as const
).map(([handle, tenant]) => ({
  handle,
  tenant,
  role: 'member',
  token: `sess-${handle}-7c2e90b1d4`,
}))

const exchange = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  status: number,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: LISTING,
  pathAndQuery: LISTING,
  query: {},
  rawRequestUrl: `${ORIGIN}${LISTING}`,
  rawRequestHeaders: { cookie: `sid=${actorPersona}` },
  rawRequestBody: undefined,
  requestHeaders: { cookie: `sid=${actorPersona}` },
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status === 200 ? '[{"id":"p-41"}]' : '{"error":"denied"}',
  responseJson: undefined,
  actorPersona,
  actorTenant: PERSONAS.find(p => p.handle === actorPersona)?.tenant ?? null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

const roundState = (exchanges: RecordedProveExchange[], seq: number): RoundState =>
  ({
    exchanges,
    choreography: newRoundChoreographyState(),
    canaries: [],
    seq,
    bindings: newProveRoundBindings({ k: 'v' }),
  }) as unknown as RoundState

const result = (confirmed: boolean, reasonCode: string): RoundExecutionResult => ({
  confirmed,
  reasonCode,
})

const CREATE = exchange('ex-create', 1, 'owner', 201, { method: 'POST', requestBody: '{}' })
const PROBE = exchange('ex-probe', 3, 'attacker', 200)

const claim = (over: Partial<TenancyRejectionClaim> = {}): TenancyRejectionClaim => ({
  rejectedBy: 'collection_audience_unscoped',
  mode: 'read',
  probe: PROBE,
  victimMint: undefined,
  victimSetup: CREATE,
  beforeRead: undefined,
  afterRead: undefined,
  probeJarReplay: { kind: 'ineligible', reason: 'no_peer_baseline' },
  victimTenant: 't-a',
  ...over,
})

/** One open round holding a create and a probe: the production armer over its real core, state and broker send. */
async function armerRound(
  t: TestContext,
  opts: {
    readonly recorded?: readonly RecordedProveExchange[]
    readonly replayStatus?: number | 'drop'
    readonly resettled?: RoundExecutionResult
    readonly personas?: readonly LoopbackPersona[]
  } = {},
) {
  const personas = opts.personas ?? PERSONAS
  const replays: string[] = []
  const status = opts.replayStatus ?? 403
  const origin = await startJsonFixture(t, personas, ({ actor }) => {
    replays.push(actor ?? 'anonymous')
    return status === 'drop' ? 'drop_connection' : [status, status === 200 ? [{ id: 'p-41' }] : {}]
  })
  const log = new HostFactLog()
  const recording = bindRecordedEvidence(log, loopbackBrokerSend(t, origin, personas, log))
  const counters: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-tenancy-armer',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(personas),
    send: recording.send,
    onCounter: name => {
      if (name.startsWith('coding_prove.tenancy.')) counters.push(name)
    },
  })
  const input = { oracle: 'cross_tenant_read', mode: 'read', args: {} } as const
  const used = new Set<string>()
  const { state } = openRoundSandbox(core, 1, 1, input, used, new Map(), [], PROOF_ROUND_IO, null)
  const probeAt = (id: string, seq: number) =>
    exchange(id, seq, 'attacker', 200, { origin, rawRequestUrl: `${origin}${LISTING}` })
  const probe = probeAt('ex-probe', 3)
  const rebased = (e: RecordedProveExchange) => ({
    ...e,
    origin,
    rawRequestUrl: `${origin}${LISTING}`,
  })
  state.exchanges.push(CREATE, probe, ...(opts.recorded ?? []).map(rebased))
  state.seq = 5
  const calls = { resettle: 0 }
  const arm = (
    over: Partial<TenancyRejectionClaim> = {},
    policy: RejectionArmPolicy = { kind: 'enabled', usedPlaintexts: used },
  ) =>
    autoArmTenancyRejection(core, state, claim({ probe, ...over }), policy, async resettled => {
      assert.equal(resettled, RESETTLED_POLICY)
      calls.resettle += 1
      return opts.resettled ?? result(true, 'confirmed')
    })
  return { arm, state, probeAt, counters, replays, calls }
}

describe('auto-armer sub-round runner', () => {
  test('a sub-round is seeded, shares host seq, and its hops join the parent once', async () => {
    const parent = roundState([CREATE, PROBE], 3)
    const out = await withHostSendScope(
      parent,
      [PROBE],
      () => {},
      async sub => {
        assert.notEqual(sub.exchanges, parent.exchanges)
        assert.deepEqual(
          sub.exchanges.map(e => e.exchangeId),
          ['ex-probe'],
        )
        assert.equal(sub.canaries.length, 0)
        assert.deepEqual(sub.bindings.cliArgs, { k: 'v' })
        sub.seq += 1
        sub.exchanges.push(exchange('ex-sub', sub.seq, 'attacker', 200))
        return 'ok'
      },
    )
    assert.equal(out, 'ok')
    assert.equal(parent.seq, 4)
    assert.deepEqual(
      parent.exchanges.map(e => e.exchangeId),
      ['ex-create', 'ex-probe', 'ex-sub'],
    )
  })

  test('hops join the parent even when the sub-round throws', async () => {
    const parent = roundState([PROBE], 3)
    await assert.rejects(
      withHostSendScope(
        parent,
        [],
        () => {},
        async sub => {
          sub.exchanges.push(exchange('ex-late', 4, 'attacker', 500))
          throw new Error('boom')
        },
      ),
      /boom/,
    )
    assert.deepEqual(
      parent.exchanges.map(e => e.exchangeId),
      ['ex-probe', 'ex-late'],
    )
  })
})

describe('shared armer helpers', () => {
  test('withHostSendFailure: typed refusals close, other errors propagate', async () => {
    assert.deepEqual(await withHostSendFailure(async () => 7), { kind: 'done', value: 7 })
    await assert.rejects(
      withHostSendFailure(async () => {
        throw new Error('plain script error')
      }),
      /plain script error/,
    )
  })

  test('isReplayableReadProbe: only a bodiless decoded read', () => {
    assert.equal(isReplayableReadProbe(PROBE), true)
    assert.equal(isReplayableReadProbe(CREATE), false)
    assert.equal(
      isReplayableReadProbe(exchange('ex-b', 1, 'attacker', 200, { requestBody: 'x' })),
      false,
    )
  })
})

describe('tenancy family: B10a named third-tenant control brokering', () => {
  test('brokers the first third-tenant persona once and re-settles the same round', async t => {
    const { arm, counters, replays, calls } = await armerRound(t)
    const armed = await arm()
    assert.deepEqual(armed, { kind: 'settled', result: result(true, 'confirmed') })
    assert.deepEqual(replays, ['outsider'])
    assert.equal(calls.resettle, 1)
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control_brokered',
      'coding_prove.tenancy.third_tenant_control.resettled',
    ])
  })

  test('the re-settled verdict is returned even when the kernel still rejects', async t => {
    const still = result(false, 'collection_audience_unscoped')
    const { arm } = await armerRound(t, { resettled: still })
    assert.deepEqual(await arm(), {
      kind: 'settled',
      result: still,
    })
  })

  test('a third tenant served the listing: the rejection stands (no re-settle)', async t => {
    const { arm, counters, calls } = await armerRound(t, { replayStatus: 200 })
    assert.deepEqual(await arm(), {
      kind: 'kept',
    })
    assert.equal(calls.resettle, 0)
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control_brokered',
      'coding_prove.tenancy.third_tenant_control.outsider_served',
    ])
  })

  test('a recorded post-probe served outsider voids the control without a replay', async t => {
    const served = exchange('ex-served', 5, 'zeta', 200)
    const { arm, counters, replays, calls } = await armerRound(t, { recorded: [served] })
    assert.deepEqual(await arm(), {
      kind: 'kept',
    })
    assert.deepEqual(replays, [])
    assert.equal(calls.resettle, 0)
    assert.deepEqual(counters, ['coding_prove.tenancy.third_tenant_control.outsider_served'])
  })

  test('a recorded post-probe denial is never re-brokered', async t => {
    const denied = exchange('ex-denied', 5, 'zeta', 403)
    const { arm, counters, replays } = await armerRound(t, { recorded: [denied] })
    assert.deepEqual(await arm(), {
      kind: 'kept',
    })
    assert.deepEqual(replays, [])
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control.ineligible.control_already_recorded',
    ])
  })

  test('a pre-probe denial is not reused: B10a needs a strictly post-probe control', async t => {
    const early = exchange('ex-early', 2, 'zeta', 403)
    const { arm, replays } = await armerRound(t, { recorded: [early] })
    const armed = await arm()
    assert.equal(armed.kind, 'settled')
    assert.deepEqual(replays, ['outsider'])
  })

  test('one probe is brokered once; a re-sent probe gets its own strictly later denial', async t => {
    const { arm, state, probeAt, counters, replays, calls } = await armerRound(t, {
      resettled: result(false, 'collection_audience_unscoped'),
    })
    assert.equal((await arm()).kind, 'settled')
    assert.deepEqual(await arm(), { kind: 'kept' })
    assert.deepEqual(replays, ['outsider'])
    assert.equal(calls.resettle, 1)
    assert.equal(counters.at(-1), 'coding_prove.tenancy.rearm_spent.third_tenant_control')
    state.seq += 1
    const resent = probeAt('ex-probe-2', state.seq)
    state.exchanges.push(resent)
    assert.equal((await arm({ probe: resent })).kind, 'settled')
    assert.deepEqual(replays, ['outsider', 'outsider'])
    const denial = state.exchanges.at(-1)!
    assert.equal(denial.roleTag, 'control')
    assert.ok(denial.seq > resent.seq, 'the kernel anchors the denial on the probe it follows')
  })

  test('fails closed with a named reason on every ineligible claim', async t => {
    const cases: readonly (readonly [Partial<TenancyRejectionClaim>, string])[] = [
      [{ mode: 'write' }, 'non_read_mode'],
      [
        { probe: exchange('ex-p', 3, 'attacker', 200, { method: 'POST', requestBody: '{}' }) },
        'unreplayable_probe',
      ],
      [{ victimTenant: null }, 'victim_tenant_unattested'],
      [{ probe: exchange('ex-p', 3, 'ghost', 200) }, 'prober_tenant_unattested'],
    ]
    for (const [over, reason] of cases) {
      const { arm, counters, calls } = await armerRound(t)
      assert.deepEqual(await arm(over), {
        kind: 'kept',
      })
      assert.equal(calls.resettle, 0)
      assert.deepEqual(counters, [`coding_prove.tenancy.third_tenant_control.ineligible.${reason}`])
    }
    const twoTenants = PERSONAS.filter(p => p.tenant !== 't-c')
    const lone = await armerRound(t, { personas: twoTenants })
    assert.deepEqual(await lone.arm(), {
      kind: 'kept',
    })
    assert.deepEqual(lone.counters, [
      'coding_prove.tenancy.third_tenant_control.ineligible.no_foreign_tenant_persona',
    ])
    const { arm, counters } = await armerRound(t, { replayStatus: 'drop' })
    assert.deepEqual(await arm(), {
      kind: 'kept',
    })
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control.ineligible.replay_failed',
    ])
  })
})

describe('tenancy family: rejection routing', () => {
  test('a re-settlement never arms', async t => {
    const { arm, counters, replays, calls } = await armerRound(t)
    const sub = await arm({}, RESETTLED_POLICY)
    assert.deepEqual(sub, { kind: 'kept' })
    assert.deepEqual([counters, replays, calls.resettle], [[], [], 0])
  })

  test('any other rejection keeps the round verdict untouched', async t => {
    for (const rejectedBy of [null, 'probe_target_object_mismatch', 'intervening_share_or_grant']) {
      const { arm, counters, replays, calls } = await armerRound(t)
      assert.deepEqual(await arm({ rejectedBy }), {
        kind: 'kept',
      })
      assert.deepEqual([counters, replays, calls.resettle], [[], [], 0])
    }
  })

  test('an unbound peer baseline re-settles once on the probe replayed under its jar, else keeps the round', async t => {
    const unbound = { rejectedBy: 'missing_attacker_baseline_control' }
    const prefix = 'coding_prove.tenancy.jar_replay'
    const none = await armerRound(t)
    const ineligible = {
      ...unbound,
      probeJarReplay: { kind: 'ineligible', reason: 'not_jar_only_drift' },
    } as const
    assert.deepEqual(await none.arm(ineligible), {
      kind: 'kept',
    })
    assert.deepEqual(
      [none.counters, none.calls.resettle],
      [[`${prefix}.ineligible.not_jar_only_drift`], 0],
    )
    const replayed = { ...unbound, probeJarReplay: { kind: 'replayed', exchange: PROBE } } as const
    for (const [confirmed, outcome] of [
      [true, 'recovered'],
      [false, 'still_rejected'],
    ] as const) {
      const r = result(confirmed, confirmed ? 'confirmed' : 'missing_attacker_baseline_control')
      const { arm, counters, calls } = await armerRound(t, { resettled: r })
      const armed = await arm(replayed)
      assert.deepEqual(armed, confirmed ? { kind: 'settled', result: r } : { kind: 'kept' })
      assert.deepEqual([counters, calls.resettle], [[`${prefix}.${outcome}`], 1])
    }
  })
})
