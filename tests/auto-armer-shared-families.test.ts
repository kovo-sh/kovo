/**
 * Shared host auto-armer primitives and families: the cloned sub-round runner (`auto-armer/sub-round.ts`), the shared
 * armer helpers (`support/prove-armer-helpers.ts`), and the tenancy family's rejection routing (C104b B10a named third-tenant denial control brokering) over the real `armForeignTenantPeerControl`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  autoArmTenancyRejection,
  type TenancyAutoArmPorts,
  type TenancyRejectionClaim,
} from '../src/server/verify/coding-prove/oracles/tenancy/rejection-armer.obligation.ts'
import { withSubRound } from '../src/server/verify/coding-prove/auto-armer/sub-round.ts'
import { armForeignTenantPeerControl } from '../src/server/verify/coding-prove/tactics/third-tenant-control.tactic.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { PrgWitnessOutcome } from '../src/server/verify/coding-prove/prove-prg-disjoint-witness.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  isReplayableReadProbe,
  RESETTLED_POLICY,
  withHostSendFailure,
} from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'

const ORIGIN = 'https://app.example.test'
const LISTING = '/api/projects'

const persona = (
  id: string,
  tenant: string | null,
  authenticated = true,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: null,
  authenticated,
  routingHeaders: {},
})
const PERSONAS: ReadonlyMap<string, CodingProvePersonaInfo> = new Map([
  ['owner', persona('owner', 't-a')],
  ['attacker', persona('attacker', 't-b')],
  ['zeta', persona('zeta', 't-c')],
  ['outsider', persona('outsider', 't-c')],
  ['anonymous', persona('anonymous', null, false)],
])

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
  actorTenant: PERSONAS.get(actorPersona)?.tenant ?? null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

const roundState = (exchanges: RecordedProveExchange[], seq: number): RoundState =>
  ({
    exchanges,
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

/** One canonical fake of the tenancy armer ports over the real foreign-peer control arm. */
function fakePorts(opts: {
  readonly recorded?: readonly RecordedProveExchange[]
  readonly replayStatus?: number | 'throw'
  readonly resettled?: RoundExecutionResult
  readonly personas?: ReadonlyMap<string, CodingProvePersonaInfo>
  readonly witness?: PrgWitnessOutcome
}) {
  const counters: string[] = []
  const replays: string[] = []
  const calls = { resettle: 0, witness: 0 }
  const recorded = [CREATE, PROBE, ...(opts.recorded ?? [])]
  const ports: TenancyAutoArmPorts = {
    onCounter: name => counters.push(name),
    recorded: () => [...recorded],
    armOutsiderControl: input =>
      armForeignTenantPeerControl(
        {
          personaMap: opts.personas ?? PERSONAS,
          replayAsPersona: async (peer, probe) => {
            replays.push(peer)
            if (opts.replayStatus === 'throw') throw new Error('transport refused')
            const replay = exchange(`ex-replay-${peer}`, 10, peer, opts.replayStatus ?? 403, {
              path: probe.path,
              pathAndQuery: probe.pathAndQuery,
              rawRequestUrl: probe.rawRequestUrl,
              roleTag: 'control',
            })
            recorded.push(replay)
            return replay
          },
        },
        input,
      ),
    recordPrgWitness: async () => {
      calls.witness += 1
      return opts.witness ?? { kind: 'ineligible', reason: 'create_not_prg' }
    },
    replayOnBeforeJar: async () => ({ kind: 'ineligible', reason: 'no_owner_readbacks' }),
    resettle: async () => {
      calls.resettle += 1
      return opts.resettled ?? result(true, 'confirmed')
    },
  }
  return { ports, counters, replays, calls }
}

const ENABLED = { kind: 'enabled', usedPlaintexts: new Set<string>() } as const

describe('auto-armer sub-round runner', () => {
  test('a sub-round is seeded, shares host seq, and its hops join the parent once', async () => {
    const parent = roundState([CREATE, PROBE], 3)
    const out = await withSubRound(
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
      withSubRound(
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
  test('brokers the first third-tenant persona once and re-settles the same round', async () => {
    const { ports, counters, replays, calls } = fakePorts({})
    const armed = await autoArmTenancyRejection(claim(), ENABLED, ports)
    assert.deepEqual(armed, { kind: 'settled', result: result(true, 'confirmed') })
    assert.deepEqual(replays, ['outsider'])
    assert.equal(calls.resettle, 1)
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control_brokered',
      'coding_prove.tenancy.third_tenant_control.resettled',
    ])
  })

  test('the re-settled verdict is returned even when the kernel still rejects', async () => {
    const still = result(false, 'collection_audience_unscoped')
    const { ports } = fakePorts({ resettled: still })
    assert.deepEqual(await autoArmTenancyRejection(claim(), ENABLED, ports), {
      kind: 'settled',
      result: still,
    })
  })

  test('a third tenant served the listing: the rejection stands (no re-settle)', async () => {
    const { ports, counters, calls } = fakePorts({ replayStatus: 200 })
    assert.deepEqual(await autoArmTenancyRejection(claim(), ENABLED, ports), {
      kind: 'kept',
    })
    assert.equal(calls.resettle, 0)
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control_brokered',
      'coding_prove.tenancy.third_tenant_control.outsider_served',
    ])
  })

  test('a recorded post-probe served outsider voids the control without a replay', async () => {
    const served = exchange('ex-served', 5, 'zeta', 200)
    const { ports, counters, replays, calls } = fakePorts({ recorded: [served] })
    assert.deepEqual(await autoArmTenancyRejection(claim(), ENABLED, ports), {
      kind: 'kept',
    })
    assert.deepEqual(replays, [])
    assert.equal(calls.resettle, 0)
    assert.deepEqual(counters, ['coding_prove.tenancy.third_tenant_control.outsider_served'])
  })

  test('a recorded post-probe denial is never re-brokered', async () => {
    const denied = exchange('ex-denied', 5, 'zeta', 403)
    const { ports, counters, replays } = fakePorts({ recorded: [denied] })
    assert.deepEqual(await autoArmTenancyRejection(claim(), ENABLED, ports), {
      kind: 'kept',
    })
    assert.deepEqual(replays, [])
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control.ineligible.control_already_recorded',
    ])
  })

  test('a pre-probe denial is not reused: B10a needs a strictly post-probe control', async () => {
    const early = exchange('ex-early', 2, 'zeta', 403)
    const { ports, replays } = fakePorts({ recorded: [early] })
    const armed = await autoArmTenancyRejection(claim(), ENABLED, ports)
    assert.equal(armed.kind, 'settled')
    assert.deepEqual(replays, ['outsider'])
  })

  test('fails closed with a named reason on every ineligible claim', async () => {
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
      const { ports, counters, calls } = fakePorts({})
      assert.deepEqual(await autoArmTenancyRejection(claim(over), ENABLED, ports), {
        kind: 'kept',
      })
      assert.equal(calls.resettle, 0)
      assert.deepEqual(counters, [`coding_prove.tenancy.third_tenant_control.ineligible.${reason}`])
    }
    const twoTenants = new Map([...PERSONAS].filter(([, p]) => p.tenant !== 't-c'))
    const lone = fakePorts({ personas: twoTenants })
    assert.deepEqual(await autoArmTenancyRejection(claim(), ENABLED, lone.ports), {
      kind: 'kept',
    })
    assert.deepEqual(lone.counters, [
      'coding_prove.tenancy.third_tenant_control.ineligible.no_foreign_tenant_persona',
    ])
    const { ports, counters } = fakePorts({ replayStatus: 'throw' })
    assert.deepEqual(await autoArmTenancyRejection(claim(), ENABLED, ports), {
      kind: 'kept',
    })
    assert.deepEqual(counters, [
      'coding_prove.tenancy.third_tenant_control.ineligible.replay_failed',
    ])
  })
})

describe('tenancy family: rejection routing', () => {
  test('a re-settlement never arms', async () => {
    const { ports, counters, replays, calls } = fakePorts({})
    const sub = await autoArmTenancyRejection(claim(), RESETTLED_POLICY, ports)
    assert.deepEqual(sub, { kind: 'kept' })
    assert.deepEqual([counters, replays, calls.resettle], [[], [], 0])
  })

  test('any other rejection keeps the round verdict untouched', async () => {
    for (const rejectedBy of [null, 'probe_target_object_mismatch', 'intervening_share_or_grant']) {
      const { ports, counters, replays, calls } = fakePorts({})
      assert.deepEqual(await autoArmTenancyRejection(claim({ rejectedBy }), ENABLED, ports), {
        kind: 'kept',
      })
      assert.deepEqual([counters, replays, calls.resettle, calls.witness], [[], [], 0, 0])
    }
  })

  test('an unbound peer baseline re-settles once on the probe replayed under its jar, else keeps the round', async () => {
    const unbound = { rejectedBy: 'missing_attacker_baseline_control' }
    const prefix = 'coding_prove.tenancy.jar_replay'
    const none = fakePorts({})
    const ineligible = claim({
      ...unbound,
      probeJarReplay: { kind: 'ineligible', reason: 'not_jar_only_drift' },
    })
    assert.deepEqual(await autoArmTenancyRejection(ineligible, ENABLED, none.ports), {
      kind: 'kept',
    })
    assert.deepEqual(
      [none.counters, none.calls.resettle],
      [[`${prefix}.ineligible.not_jar_only_drift`], 0],
    )
    const replayed = claim({ ...unbound, probeJarReplay: { kind: 'replayed', exchange: PROBE } })
    for (const [confirmed, outcome] of [
      [true, 'recovered'],
      [false, 'still_rejected'],
    ] as const) {
      const r = result(confirmed, confirmed ? 'confirmed' : 'missing_attacker_baseline_control')
      const { ports, counters, calls } = fakePorts({ resettled: r })
      const armed = await autoArmTenancyRejection(replayed, ENABLED, ports)
      assert.deepEqual(armed, confirmed ? { kind: 'settled', result: r } : { kind: 'kept' })
      assert.deepEqual([counters, calls.resettle], [[`${prefix}.${outcome}`], 1])
    }
  })

  test('a missing object binding records the PRG witness once; only a confirmed re-settle replaces the verdict', async () => {
    const unbound = claim({ rejectedBy: 'victim_object_binding_missing' })
    const kept = { kind: 'kept' }
    const recorded = { kind: 'recorded' } as const
    const still = result(false, 'victim_object_binding_missing')
    const cases = [
      [
        { witness: recorded },
        { kind: 'settled', result: result(true, 'confirmed') },
        1,
        'recovered',
      ],
      [{ witness: recorded, resettled: still }, kept, 1, 'still_unbound'],
      [{}, kept, 0, 'ineligible.create_not_prg'],
    ] as const
    for (const [opts, armed, resettles, suffix] of cases) {
      const { ports, counters, calls } = fakePorts(opts)
      assert.deepEqual(await autoArmTenancyRejection(unbound, ENABLED, ports), armed)
      assert.deepEqual([calls.witness, calls.resettle], [1, resettles])
      assert.deepEqual(counters, [`coding_prove.tenancy.prg_witness.${suffix}`])
    }
  })
})
