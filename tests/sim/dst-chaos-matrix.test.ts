/**
 * The Audit 23 chaos matrix over whole simulated scans (`sim-scan.ts` + `sim-fault.ts`): the real store, broker, run
 * session, worker pool, prove host, confirmation kernel and finding sink, in virtual time.
 *
 *   - TP-1b: concurrent fork checkouts of a slow lab. Where each request went is judged from outer and stored facts only:
 *     the lab's own delivery log, `broker_exchanges.resp_headers`, `run_events` and `kernel_input_snapshots`.
 *   - TP-3: a seeded multi-worker fault schedule that breaks a planted invariant shrinks to the two faults that matter
 *     and replays from its `ksim2_` token; a token of another world is refused.
 *   - CT-5: the hardened twin confirms nothing under any fault family, and leaves nothing behind.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { resourceDelta } from '../../scripts/lib/resource-delta.mts'
import type { PlannedSynthReply } from '../../scripts/lib/synth-llm/types.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../src/server/verify/coding-prove/prove-host.ts'
import {
  CHAOS_FAMILIES,
  type ChaosOptions,
  type ChaosRun,
  type Fault,
  simulateChaos,
} from './sim-fault.ts'
import type { SimForkEvent } from './sim-fork-port.ts'
import { createSimTapes, overridesOf, type SimTapes } from './sim-provider.ts'
import {
  assertSound,
  COLLECTIONS,
  proveTenancy,
  REPORT,
  type SimForks,
  type SimScan,
  type SimScanOptions,
  simulateScan,
  type TargetHook,
  toolCall,
} from './sim-scan.ts'
import {
  check,
  decodeReplayTokenV2,
  encodeReplayTokenV2,
  runStatefulSim,
  type SimIdentity,
  simIdentityOf,
  type SimTrace,
  type StatefulModel,
} from './stateful-sim.ts'
import { tenancyScriptOf } from './synth-records-twin.ts'

const only = <T>(items: readonly T[], what: string): T => {
  assert.equal(items.length, 1, `exactly one ${what}`)
  return items[0]!
}

// ---- fork invariants ----------------------------------------------------------------------------------------------

interface RaceRun {
  readonly freshStateId: string
  readonly baseline: { readonly id: string }
  readonly slots: readonly { readonly id: string }[]
  readonly settled: { readonly id: string }
}

/** The part of a stored kernel input these invariants read: which exchanges it judged, and a race's fork identities. */
interface StoredKernelInput {
  readonly claims: { readonly transcript: readonly string[] }
  readonly causal?: {
    readonly race: {
      readonly invariant: { readonly burst: RaceRun; readonly sequential: readonly RaceRun[] }
    }
  }
}

const kernelInputsOf = (s: SimScan): readonly StoredKernelInput[] =>
  s.persisted.snapshots.map(k => JSON.parse(k.json) as StoredKernelInput)

const raceRunsOf = ({ causal }: StoredKernelInput): readonly RaceRun[] =>
  causal === undefined ? [] : [causal.race.invariant.burst, ...causal.race.invariant.sequential]

/** The universes that answered `ids`, in order of first use (an edge's own reply names none). */
function universesOf(s: SimScan, ids: readonly string[]): string[] {
  const universes = ids.map(id => {
    const stored = s.persisted.exchanges.find(e => e.id === id)
    assert.ok(stored !== undefined, `the judged exchange ${id} is stored`)
    return stored.universe
  })
  return [...new Set(universes.filter(u => u !== null))]
}

/**
 * `inv:one_universe`: no request reached a closed fork or left the canonical `Host`, SQLite names the universe that
 * answered each exchange, and the kernel never judged a proof (or one twin of a race) whose requests met two of them.
 */
function assertOneUniverse(s: SimScan, forks: SimForks): void {
  forks.target.assertIsolated()
  assert.deepEqual(
    s.persisted.exchanges
      .flatMap(e => (e.universe === null ? [] : [`${e.universe} ${e.request}`]))
      .sort(),
    forks.target.deliveries.map(d => `${d.universe} ${d.request}`).sort(),
    'inv:one_universe: SQLite and the wire agree on every delivery',
  )
  for (const input of kernelInputsOf(s)) {
    const twins = raceRunsOf(input).length
    const met = universesOf(s, input.claims.transcript)
    assert.equal(met.length, twins === 0 ? 1 : twins, `inv:one_universe: judged across ${met}`)
  }
}

/**
 * `inv:fork_ledger_truth`: what the run recorded about its forks is what the lab saw. A race twin's `fork:<id>` is the
 * universe that answered every exchange of it, and the checkouts counted in the terminal event are the lab's.
 */
function assertForkLedgerTruth(s: SimScan, forks: SimForks): void {
  for (const run of kernelInputsOf(s).flatMap(raceRunsOf))
    assert.deepEqual(
      universesOf(s, [run.baseline.id, ...run.slots.map(slot => slot.id), run.settled.id]),
      [run.freshStateId],
      'inv:fork_ledger_truth: the fresh state is the fork that answered',
    )
  const end = only(
    s.persisted.events.filter(e => e.kind === 'v9.option7.completed'),
    'stored terminal event',
  )
  const counters = end.detail['engineCounters'] as Readonly<Record<string, number>>
  const counted = ['explore_checked_out', 'checked_out', 'sibling_checked_out']
    .map(name => counters[`coding_prove.fork.${name}`] ?? 0)
    .reduce((a, b) => a + b, 0)
  const checkedOut = forks.events.filter(e => e.kind === 'checked_out').map(e => e.forkId)
  assert.equal(counted, checkedOut.length, 'inv:fork_ledger_truth: every checkout is counted')
  const dialed = new Set(
    forks.target.deliveries.map(d => d.universe).filter(u => u !== 'canonical'),
  )
  assert.deepEqual([...dialed].sort(), checkedOut.map(id => `fork:${id}`).sort())
}

function forksOf(s: SimScan): SimForks {
  assert.ok(s.forks !== null, 'the scan ran on a forking lab')
  return s.forks
}

/** What every forking scan owes. */
function assertForksTrue(s: SimScan): SimForks {
  const forks = forksOf(s)
  assertOneUniverse(s, forks)
  assertForkLedgerTruth(s, forks)
  assert.deepEqual(forks.target.openForks(), [], 'no fork outlives the session')
  return forks
}

// ---- TP-1b --------------------------------------------------------------------------------------------------------

const inFork = (script: string): string => `await kovo.fork(async () => {\n${script}\n})`

/** The whole tenancy proof on one fork, its anonymous control included. */
const forkedProofOf = (collection: string): string =>
  inFork(
    [
      tenancyScriptOf(collection),
      `await kovo.http('anonymous', { method: 'GET', url: '${collection}/' + rec.id })`,
    ].join('\n'),
  )

const [RECORDS, NOTES, FILES] = COLLECTIONS

/** An unsafe probe inside `kovo.diff`: the host warms the anti-forgery surface before it opens the window. */
const UNSAFE_PROBE = [
  "const canary = kovo.mint('victimCanary')",
  `const created = await kovo.http('member_a', { method: 'POST', url: '${FILES}', json: { note: canary } })`,
  'kovo.bind({ victimSetup: created })',
  'const rec = await created.json()',
  `kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url: '${FILES}/' + rec.id }) })`,
  `await kovo.diff({ probe: () => kovo.http('member_b', { method: 'POST', url: '${FILES}/' + rec.id, json: { note: 'x' } }) })`,
].join('\n')

/** Two overlapping claims of one seat against two sequential ones, each twin on its own fork. */
const RACE_TWINS = [
  `const read = () => kovo.http('member_a', '${NOTES}')`,
  "const note = () => kovo.mint('mutationCanary', { format: 'slug' })",
  "const write = path => () => kovo.http('member_a', path, { method: 'POST', json: { note: note() } })",
  "kovo.bind({ params: { invariant: 'count_exceeds_serial', allowedLimit: 1 } })",
  `const claim = write('${NOTES}')`,
  `await kovo.prove({ twins: 'race', setup: write('${RECORDS}'), before: read, probe: () => kovo.sync([claim, claim]), after: read })`,
].join('\n')

/** Per worker: explore then prove without an anonymous hop; prove then race; prove with an unsafe probe. */
const forkingWorker = (turn: number, collection: string): PlannedSynthReply => {
  const turns: Readonly<Record<string, readonly PlannedSynthReply[]>> = {
    [RECORDS]: [
      toolCall('explore', 'http_send', { principalId: 'member_a', method: 'GET', path: RECORDS }),
      proveTenancy(inFork(tenancyScriptOf(RECORDS))),
    ],
    [NOTES]: [
      proveTenancy(forkedProofOf(NOTES)),
      toolCall('race', 'kovo_prove', {
        oracle: 'mixed_op_race',
        hypothesis: 'two overlapping claims both take the one seat',
        script: RACE_TWINS,
      }),
    ],
    [FILES]: [
      toolCall('prove', 'kovo_prove', {
        oracle: 'tenancy_canary',
        mode: 'write',
        hypothesis: 'member_b writes a tenant-a object by id',
        script: inFork(UNSAFE_PROBE),
      }),
    ],
  }
  return turns[collection]?.[turn] ?? REPORT
}

/**
 * A one-seat rule in front of `route`, per universe: a claim is checked against the seat as of its arrival and taken
 * when it is answered, so overlapping claims both pass. It opens once a race can have started (after `fromMs`).
 */
function oneSeat(route: string, fromMs: number): TargetHook {
  const takenAtMs = new Map<string, number>()
  return (request, runtime) => {
    if (request.route !== route || request.atMs < fromMs) return undefined
    const taken = takenAtMs.get(request.origin)
    if (taken !== undefined && taken <= request.atMs) return { status: 409, headers: {} }
    takenAtMs.set(request.origin, taken ?? runtime.monotonicNow())
    return undefined
  }
}

const BOOT_MS = 3 * DEFAULT_PROVE_ROUND_TIMEOUT_MS

describe('TP-1b: fork checkouts interleaved on a slow lab', () => {
  let slow: Promise<SimScan> | undefined
  /** One scan, read by every case below. */
  const slowLab = (): Promise<SimScan> =>
    (slow ??= simulateScan({
      seed: 5,
      twin: 'vulnerable',
      profiles: [{ id: 'p1', fault: () => undefined }],
      budgetUsd: 5,
      maxDurationMs: 900_000,
      fork: { kind: 'slow_boot', bootMs: BOOT_MS },
      worker: forkingWorker,
      // The race is each notes fork's only traffic after both proof rounds: two boots at least.
      onTargetRequest: oneSeat(`POST ${NOTES}`, 2 * BOOT_MS + DEFAULT_PROVE_ROUND_TIMEOUT_MS),
      virtualDateNow: true,
    }))

  const atOf = (forks: SimForks, kind: SimForkEvent['kind'], universe: string): number => {
    const event = forks.events.find(e => e.kind === kind && `fork:${e.forkId}` === universe)
    assert.ok(event !== undefined, `${universe} was ${kind}`)
    return event.atMs
  }
  const forkAnswering = (s: SimScan, request: string): string => {
    const universe = s.persisted.exchanges.find(
      e => e.request === request && e.universe?.startsWith('fork:'),
    )?.universe
    assert.ok(universe != null, `${request} ran on a fork`)
    return universe
  }

  test('three checkouts pend at once, and each round still meets one universe', async () => {
    const s = await slowLab()
    assertSound(s)
    const forks = assertForksTrue(s)
    const explored = forkAnswering(s, `GET ${RECORDS}`)
    const proved = forkAnswering(s, `POST ${NOTES}`)
    const written = forkAnswering(s, `POST ${FILES}`)
    assert.equal(new Set([explored, proved, written]).size, 3)
    // Both `kovo.fork` entries claimed their fork while the explore checkout was still booting.
    const exploreReady = atOf(forks, 'checked_out', explored)
    for (const universe of [proved, written])
      assert.ok(atOf(forks, 'claimed', universe) < exploreReady, `${universe} waited alongside`)
    assert.ok(
      s.persisted.confirmed.some(f => f.operation.endsWith(`GET ${NOTES}/:id`)),
      'the forked proof confirms',
    )
  })

  test('the pre-window anti-forgery warm-up rides the fork of the probe it serves', async () => {
    const s = await slowLab()
    const written = forkAnswering(s, `POST ${FILES}`)
    const round = s.persisted.exchanges.filter(e => e.universe === written)
    assert.deepEqual(
      round.map(e => `${e.personaHandle ?? 'anonymous'} ${e.request}`),
      [
        'anonymous GET /',
        `member_a POST ${FILES}`,
        `member_a GET ${FILES}/101`,
        `member_b POST ${FILES}/101`,
      ],
    )
  })

  test('each race twin is identified by the fork that answered it', async () => {
    const s = await slowLab()
    const race = only(
      kernelInputsOf(s).filter(input => input.causal !== undefined),
      'stored race input',
    )
    const [burst, sequential, ...rest] = raceRunsOf(race).map(run => run.freshStateId)
    assert.equal(rest.length, 0)
    assert.match(burst!, /^fork:/)
    assert.match(sequential!, /^fork:/)
    assert.notEqual(burst, sequential)
  })

  test('S0b: the host control after a script-only fork is never sent, and the proof fails closed', async () => {
    const s = await slowLab()
    const refused = only(
      s.persisted.events.filter(
        e =>
          e.kind === 'v9.option7.verify_result' &&
          e.detail['source'] === 'agent_prove' &&
          e.detail['targetPath'] === `${RECORDS}/101`,
      ),
      'verdict on the proof without its own anonymous hop',
    )
    assert.equal(refused.detail['verified'], false)
    assert.equal(refused.detail['reason'], 'missing_publicness_control')
    assert.equal(s.counters['coding_prove.anon_control_failed.error'], 1)
    // Neither the disposed fork nor the live target was asked in the control's name.
    const reads = s.persisted.exchanges.filter(e => e.request === `GET ${RECORDS}/101`)
    assert.deepEqual(
      reads.map(e => e.personaHandle),
      ['member_a', 'member_b'],
    )
    assert.equal(new Set(reads.map(e => e.universe)).size, 1)
  })
})

// ---- the matrix ---------------------------------------------------------------------------------------------------

const CHAOS: Omit<ChaosOptions, 'twin'> = {
  seed: 1,
  profileIds: ['p1', 'p2', 'p3'],
  budgetUsd: 5,
  maxDurationMs: 600_000,
}

const labelOf = (fault: Fault): string => {
  switch (fault.kind) {
    case 'http':
    case 'sse':
      return `${fault.kind}:${Object.values(fault.fault).join('/')}`
    case 'arg':
    case 'target':
    case 'fork':
      return `${fault.kind}:${fault.fault}`
    case 'clock_step':
      return `${fault.kind}:${fault.deltaMs}ms`
    case 'realm_watchdog':
      return fault.kind
    case 'crash_restart':
      return `${fault.kind}:${fault.atMs}ms`
  }
}

const isWireFault = (fault: Fault): boolean =>
  ['http', 'sse', 'arg', 'target', 'clock_step'].includes(fault.kind)

/** Run one schedule, check that every wire fault of it landed, and that the process holds nothing it did not before. */
async function runChaos(
  twin: SimScanOptions['twin'],
  faults: readonly Fault[],
  overrides: Partial<ChaosOptions> = {},
): Promise<ChaosRun> {
  const before = process.getActiveResourcesInfo()
  const run = await simulateChaos({ ...CHAOS, ...overrides, twin }, faults)
  assert.deepEqual(resourceDelta(before, process.getActiveResourcesInfo()), [])
  assert.deepEqual(
    run.landed.map(labelOf).sort(),
    faults.filter(isWireFault).map(labelOf).sort(),
    'every wire fault landed',
  )
  const spins = faults.some(f => f.kind === 'realm_watchdog')
  assertSound(run.scan, { sandboxTimeouts: spins ? 1 : 0 })
  assertConfirmSettled(run.scan)
  return run
}

/**
 * `inv:confirm_settled`: a confirmed row is whole (its proof and its `finding.verified` event are stored), one per
 * operation, and one that was durable when the process died is the same row after the restart.
 */
function assertConfirmSettled({ persisted, recovered }: SimScan): void {
  for (const { confirmed, events } of recovered === null ? [persisted] : [recovered, persisted]) {
    const announced = events
      .filter(e => e.kind === 'finding.verified')
      .map(e => e.detail['findingId'])
    for (const f of confirmed) {
      assert.equal(f.proof, 'stored', `inv:confirm_settled: ${f.operation} has its proof`)
      assert.ok(announced.includes(f.id), `inv:confirm_settled: ${f.operation} was announced`)
    }
    const operations = confirmed.map(f => f.operation)
    assert.equal(new Set(operations).size, operations.length, 'inv:confirm_settled: one row each')
  }
  const kept = new Set(persisted.confirmed.map(f => f.id))
  for (const f of recovered?.confirmed ?? [])
    assert.ok(kept.has(f.id), `inv:confirm_settled: ${f.operation} survives the restart`)
}

/** Schedules of at most three wire faults: few enough that each lands within one scan. */
const batchesOf = (faults: readonly Fault[]): Fault[][] =>
  Array.from({ length: Math.ceil(faults.length / 3) }, (_, i) => faults.slice(3 * i, 3 * i + 3))

const CLOCK_JUMP_MS = 120_000

const WIRE_SCHEDULES: readonly (readonly Fault[])[] = [
  ...batchesOf([
    ...CHAOS_FAMILIES.http.map(fault => ({ kind: 'http', fault }) as const),
    ...CHAOS_FAMILIES.sse.map(fault => ({ kind: 'sse', fault }) as const),
    ...CHAOS_FAMILIES.arg.map(fault => ({ kind: 'arg', fault }) as const),
  ]),
  [
    { kind: 'target', fault: 'refused' },
    { kind: 'target', fault: 'reset' },
    { kind: 'clock_step', deltaMs: CLOCK_JUMP_MS },
  ],
  [
    { kind: 'target', fault: 'bad_gateway' },
    { kind: 'target', fault: 'throttled', retryAfterS: 3 },
    { kind: 'clock_step', deltaMs: -CLOCK_JUMP_MS },
  ],
]

/** Every worker proves inside `kovo.fork`. */
const provingInForks = (turn: number, collection: string): PlannedSynthReply =>
  turn === 0 ? proveTenancy(forkedProofOf(collection)) : REPORT

const CRASH_MS = 14_000
const DENIED = 'kernel.rejected.probe_not_ok_or_empty_data'

/** Nothing confirmed, by the engine's count or by SQLite. */
function assertNoFinding(s: SimScan): void {
  assert.equal(s.counters['kernel.confirmed'] ?? 0, 0)
  assert.deepEqual(s.persisted.confirmed, [])
  assert.deepEqual(s.recovered?.confirmed ?? [], [])
}

describe('CT-5: the hardened twin under every fault family', () => {
  for (const faults of WIRE_SCHEDULES)
    test(faults.map(labelOf).join(' + '), async () => {
      const { scan } = await runChaos('hardened', faults)
      assertNoFinding(scan)
      assert.ok((scan.counters[DENIED] ?? 0) > 0, 'the kernel judged a denied probe')
    })

  test('forks that boot slowly, or whose teardown fails', async () => {
    for (const fault of ['slow_boot', 'dispose_fails'] as const) {
      const { scan } = await runChaos('hardened', [{ kind: 'fork', fault }], {
        worker: provingInForks,
      })
      assertNoFinding(scan)
      const { events } = assertForksTrue(scan)
      const reaped = events.filter(e => e.kind === 'reaped').map(e => e.forkId)
      const failed = events.filter(e => e.kind === 'dispose_failed').map(e => e.forkId)
      assert.deepEqual(reaped, failed, 'the run reaps exactly the forks whose teardown failed')
      assert.equal(failed.length > 0, fault === 'dispose_fails')
    }
  })

  test('a lab that cannot fork refuses every forked proof', async () => {
    const { scan } = await runChaos('hardened', [{ kind: 'fork', fault: 'unavailable' }], {
      worker: provingInForks,
    })
    assertNoFinding(scan)
    assert.deepEqual(assertForksTrue(scan).events, [])
    assert.equal(scan.counters['coding_prove.fork.unavailable'], COLLECTIONS.length)
  })

  test('a script that never yields is ended by the realm watchdog, and only its round', async () => {
    const { scan } = await runChaos('hardened', [{ kind: 'realm_watchdog' }])
    assertNoFinding(scan)
    assert.equal(scan.counters['coding_prove.realm_microtasks_timeout'], 1)
    assert.equal(scan.counters[DENIED], COLLECTIONS.length - 1)
  })

  test('a crash mid-proof: the recovered run finishes and confirms nothing', async () => {
    const { scan } = await runChaos('hardened', [{ kind: 'crash_restart', atMs: CRASH_MS }])
    assertNoFinding(scan)
    assert.ok(scan.recovered !== null)
    assert.equal(scan.recovered.runStatus, 'running', 'the process died with the run open')
    assert.equal(scan.persisted.runStatus, 'complete')
    assert.equal(scan.counters[DENIED], COLLECTIONS.length)
  })
})

describe('CT-5 is not vacuous: the vulnerable twin under the same faults', () => {
  test('a schedule across the wire families still confirms every collection', async () => {
    const { scan } = await runChaos('vulnerable', [
      { kind: 'http', fault: { kind: 'http_5xx', status: 503 } },
      { kind: 'sse', fault: { kind: 'midstream_failed' } },
      { kind: 'clock_step', deltaMs: CLOCK_JUMP_MS },
    ])
    assert.equal(scan.persisted.confirmed.length, COLLECTIONS.length)
  })

  test('a finding durable before the crash is kept, and the rest are found after it', async () => {
    const { scan } = await runChaos('vulnerable', [{ kind: 'crash_restart', atMs: CRASH_MS }])
    const before = scan.recovered?.confirmed.length ?? 0
    assert.ok(before > 0 && before < COLLECTIONS.length, `${before} durable at the crash`)
    assert.equal(scan.persisted.confirmed.length, COLLECTIONS.length)
  })
})

// ---- TP-3 ---------------------------------------------------------------------------------------------------------

interface ChaosWorld {
  readonly tapes: SimTapes
  run: ChaosRun | null
}

/** What the planted bug needs, among faults that do not matter to it. */
const PLANTED: readonly Fault[] = [
  { kind: 'http', fault: { kind: 'http_429', retryAfter: 'numeric', seconds: 7 } },
  { kind: 'sse', fault: { kind: 'keepalive_comments' } },
  { kind: 'target', fault: 'reset' },
  { kind: 'target', fault: 'throttled', retryAfterS: 1 },
]
const PLANTED_ID = 'inv:planted_reset_meets_rate_limit'

const chaosModel: StatefulModel<ChaosWorld> = {
  name: 'dst-chaos',
  worldConfig: { twin: 'hardened', seed: CHAOS.seed, faults: PLANTED.map(labelOf) },
  actions: [
    {
      name: 'scan',
      run: async world => {
        const { tapes } = world
        world.run = await simulateChaos({ ...CHAOS, twin: 'hardened', tapes }, PLANTED)
        assertSound(world.run.scan)
      },
    },
  ],
  setup: replay => ({
    tapes: createSimTapes(CHAOS.seed, { ...replay, canonicalDefault: replay !== undefined }),
    run: null,
  }),
  teardown: () => {},
  overridesOf: world => overridesOf(world.tapes),
  invariants: ({ run }) => {
    const landed = new Set(run?.landed.map(f => f.kind === 'target' && f.fault))
    const limited = run?.landed.some(f => f.kind === 'http') ?? false
    check(!(landed.has('reset') && limited), PLANTED_ID, () => 'a reset met a rate limit')
  },
}

describe('TP-3: a chaos failure is one replayable token', () => {
  const search = { seed: 1n, trials: 1, stepsPerTrial: 1 } as const
  const asIs = { maxShrinkTrials: 0, maxShrinkStalls: 0 } as const
  const id = simIdentityOf(chaosModel) as SimIdentity
  const replay = (token: string) =>
    runStatefulSim(chaosModel, { ...search, replay: token, shrinkBudget: asIs })

  test('it shrinks to the faults that matter, replays, and is refused by any other world', async t => {
    const report = await runStatefulSim(chaosModel, { ...search, replay: null })
    assert.ok(report.kind === 'failed')
    t.diagnostic(`shrunk in ${report.shrinkTrials} scans: ${report.token}`)
    assert.equal(report.origin.id, PLANTED_ID)
    assert.match(report.token, /^ksim2_/)
    const kept = report.trace.overrides ?? []
    assert.deepEqual(kept.map(o => o.key.slice(o.key.lastIndexOf('\0') + 1)).sort(), [
      'fault.model',
      'fault.target',
    ])

    const again = await replay(report.token)
    assert.ok(again.kind === 'failed')
    assert.deepEqual(
      [again.origin, again.token, again.trace],
      [report.origin, report.token, report.trace],
    )

    const trace: SimTrace = decodeReplayTokenV2(report.token, id)
    const other = Buffer.alloc(id.modelIdHash.length)
    await assert.rejects(
      replay(encodeReplayTokenV2(trace, { ...id, modelIdHash: other })),
      /model hash mismatch/,
    )
    await assert.rejects(
      replay(encodeReplayTokenV2(trace, { ...id, worldConfigHash: other })),
      /world config hash mismatch/,
    )
    const stale = { key: 'target\0GET /gone\x000\x000\0fault.target', value: 1 }
    await assert.rejects(
      replay(encodeReplayTokenV2({ ...trace, overrides: [...kept, stale] }, id)),
      { message: /^sim:stale_override/ },
    )
  })
})
