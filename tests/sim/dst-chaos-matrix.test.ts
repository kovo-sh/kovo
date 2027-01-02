/**
 * The Audit 23 chaos matrix over whole simulated scans (`sim-scan.ts` + `sim-fault.ts`): the real store, broker, run
 * session, worker pool, prove host, confirmation kernel and finding sink, in virtual time.
 *
 *   - TP-1b: concurrent fork checkouts of a slow lab. Where each request went is judged from outer and stored facts only:
 *     the lab's own delivery log, `broker_exchanges.resp_headers`, `run_events` and `kernel_input_snapshots`.
 *   - CT-5 is not vacuous: the vulnerable twin still confirms under the faults of `dst-chaos-ct5*.test.ts`.
 *
 * TP-3 is in `dst-chaos-tp3.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { PlannedSynthReply } from '../../scripts/lib/synth-llm/types.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../src/server/verify/coding-prove/prove-host.ts'
import {
  assertForksTrue,
  CLOCK_JUMP_MS,
  CRASH_MS,
  forkedProofOf,
  inFork,
  kernelInputsOf,
  only,
  raceRunsOf,
  runChaos,
} from './dst-chaos-shared.ts'
import {
  assertSound,
  COLLECTIONS,
  proveTenancy,
  REPORT,
  type SimForks,
  type SimScan,
  simulateScan,
  type TargetHook,
  toolCall,
} from './sim-scan.ts'
import { tenancyScriptOf } from './synth-records-twin.ts'

const [RECORDS, NOTES, FILES] = COLLECTIONS

/** An unsafe `kovo.probe`: the host warms the anti-forgery surface before it opens the window. */
const UNSAFE_PROBE = [
  "const canary = kovo.mint('victimCanary')",
  `const created = await kovo.setup(() => kovo.user('member_a').fetch('${FILES}', { method: 'POST', json: { note: canary } }))`,
  'const rec = await created.json()',
  `await kovo.control(() => kovo.user('member_a').fetch('${FILES}/' + rec.id))`,
  `await kovo.probe(() => kovo.user('member_b').fetch('${FILES}/' + rec.id, { method: 'POST', json: { note: 'x' } }))`,
].join('\n')

/** Two overlapping claims of one seat against two sequential ones, each twin on its own fork. */
const RACE_TWINS = [
  `const read = () => kovo.user('member_a').fetch('${NOTES}')`,
  "const note = () => kovo.mint('mutationCanary', { format: 'slug' })",
  "const write = path => () => kovo.user('member_a').fetch(path, { method: 'POST', json: { note: note() } })",
  `const claim = write('${NOTES}')`,
  `await kovo.setup(write('${RECORDS}'))`,
  'await kovo.probe(() => kovo.sync([claim, claim]), {',
  "  observe: read, params: { invariant: 'count_exceeds_serial', allowedLimit: 1 },",
  '})',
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
 * when it is answered, so overlapping claims both pass. It holds where the race's `setup` write arrived first.
 */
function oneSeat(route: string, setup: string): TargetHook {
  const racing = new Set<string>()
  const takenAtMs = new Map<string, number>()
  return (request, runtime) => {
    if (request.route === setup) racing.add(request.origin)
    if (request.route !== route || !racing.has(request.origin)) return undefined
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
      onTargetRequest: oneSeat(`POST ${NOTES}`, `POST ${RECORDS}`),
      virtualDateNow: true,
    }))

  const checkoutOf = (forks: SimForks, universe: string) => {
    const checkedOut = forks.events.filter(e => e.kind === 'checked_out')
    return only(
      checkedOut.filter(e => `fork:${e.forkId}` === universe),
      `checkout of ${universe}`,
    )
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
    // Both `kovo.fork` entries asked for their fork while the explore checkout was still waiting for its own. Every round
    // asks the lab itself only once the run's first fork was compared, so when it asked is read from its own checkout.
    const roundAskedAtMs = (universe: string): number => {
      const { atMs, detail } = only(
        s.events.filter(
          e =>
            e.kind === 'fork_checkout.settled' && `fork:${String(e.detail['forkId'])}` === universe,
        ),
        `settled checkout of ${universe}`,
      )
      return atMs - Number(detail['waitMs'])
    }
    const exploreReady = checkoutOf(forks, explored).atMs
    for (const universe of [proved, written])
      assert.ok(roundAskedAtMs(universe) < exploreReady, `${universe} waited alongside`)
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
        // The write carries no mutation canary: the owner baseline, the anonymous control and the reread precede it.
        `member_a GET ${FILES}/101`,
        `anonymous POST ${FILES}/101`,
        `member_a GET ${FILES}/101`,
        `member_b POST ${FILES}/101`,
        // The settlement: the owner's readback pair and the post-probe anonymous control, on the same fork.
        `member_a GET ${FILES}/101`,
        `member_a GET ${FILES}/101`,
        `anonymous POST ${FILES}/101`,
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

  test('S0b: the host control after a script-only fork reaches that fork, and the proof confirms', async () => {
    const s = await slowLab()
    const settled = only(
      s.persisted.events.filter(
        e =>
          e.kind === 'v9.option7.verify_result' &&
          e.detail['source'] === 'agent_prove' &&
          e.detail['targetPath'] === `${RECORDS}/101`,
      ),
      'verdict on the proof without its own anonymous hop',
    )
    assert.equal(settled.detail['verified'], true)
    assert.equal(s.counters['coding_prove.anon_control_failed.error'], undefined)
    // The round's control asked the fork its probe ran in; the live target was never asked in its name.
    const reads = s.persisted.exchanges.filter(e => e.request === `GET ${RECORDS}/101`)
    const universes = new Set(reads.map(e => e.universe))
    assert.equal(universes.size, 1, 'Round 1 decides on its attested fork')
    for (const universe of universes) {
      assert.match(universe ?? '', /^fork:/)
      const who = reads.filter(e => e.universe === universe).map(e => e.personaHandle)
      assert.ok(who.includes('member_b') && who.some(p => p === null), `${universe}: ${who}`)
    }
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
