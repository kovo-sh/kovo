/**
 * Rung 1 (hermetic, `$0`, < 5s): the review pass paces its open conversations off the provider's live health.
 *   1. the pacer alone: healthy ends widen it, a drop or a stall narrows it once per episode (never below one), waiting cases keep order;
 *   2. the real pass: a fault holds later cases back, the pass recovers, one broken case costs no sibling, and a source
 *      case still waits for the sealed review on its question;
 *   3. the real run close: a stream the model server cuts reaches the pass through the run's provider circuit even though
 *      the turn is re-sent and the review ends well; a healthy server backs nothing off.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { servedOnlyCapsule } from '../scripts/lib/g4-source-only.mts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  createAttorneyBurstPacer,
  type BurstTelemetry,
  type ProviderStrain,
} from '../src/server/verify/policy-corroboration/attorney-burst-pacer.ts'
import {
  runTier2JudgedPass,
  type AttorneyInvocation,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  g4OriginOf,
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { ACQUITS, closeScan } from './helpers/close-scan.ts'
import { board, close, liveBinder } from './helpers/post-loop-close.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { synthProfile } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'

const turns = async (n = 20): Promise<void> => {
  for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve))
}

function strainSource() {
  const listeners = new Set<(strain: ProviderStrain) => void>()
  return {
    listeners,
    emit: (strain: ProviderStrain) => listeners.forEach(listener => listener(strain)),
    feed: (listener: (strain: ProviderStrain) => void) => {
      listeners.add(listener)
      return () => void listeners.delete(listener)
    },
  }
}

function pacerOf(affordable: number, cases: number) {
  const strain = strainSource()
  const wall = new AbortController()
  const pacer = createAttorneyBurstPacer({
    ...{ affordable, onProviderStrain: strain.feed, signal: wall.signal },
  })
  const admitted: number[] = []
  const refused: number[] = []
  for (let i = 0; i < cases; i += 1)
    void pacer.admit(i).then(ok => void (ok ? admitted : refused).push(i))
  return { ...{ pacer, strain, wall, admitted, refused } }
}

describe('the pacer', () => {
  test('opens at the affordable width, whatever it is, and never above it', async () => {
    const { pacer, admitted } = pacerOf(5_000, 5_000)
    await turns(1)
    assert.equal(admitted.length, 5_000)
    pacer.release('healthy')
    assert.equal(pacer.target(), 5_000)
    assert.equal(pacer.telemetry().ramps, 0)
  })

  for (const kind of ['stream_drop', 'stall_timeout'] as const)
    test(`${kind} episodes halve the width down to one, and healthy ends win it back`, async () => {
      const { pacer, strain, admitted } = pacerOf(8, 40)
      await turns(1)
      assert.equal(admitted.length, 8)
      // A lasting outage: every review open in an episode ends unhealthy, then the next ones are struck too.
      const targets: number[] = []
      for (const open of [8, 4, 2, 1, 1]) {
        strain.emit(kind)
        targets.push(pacer.target())
        const before: number = admitted.length
        for (let i = 1; i < open; i += 1) pacer.release('neutral')
        strain.emit(kind)
        assert.equal(pacer.target(), targets.at(-1), 'one review of the episode is still open')
        pacer.release('neutral')
        await turns(1)
        assert.equal(admitted.length, before + pacer.target(), 'refilled to the new width only')
      }
      assert.deepEqual(targets, [4, 2, 1, 1, 1])
      const widths: number[] = []
      for (let i = 0; i < 9; i += 1) {
        pacer.release('healthy')
        widths.push(pacer.target())
      }
      await turns(1)
      assert.deepEqual(widths, [2, 3, 4, 5, 6, 7, 8, 8, 8])
      assert.deepEqual(admitted, [...admitted.keys()], 'queue order')
      const other = kind === 'stream_drop' ? 'stall_timeout' : 'stream_drop'
      const backoffs = { [kind]: 5, [other]: 0 }
      assert.deepEqual(pacer.telemetry(), { peakInFlight: 8, ramps: 7, backoffs, lowestTarget: 1 })
    })

  test('a burst of drops and stalls in one episode halves once', async () => {
    for (const width of [21, 29]) {
      const { pacer, strain } = pacerOf(width, 60)
      for (let i = 0; i < width; i += 1) strain.emit(i % 2 === 0 ? 'stream_drop' : 'stall_timeout')
      const half = Math.floor(width / 2)
      assert.equal(pacer.target(), half)
      const { backoffs, lowestTarget } = pacer.telemetry()
      assert.deepEqual([backoffs, lowestTarget], [{ stream_drop: 1, stall_timeout: 0 }, half])
    }
  })

  test('a failover that serves cleanly ends the episode and wins the full width back, never more', async () => {
    const { pacer, strain, admitted } = pacerOf(21, 200)
    for (let i = 0; i < 21; i += 1) strain.emit('stream_drop')
    const widths = Array.from({ length: 13 }, () => {
      pacer.release('healthy')
      return pacer.target()
    })
    assert.deepEqual(widths, [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 21, 21])
    await turns(1)
    assert.equal(
      admitted.length,
      21 + 13,
      'every ended review was replaced: the pass is full again',
    )
    strain.emit('stream_drop')
    assert.equal(pacer.target(), 10, 'a fault after the recovery is a new episode')
  })

  test('backs off from the real load, not from a width it never filled', async () => {
    const { pacer, strain } = pacerOf(100, 6)
    strain.emit('stream_drop')
    assert.equal(pacer.target(), 3)
  })

  test('an abort refuses every waiting case, and dispose unsubscribes', async () => {
    const { pacer, strain, wall, admitted, refused } = pacerOf(1, 3)
    wall.abort()
    await turns(1)
    assert.deepEqual([admitted, refused], [[0], [1, 2]])
    assert.equal(await pacer.admit(3), false)
    pacer.dispose()
    assert.equal(strain.listeners.size, 0)
  })
})

test('the circuit reports one episode for overlapping failures, and none for a request of its own fault', () => {
  let now = 1_000
  const circuit = new ProviderCircuitBreakerRouter({ now: () => now })
  const seen: string[] = []
  const stop = circuit.onFaultEpisode(fault => void seen.push(fault))
  circuit.recordFailure('p', { kind: 'stream_drop', startedAtMs: 900 })
  circuit.recordFailure('p', { kind: 'stream_drop', startedAtMs: 950 })
  assert.deepEqual(seen, ['stream_drop'])
  now = 2_000
  circuit.recordFailure('p', { kind: 'context_overflow', startedAtMs: 1_500 })
  circuit.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true, startedAtMs: 1_500 })
  assert.deepEqual(seen, ['stream_drop', 'stall_timeout'])
  stop()
  now = 3_000
  circuit.recordFailure('p', { kind: 'stream_drop', startedAtMs: 2_500 })
  assert.equal(seen.length, 2)
})

const CASES = loadG4Cases()
const SEALED = CASES.find(c => c.id === 'catalog-address-cross-tenant')!
const DECLINES: AttorneyInvocation = {
  kind: 'no_verdict',
  detail: 'the scripted reviewer declines',
}

/** The real pass over `sealed` sealed cases (`s0`, `s1`, ...) and, with `source`, a source case on the same question. */
async function runPass(
  t: TestContext,
  input: {
    readonly sealed: number
    readonly source: boolean
    readonly lanes: number
    readonly argue: (id: string, strain: (s: ProviderStrain) => void) => Promise<AttorneyInvocation>
  },
) {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-burst-pacing-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const repo = await stageAppRepo(SEALED.app, scratch)
  const snapshot = g4SnapshotOf(SEALED)
  const [wire] = selectWireLeads({ rows: [{ id: SEALED.id, snapshot }], confirmed: [] }).leads
  const base = storedLeadOf('run', wire!)
  const ids = Array.from({ length: input.sealed }, (_, i) => `s${i}`)
  const strain = strainSource()
  const wall = new AbortController()
  const timer = setTimeout(() => wall.abort(new Error('test wall')), 4_000)
  t.after(() => clearTimeout(timer))
  const events: string[] = []
  const summary = await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    repo,
    leads: [...(input.source ? ['source'] : []), ...ids].map(id => ({ ...base, id })),
    snapshotOf: ({ id }) => (id === 'source' ? servedOnlyCapsule(snapshot) : snapshot),
    observedDenialsOf: () => [],
    authority: NO_RUN_AUTHORITY,
    effects: WIRE_ONLY,
    source: { ...NO_SOURCE_FACTS, approvedOrigins: [g4OriginOf(SEALED.app)] },
    attorney: {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async ({ leadId }) => {
        events.push(`open ${leadId}`)
        try {
          return await input.argue(leadId, strain.emit)
        } finally {
          events.push(`end ${leadId}`)
        }
      },
    },
    record: () => assert.fail('nothing convicts'),
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 1 },
    secrets: [],
    lanes: input.lanes,
    onProviderStrain: strain.feed,
    signal: wall.signal,
  })
  assert.equal(strain.listeners.size, 0, 'the pass unsubscribed')
  const opened = events.filter(e => e.startsWith('open ')).map(e => e.slice('open '.length))
  return { summary, events, opened }
}

describe('the pass', () => {
  test('a stall holds later cases back; the pass widens again and argues them all in order', async t => {
    let open = 0
    const widths: number[] = []
    const { summary, opened } = await runPass(t, {
      ...{ sealed: 16, source: false, lanes: 4 },
      argue: async (id, strain) => {
        widths.push((open += 1))
        await turns(2)
        if (id === 's0') strain('stall_timeout')
        await turns(2)
        open -= 1
        return DECLINES
      },
    })
    assert.equal(summary.argued, 16)
    assert.equal(summary.wallExhausted, 0)
    assert.deepEqual(
      opened,
      [...opened.keys()].map(i => `s${i}`),
    )
    const { burst } = summary
    assert.deepEqual(burst.backoffs, { stream_drop: 0, stall_timeout: 1 })
    assert.deepEqual([burst.peakInFlight, burst.lowestTarget, burst.ramps], [4, 2, 2])
    assert.equal(Math.max(...widths), 4)
  })

  test('a case that throws faults alone and does not widen the pass', async t => {
    const { summary } = await runPass(t, {
      ...{ sealed: 4, source: false, lanes: 2 },
      argue: async (id, strain) => {
        if (id !== 's0') return DECLINES
        strain('stream_drop')
        throw new Error('provider gone')
      },
    })
    assert.equal(summary.faulted, 1)
    assert.equal(summary.abstentions.length, 3)
    assert.equal(summary.burst.lowestTarget, 1)
  })

  test('a source case opens only after the sealed review on its question, also in a narrowed pass', async t => {
    const { summary, events, opened } = await runPass(t, {
      ...{ sealed: 2, source: true, lanes: 3 },
      argue: async (id, strain) => {
        if (id === 's0') strain('stream_drop')
        await turns(id === 's1' ? 6 : 2)
        return DECLINES
      },
    })
    assert.deepEqual(opened, ['s0', 's1', 'source'])
    assert.ok(events.indexOf('open source') > events.indexOf('end s1'))
    assert.equal(summary.wallExhausted, 0)
  })
})

/** A loopback model that cuts the stream of its first `drops` requests, then acquits. */
async function droppingModel(t: TestContext, drops: number) {
  assert.ok(ACQUITS.kind === 'submitted')
  const calls = [{ name: 'submit_verdict', arguments: ACQUITS.args as Record<string, unknown> }]
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  let requests = 0
  const server = createServer((req, res) => {
    req.resume().on('end', () => {
      const seq = requests++
      if (seq < drops) {
        res.writeHead(200, { 'content-type': 'text/event-stream' })
        res.write(': open\n\n', () => res.destroy())
        return
      }
      const wire = {
        ...{ responseId: `resp_${seq}`, model: 'kovo-synth', text: '' },
        calls: prepareCalls(calls, seq),
        usage: { input: 10, output: 5, cached: 0 },
      }
      void writeSseReply(serverResponseSink(res), wire, undefined, { sleep: async () => undefined })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
    env[Symbol.dispose]()
  })
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
  const profile = synthProfile({ baseUrlFor: () => baseUrl } as never, 's', 'synth', 100)
  return { profile, requests: () => requests }
}

describe('the real run close', () => {
  for (const drops of [0, 1])
    test(`${drops} cut stream(s) back the pass off ${drops} time(s), and the review still settles`, async t => {
      const s = await closeScan(t)
      board(s, 1, '/api/orgs/org-a/items', 'No role check.')
      const model = await droppingModel(t, drops)
      await close(s, liveBinder(model.profile), { wallMs: 60_000 })
      const settled = s.storage
        .eventsAfter(s.runId, 0)
        .find(e => e.kind === TIER2_JUDGED_EVENT.settled)
      assert.ok(settled, 'the pass settled')
      const { burst, faulted } = settled.detail as { burst: BurstTelemetry; faulted: number }
      assert.equal(faulted, 0)
      assert.equal(model.requests(), drops + 1)
      assert.deepEqual(burst.backoffs, { stream_drop: drops, stall_timeout: 0 })
    })
})
