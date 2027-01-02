/**
 * A run's fork seam in virtual time: the real store, broker, `composeRun({ forkSource })`, `runRunSession`, coding
 * swarm, `CodingProveHost` and confirmation kernel over a loopback twin whose forks come from the real
 * `LabForkPool` over a scripted engine.
 * One worker explores (its round rides an auto-fork), then proves inside `kovo.fork`. Every claim about where a request
 * went is read back from SQLite: `broker_exchanges.resp_headers` carries the universe that answered.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { PlannedSynthReply, SynthRequestView } from '../../scripts/lib/synth-llm/types.ts'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { recordOriginBootFacts } from '../../src/server/boundary/transport/origin-recovery-probe.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS } from '../../src/server/verify/coding-prove/prove-host.ts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { withEnv } from '../helpers/with-env.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import {
  createSimEngine,
  type SimForkBehavior,
  type SimForkEvent,
  simWorkerBackend,
} from './sim-engine-exec.ts'
import { createSimProvider, createSimTapes } from './sim-provider.ts'
import { createSimRuntime, SIM_EPOCH_MS } from './sim-runtime.ts'
import {
  createLoopbackSimTarget,
  type LoopbackSimTarget,
  SIM_UNIVERSE_HEADER,
} from './sim-transport.ts'
import { mulberry32 } from './stateful-sim.ts'
import { createRecordsApp, type RecordsApp, tenancyScriptOf } from './synth-records-twin.ts'
import { sourceDirOf } from '../helpers/source-repo.ts'

const SEED = 5
const BASE_PORT = 18_080
const RECORDS = '/api/records'
const SLOW_BOOT_MS = 3 * DEFAULT_PROVE_ROUND_TIMEOUT_MS

const call = (label: string, name: string, args: Record<string, unknown>): PlannedSynthReply => ({
  kind: 'tool_calls',
  label,
  calls: [{ name, arguments: args }],
})

/** The whole round on one fork, the signed-out probe included (no hop may follow the fork). */
const FORKED_PROOF = ['await kovo.fork(async () => {', tenancyScriptOf(RECORDS), '})'].join('\n')

/** The Root runs one worker to its end; the worker explores once, then proves on a fork. */
function brain(view: SynthRequestView): PlannedSynthReply {
  const turn = view.conversationTurn
  if (view.toolNames.includes('spawn_worker')) {
    if (turn === 0)
      return call('spawn', 'spawn_worker', {
        duty: 'prover',
        area: RECORDS,
        brief: `verify ${RECORDS}`,
      })
    if (turn === 1) return { kind: 'text', label: 'wait', text: 'waiting for the worker' }
    return call('finish', 'finish_scan', { disposition: 'verified', summary: 'area settled' })
  }
  if (turn === 0)
    return call('explore', 'http_send', { principalId: 'member_a', method: 'GET', path: RECORDS })
  if (turn === 1)
    return call('prove', 'kovo_prove', {
      oracle: 'tenancy_canary',
      mode: 'read',
      hypothesis: 'a signed-out caller reads a tenant-a object by id',
      script: FORKED_PROOF,
    })
  return call('report', 'end_task', { summary: 'proof round settled' })
}

interface Row {
  readonly [column: string]: unknown
}

async function scan(t: TestContext, behavior: SimForkBehavior) {
  const dir = storeScratchDir('kovo-sim-fork-seam-')
  // An attached origin makes the session look for the lab's containers: this engine has none.
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), '#!/bin/sh\nexit 1\n')
  chmodSync(join(bin, 'docker'), 0o755)
  const env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    KOVO_TIER2_ATTORNEY_PROFILE: 'off', // as in sim-scan.ts: one judging would take the whole budget
    PATH: `${bin}:${process.env.PATH ?? ''}`,
  })
  const storage = openPrimedStore(dir)
  const random = t.mock.method(Math, 'random', mulberry32(SEED))
  const warnings: string[] = []
  const warn = t.mock.method(console, 'warn', (...args: unknown[]) => {
    warnings.push(args.map(String).join(' '))
  })
  try {
    const runtime = createSimRuntime(SEED)
    const target = createLoopbackSimTarget('vulnerable', SEED, BASE_PORT)
    const forks = createSimEngine({ runtime, target, behavior })
    // The attached stack's health path is known, so the session asks no engine for it.
    recordOriginBootFacts(target.origin, { healthPath: RECORDS, observedColdBootMs: 0 })
    const { runId } = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [target.origin],
      tier: 3,
      budgetUsd: 5,
      personas: (['a', 'b'] as const).map(tenant => ({
        handle: `member_${tenant}`,
        roleLabel: `tenant-${tenant} member`,
        authKind: 'bearer' as const,
        secret: target.tokens[tenant],
        tenantRef: `tenant-${tenant}`,
      })),
    })
    for (const [method, pathTemplate] of [
      ['GET', RECORDS],
      ['POST', RECORDS],
      ['GET', `${RECORDS}/:id`],
    ] as const)
      storage.upsertEndpoint({
        runId,
        origin: target.origin,
        method,
        pathTemplate,
        source: 'openapi',
      })
    const provider = createSimProvider({
      seed: SEED,
      latency: createSimTapes(SEED).latency,
      runtime,
      brain,
      profiles: [{ id: 'p1', fault: () => undefined }],
    })
    const canaryBroker = new CanaryBroker({ storage })
    const { resolve, transport } = target
    const broker = new RequestBroker({ runtime, storage, canaryBroker, resolve, transport })
    const run = storage.run(runId)
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker,
        backend: simWorkerBackend(),
        profiles: provider.profiles,
        providerSeams: provider.seams,
        forkSource: forks.forkSource,
        signal: new AbortController().signal,
        maxDurationMs: 600_000,
        permitted: () => true,
      },
      run,
    )
    const verifiedAt: number[] = []
    const unsubscribe = storage.onRunEvent(runId, e => {
      if (e.kind === 'finding.verified') verifiedAt.push(runtime.wallNow())
    })
    const topology = { approvedHosts: () => 1, mountedRepos: () => 0, explicitOverride: 2 }
    await runtime.run(() =>
      runRunSession(graph, run, createLlmTurnSource(topology), sourceDirOf(graph.storage, run.id)),
    )
    unsubscribe()
    const rows = (sql: string): Row[] => storage.client.prepare(sql).all(runId) as Row[]
    const events = storage.eventsAfter(runId, 0, 10_000)
    const end = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(end, `the scan completed: ${events.map(e => e.kind).join(' ')}`)
    return {
      runtime,
      target,
      warnings,
      forkEvents: forks.events,
      /** The run clock's epoch time at each `finding.verified` event. */
      verifiedAt,
      runEvents: events,
      /** The run's counters as its persisted terminal event carries them. */
      counters: end.detail['engineCounters'] as Readonly<Record<string, number>>,
      exchanges: rows(
        'SELECT method, path_and_query, origin, resp_headers FROM broker_exchanges WHERE run_id = ? ORDER BY rowid',
      ).map(r => ({
        request: `${String(r['method'])} ${String(r['path_and_query'])}`,
        origin: r['origin'],
        universe: (JSON.parse(String(r['resp_headers'])) as Record<string, string>)[
          SIM_UNIVERSE_HEADER
        ],
      })),
      /** When each confirmed finding's stored proof says it was confirmed. */
      confirmedAt: storage
        .queryFindings(runId, { status: 'confirmed' })
        .map(f => storage.replaySpecProof(runId, f.replaySpecId!)?.createdAt),
    }
  } finally {
    warn.mock.restore()
    random.mock.restore()
    env[Symbol.dispose]()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

type Scan = Awaited<ReturnType<typeof scan>>

const forkIdsOf = (s: Scan, kind: SimForkEvent['kind']): string[] =>
  s.forkEvents.filter(e => e.kind === kind).map(e => e.forkId)

/** The forks the rounds got, in order: the first checkout is the host's own, which it compared with the live target. */
function roundForksOf(s: Scan): string[] {
  const [compared, ...ofRounds] = forkIdsOf(s, 'checked_out')
  const parity = s.runEvents.filter(e => e.kind === 'lab.fork.state_parity').map(e => e.detail)
  assert.deepEqual(
    parity.map(({ forkId, kind }) => ({ forkId, kind })),
    [{ forkId: compared, kind: 'no_difference' }],
  )
  const reads = s.exchanges.filter(e => e.universe === `fork:${compared}`)
  assert.ok(reads.length > 0 && reads.every(e => e.request === 'GET /'), 'no round ran on it')
  return ofRounds
}

const kindsOf = (s: Scan, prefix: string): string[] =>
  s.runEvents.map(e => e.kind).filter(kind => kind.startsWith(prefix))

/** What every scan owes, whatever its forks did: nothing left behind, and SQLite agrees with the wire. */
function assertSettled(s: Scan): void {
  s.runtime.assertClean()
  s.target.assertIsolated()
  assert.deepEqual(s.target.openForks(), [], 'no fork outlives the session')
  assert.deepEqual(
    s.exchanges.map(e => `${e.universe} ${e.request}`).sort(),
    s.target.deliveries.map(d => `${d.universe} ${d.request}`).sort(),
    'every persisted exchange names the universe that answered it',
  )
  assert.ok(
    s.exchanges.every(e => e.origin === s.target.origin),
    'every exchange keeps the canonical origin',
  )
}

/** The explore round and the one proof round each ran wholly on their own fork, and the finding is durable. */
function assertForked(s: Scan): void {
  const [explored, ...proved] = roundForksOf(s)
  assert.ok(explored !== undefined)
  assert.equal(proved.length, 1, 'Round 1 decides on its attested fork')
  const on = (forkId: string) =>
    s.exchanges.filter(e => e.universe === `fork:${forkId}`).map(e => e.request)
  assert.deepEqual(on(explored), [`GET ${RECORDS}`])
  // The round creates record 101: its fork starts from S_0.
  const round = [
    `POST ${RECORDS}`,
    `GET ${RECORDS}/101`,
    // The signed-out create, refused.
    `POST ${RECORDS}`,
    ...Array<string>(2).fill(`GET ${RECORDS}/101`),
  ]
  for (const forkId of proved) assert.deepEqual(on(forkId), round)
  assert.ok(
    s.exchanges.every(e => e.universe !== 'canonical' || e.request.startsWith('GET ')),
    'the live target is never written',
  )
  assert.equal(s.counters['coding_prove.fork.explore_checked_out'], 1)
  assert.equal(s.counters['coding_prove.fork.checked_out'], proved.length)
  assert.equal(s.confirmedAt.length, 1, 'the forked proof confirms')
  // The stored proof carries the run clock's instant: a stamp off the host clock is another date.
  assert.deepEqual(s.confirmedAt, s.verifiedAt)
  assert.ok(s.confirmedAt[0]! - SIM_EPOCH_MS <= s.runtime.monotonicNow())
}

test('a run rides its fork port: checkout, remap and dispose, with the universe on every stored exchange', async t => {
  const s = await scan(t, { kind: 'forkable' })
  assertSettled(s)
  assertForked(s)
  assert.deepEqual(kindsOf(s, 'fork_prewarm.'), ['fork_prewarm.started', 'fork_prewarm.ready'])
  assert.deepEqual(forkIdsOf(s, 'disposed').sort(), forkIdsOf(s, 'booted').sort())
  assert.equal(s.counters['coding_prove.fork.checkout_wait_credited_ms'], undefined)
})

test('a target without a database: Round 1 runs on a clone of its template and confirms, never on the live target', async t => {
  const s = await scan(t, { kind: 'database_free_clones' })
  assertSettled(s)
  assertForked(s)
  assert.equal(s.counters['coding_prove.fork.r1_snapshot_clone'], 1)
  assert.equal(s.counters['coding_prove.fork.r2_independent_boot'], undefined)
  assert.deepEqual(forkIdsOf(s, 'disposed').sort(), forkIdsOf(s, 'booted').sort())
})

test('an unavailable port: the explore round falls back to the live target and the forked proof is refused', async t => {
  const s = await scan(t, { kind: 'unavailable', reason: 'fork_peers_unattested' })
  assertSettled(s)
  assert.deepEqual(s.forkEvents, [])
  assert.ok(s.exchanges.length > 0 && s.exchanges.every(e => e.universe === 'canonical'))
  assert.equal(s.counters['coding_prove.fork.explore_unavailable.fork_peers_unattested'], 1)
  assert.equal(s.counters['coding_prove.fork.unavailable'], 1)
  assert.deepEqual(s.confirmedAt, [])
  const refused = s.runEvents.find(e => e.kind === 'fork_prewarm.unavailable')
  assert.equal(refused?.detail['reason'], 'fork_peers_unattested')
})

test('a boot longer than a whole round is credited to the round, to the millisecond', async t => {
  const s = await scan(t, { kind: 'slow_boot', bootMs: SLOW_BOOT_MS })
  assertSettled(s)
  assertForked(s)
  const waits = s.forkEvents.flatMap(e => (e.kind === 'checked_out' ? [e.atMs - e.askedAtMs] : []))
  assert.ok(
    waits.some(ms => ms > DEFAULT_PROVE_ROUND_TIMEOUT_MS),
    `one wait outlasts a round: ${waits}`,
  )
  assert.equal(
    s.counters['coding_prove.fork.checkout_wait_credited_ms'],
    waits.reduce((sum, ms) => sum + ms, 0),
  )
  // The prewarm's elapsed time is the run clock's: until the fork after the compared one, booted beside it, was ready.
  const ready = s.runEvents.find(e => e.kind === 'fork_prewarm.ready')
  const [compared, standby] = s.forkEvents.filter(e => e.kind === 'booted').map(e => e.atMs)
  assert.equal(compared, SLOW_BOOT_MS)
  assert.equal(ready?.detail['elapsedMs'], standby)
  assert.ok(standby! < 2 * SLOW_BOOT_MS, 'the two boots overlapped')
})

test('a fork whose teardown fails is retained, reported, and reaped with the run', async t => {
  const s = await scan(t, { kind: 'dispose_fails' })
  assertSettled(s)
  const [explored, ...proved] = roundForksOf(s)
  assert.ok(explored !== undefined)
  // A proof round's fork is torn down after its verdict, so a teardown fault never voids the round.
  assert.equal(proved.length, 1)
  assert.equal(s.counters['coding_prove.fork.dispose_retained'], 1 + proved.length)
  assert.ok(
    s.warnings.some(w => w.includes(explored) && w.includes('was not removed')),
    `the warning names the fork and its container: ${s.warnings}`,
  )
  const failed = forkIdsOf(s, 'dispose_failed')
  // The unclaimed standbys are released with the prewarm, and their first removal fails too.
  assert.deepEqual([...failed].sort(), forkIdsOf(s, 'booted').sort())
  assert.deepEqual(forkIdsOf(s, 'reaped').sort(), [...failed].sort())
})

test('the twin catches a dial of a closed fork and a foreign Host', async () => {
  const signal = new AbortController().signal
  const dial = async (
    origin: string,
    host: string,
    target: LoopbackSimTarget,
  ): Promise<unknown> => {
    const [address] = await target.resolve('127.0.0.1')
    return target.transport(new URL(RECORDS, origin), address!, signal, { headers: { Host: host } })
  }
  const closed = createLoopbackSimTarget('vulnerable', SEED, BASE_PORT)
  const canonical = new URL(closed.origin).host
  const origin = closed.openFork('f1', closed.freeze())
  await dial(origin, canonical, closed)
  closed.assertIsolated()
  closed.closeFork('f1')
  await assert.rejects(dial(origin, canonical, closed), { code: 'ECONNREFUSED' })
  assert.throws(() => closed.assertIsolated(), /sim:fork_isolation/)

  const readdressed = createLoopbackSimTarget('vulnerable', SEED, BASE_PORT)
  const fork = readdressed.openFork('f1', readdressed.freeze())
  await dial(fork, new URL(fork).host, readdressed)
  assert.throws(() => readdressed.assertIsolated(), /sim:fork_isolation/)
})

test('forks of one S_0 share neither writes nor ids with each other or the live twin', () => {
  const tokens = { a: 'a', b: 'b' }
  const live = createRecordsApp('vulnerable', tokens)
  const create = (app: RecordsApp, note: string) =>
    app({
      method: 'POST',
      target: RECORDS,
      authorization: 'Bearer a',
      body: JSON.stringify({ note }),
    }).json
  const notes = (app: RecordsApp): string[] => {
    const { json } = app({ method: 'GET', target: RECORDS, authorization: 'Bearer a', body: '' })
    return (json as { records: { note: string }[] }).records.map(r => r.note)
  }
  create(live, 'seed')
  const s0 = live.clone()
  create(live, 'after the freeze')
  const [one, two] = [s0.clone(), s0.clone()]
  assert.deepEqual(create(one, 'one'), { id: '102', tenant: 'tenant-a', note: 'one' })
  assert.deepEqual(create(two, 'two'), { id: '102', tenant: 'tenant-a', note: 'two' })
  assert.deepEqual([s0, live, one, two].map(notes), [
    ['seed'],
    ['seed', 'after the freeze'],
    ['seed', 'one'],
    ['seed', 'two'],
  ])
})
