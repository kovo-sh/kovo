/**
 * The run's ONE `HostRuntime` clock + timer source (<5s, no internal mocks; fakes only at the wire and the clock):
 *   (1) disposable deadlines and aborted sleeps leave no timer behind (baseline delta, never an absolute count);
 *   (2) advancing one virtual clock wakes a parked `Retry-After` admission, a quiesce wait, a hold and a round clock;
 *   (3) a wall-clock jump neither expires nor extends a live proof round, its settlement phase or a hold;
 *   (4) an h2 downgrade lapses: the next request, whatever its method, probes h2 again before it is sent;
 *   (5) `composeRun` hands the run its broker's runtime;
 *   (6) `scripts/sim-gate.sh` runs the `tests/stateful-sim-*` suites and fails with them (real process).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { performServerHandshake } from 'node:http2'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { Grant, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../src/server/target-load-policy.ts'
import {
  ProveRoundClock,
  type RoundClockExpiry,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  armSettlementClock,
  ProveSettlementPhaseEndedError,
  settlementPhaseRemainingMs,
} from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'https://app-a.example.test'
const HOUR_MS = 3_600_000
const NEVER = new AbortController().signal

const liveTimers = (): number =>
  process.getActiveResourcesInfo().filter(kind => kind === 'Timeout').length

function brokerOver(
  runtime: ReturnType<typeof virtualHostRuntime>,
  answer: (dial: number) => RawHttpResponse & { body: string },
) {
  let dials = 0
  const broker = new SealedRunBroker({
    runtime,
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => answer((dials += 1)),
  })
  const grant: Grant = {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    canRead: o => o === ORIGIN,
    audit: () => undefined,
  }
  const send = () =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin: ORIGIN,
          method: 'GET',
        },
        ...{ pathAndQuery: '/api/items', runId: 'run-clock', timeoutMs: 20_000 },
      },
      grant,
      NEVER,
    )
  return { broker, send, dials: () => dials }
}

describe('HostRuntime timers are disposable', () => {
  test('an aborted sleep releases its live timer and rejects with the abort reason', async () => {
    const baseline = liveTimers()
    const abort = new AbortController()
    const sleeps = [1, 2, 3].map(() => liveHostRuntime.sleep(HOUR_MS, abort.signal))
    assert.equal(liveTimers() - baseline, 3)
    abort.abort(new Error('round over'))
    for (const settled of await Promise.allSettled(sleeps))
      assert.match(String(settled.status === 'rejected' && settled.reason), /round over/)
    assert.equal(liveTimers() - baseline, 0)
    await assert.rejects(liveHostRuntime.sleep(HOUR_MS, abort.signal), /round over/)
    assert.equal(liveTimers() - baseline, 0, 'an already-aborted sleep arms nothing')
  })

  test('a live deadline aborts as TimeoutError; a disposed one never does', async () => {
    const kept = liveHostRuntime.deadline(5)
    const disposed = liveHostRuntime.deadline(5)
    disposed.dispose()
    disposed.dispose()
    await liveHostRuntime.sleep(30, NEVER)
    assert.equal(kept.signal.reason.name, 'TimeoutError')
    assert.equal(disposed.signal.aborted, false)
  })

  test('a brokered exchange releases every deadline it armed, answered or failed', async () => {
    const runtime = virtualHostRuntime()
    const { send, dials } = brokerOver(runtime, dial => {
      if (dial === 2) throw new Error('socket hang up')
      return { status: 200, headers: {}, body: 'ok' }
    })
    const baseline = runtime.pendingTimers()
    assert.equal((await send()).status, 200)
    assert.equal(runtime.pendingTimers() - baseline, 0)
    await assert.rejects(send(), /socket hang up/)
    assert.equal(dials(), 2)
    assert.equal(runtime.pendingTimers() - baseline, 0)
  })
})

describe('one virtual clock drives every host wait', () => {
  test('a Retry-After admission waits exactly until the clock passes the declared reset', async () => {
    const runtime = virtualHostRuntime()
    const { send, dials } = brokerOver(runtime, dial =>
      dial === 1
        ? { status: 429, headers: { 'retry-after': '5' }, body: 'slow' }
        : { status: 200, headers: {}, body: 'ok' },
    )
    assert.equal((await send()).status, 429)
    const parked = send()
    await runtime.advance(4_000)
    assert.equal(dials(), 1, 'still inside the declared cooldown')
    await runtime.advance(2_000)
    assert.equal((await parked).status, 200)
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('a quiesce wait times out and a hold is revoked on the clock, never on a wall jump', async () => {
    const runtime = virtualHostRuntime()
    const barrier = new OriginQuiesceBarrierRegistry(runtime, {
      waitMaxMs: 1_000,
      holdMaxMs: 3_000,
    }).forRun('run-barrier')
    const lease = (workerId: string) =>
      barrier.acquireExclusiveLease({ origin: ORIGIN, workerId, signal: null })
    const held = await lease('w1')
    assert.deepEqual(valueOf(barrier.holdDeadlineMs(held)), { kind: 'holding', deadlineMs: 3_000 })
    const waiting = assert.rejects(lease('w2'), /wait_timeout/)
    runtime.jumpWall(HOUR_MS)
    await runtime.advance(1_000)
    await waiting
    assert.equal(valueOf(barrier.snapshotLease(held)).state, 'open')
    await runtime.advance(2_000)
    assert.equal(valueOf(barrier.snapshotLease(held)).state, 'revoked')
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('a round clock ignores wall jumps both ways and expires on elapsed time', async () => {
    const runtime = virtualHostRuntime()
    const clock = new ProveRoundClock(runtime)
    const expired: RoundClockExpiry[] = []
    clock.arm(5_000, cause => expired.push(cause))
    runtime.jumpWall(HOUR_MS)
    assert.equal(clock.drainTimeoutMs(), 5_000)
    await runtime.advance(1_000)
    const release = clock.holdForQueueWait()
    await runtime.advance(2_000)
    assert.deepEqual(release(), { creditedMs: 2_000, uncreditedMs: 0 })
    runtime.jumpWall(-2 * HOUR_MS)
    assert.equal(clock.drainTimeoutMs(), 4_000)
    await runtime.advance(3_999)
    assert.deepEqual(expired, [])
    await runtime.advance(1)
    assert.deepEqual(expired, ['deadline'])
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('the settlement phase ends with its hold on the shared clock', async () => {
    const runtime = virtualHostRuntime()
    const arm = () =>
      armSettlementClock({
        ...{ runtime, timeoutMs: 9_000, cancel: null, onCounter: undefined },
        holds: [{ kind: 'holding', deadlineMs: runtime.monotonicNow() + 2_000 }],
      })
    const clock = arm()
    runtime.jumpWall(HOUR_MS)
    await runtime.advance(500)
    assert.equal(settlementPhaseRemainingMs(clock.signal), 1_500)
    await runtime.advance(1_500)
    await assert.rejects(
      clock.ended,
      (err: unknown) => err instanceof ProveSettlementPhaseEndedError && err.end === 'deadline',
    )
    assert.equal(clock.signal.aborted, true)
    arm().disarm()
    assert.equal(runtime.pendingTimers(), 0)
  })
})

test('an h2 downgrade lapses on the clock; the next request, whatever its method, re-probes h2', async t => {
  // One loopback port whose peer first speaks HTTP/1.1 only, then h2c.
  const listener = await listenDisposable(t, (_req, res) => void res.end())
  const { server } = listener
  const speakH1 = server.listeners('connection')[0] as (socket: Socket) => void
  server.off('connection', speakH1)
  const speakH2 = (socket: Socket): void =>
    void performServerHandshake(socket).on('stream', stream => {
      stream.respond({ ':status': 200 })
      stream.end('ok')
    })
  let peer = speakH1
  let h2Dials = 0
  server.on('connection', (socket: Socket) => {
    h2Dials += 1
    peer.call(server, socket)
  })
  const runtime = virtualHostRuntime()
  const transport = createHttpTransport(
    resolveTransportConfig({}, { http2: true }),
    async () => ({ status: 299, headers: {}, body: 'h1 fallback' }),
    runtime,
  )
  t.after(() => transport.close())
  const url = new URL(`${listener.origin}/`)
  const send = async (method: string) =>
    (
      await transport(url, { address: '127.0.0.1', family: 4 }, AbortSignal.timeout(3_000), {
        method,
      })
    ).status

  assert.equal(await send('GET'), 299)
  assert.equal(h2Dials, 1)
  peer = speakH2
  await runtime.advance(TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffMaxMs - 1)
  assert.equal(await send('GET'), 299)
  assert.equal(h2Dials, 1, 'the downgrade still holds')
  await runtime.advance(1)
  assert.equal(await send('POST'), 200, 'the probe precedes the submission, so a POST is safe')
  assert.equal(await send('GET'), 200, 'the origin speaks h2 again')
  assert.equal(h2Dials, 2)
})

test('composeRun binds the run to its broker runtime', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-host-runtime-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    ...{ environment: 'public', seeds: [ORIGIN], tier: 2, budgetRequests: 10 },
  })
  const runtime = virtualHostRuntime()
  const graph = composeRun(
    {
      ...{ storage, broker: new SealedRunBroker({ runtime, storage }), profiles: [] },
      ...{ personaAuth: new PersonaAuthManager(), canaryBroker: new CanaryBroker({ storage }) },
      ...{ signal: NEVER, maxDurationMs: 60_000, permitted: () => true },
    },
    storage.run(runId),
  )
  assert.equal(graph.runtime, runtime)
  disposeRunScope(runId)
})

test('sim-gate.sh runs tests/stateful-sim-* suites and fails when one fails', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sim-gate-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const put = (path: string, content: string) => {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), content)
  }
  const suite = (body: string) => `import test from 'node:test'\ntest('suite', () => {${body}})\n`
  // The real runner and everything it loads; only the boundary check (which reads the whole repository) is empty.
  const repo = join(import.meta.dirname, '..')
  for (const path of ['scripts', 'mise.toml', 'package.json'])
    cpSync(join(repo, path), join(root, path), { recursive: true })
  for (const path of ['src', 'node_modules']) symlinkSync(join(repo, path), join(root, path))
  put('tests/QUARANTINE.json', JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  put('scripts/check-boundaries-fast.ts', '')
  for (const name of [
    'dst-vertical-slice',
    'recall-default-on-replay',
    'synth-llm-ideal-and-schema',
    'synth-llm-property',
  ])
    put(`tests/sim/${name}.test.ts`, suite(''))
  const lane = (name: string) => `/**\n * @recall-contracts-lane ${name}\n */\n${suite('')}`
  put('tests/sim/cells-a.test.ts', lane('virtual'))
  // Its own slot pool and home: the gate's runner never waits for the slots this suite's runner holds.
  const env = hermeticHostEnv(join(root, 'host'))
  // The runner compares the quarantine list with the one on `main`.
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', 'tests/QUARANTINE.json'],
    ['commit', '-q', '-m', 'base'],
  ])
    assert.equal(spawnSync('git', args, { cwd: root, env }).status, 0, `git ${args[0]}`)
  const gate = () => {
    const run = spawnSync('bash', ['scripts/sim-gate.sh'], { cwd: root, env, encoding: 'utf8' })
    return { status: run.status, output: run.stdout + run.stderr }
  }

  put('tests/stateful-sim-probe.test.ts', suite(''))
  const uncovered = gate()
  assert.equal(uncovered.status, 1)
  assert.match(uncovered.output, /no suite covers the loopback lane of the recall contracts/)
  put('tests/sim/cells-b.test.ts', lane('loopback'))
  const passing = gate()
  assert.equal(passing.status, 0, passing.output)
  assert.match(passing.output, /running 7 zero-LLM suite/)
  assert.match(passing.output, /7\/7 files passed/)
  assert.match(passing.output, /test-slots: .* child spawn\(s\)/, 'its suites hold host test slots')
  // The runner passes a run that leaves out an excluded file; the gate does not.
  const runner = readFileSync(join(root, 'scripts/run-fast-tests.sh'), 'utf8')
  const row = 'EXCLUDE_SPECS=(\n'
  assert.ok(runner.includes(row))
  put(
    'scripts/run-fast-tests.sh',
    runner.replace(row, `${row}  "docker-live|tests/sim/cells-a.test.ts|left out"\n`),
  )
  const skipped = gate()
  assert.equal(skipped.status, 1, skipped.output)
  assert.match(skipped.output, /run-fast-tests: PASS/)
  assert.match(
    skipped.output,
    /1 discovered suite\(s\) did not run to a PASS: tests\/sim\/cells-a\.test\.ts/,
  )
  put('scripts/run-fast-tests.sh', runner)
  put('tests/stateful-sim-probe.test.ts', suite("throw new Error('invariant broken')"))
  const failing = gate()
  assert.notEqual(failing.status, 0, failing.output)
  assert.match(failing.output, /invariant broken/)
  rmSync(join(root, 'tests/sim/dst-vertical-slice.test.ts'))
  const dropped = gate()
  assert.notEqual(dropped.status, 0, dropped.output)
  assert.match(dropped.output, /suite missing: tests\/sim\/dst-vertical-slice\.test\.ts/)
})
