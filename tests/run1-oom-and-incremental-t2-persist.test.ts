/**
 * Rung 1 (hermetic, `$0`): a long scan neither loses the Tier 2 verdicts it paid for nor holds every body it recorded. Real
 * session, real `Store`, sealed capsules and git intake; only the reviewer is scripted.
 *   1. a conviction is in the store, row and event together, as soon as its review ends: what a killed process leaves on the
 *      disk holds it, and a resumed run does not buy it again;
 *   2. it is provisional until the close: unchanged it stays the one row, and a Tier 1 finding, newer evidence or a second
 *      review that acquits leaves no row behind (clean twins);
 *   3. the memory a scan keeps does not grow with the bodies it recorded;
 *   4. the store schema did not move.
 */
import assert from 'node:assert/strict'
import { cpSync, rmSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import { setFlagsFromString } from 'node:v8'
import { runInNewContext } from 'node:vm'
import { readRunProgress } from '../src/server/app/rpc/run-progress.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { STORE_SCHEMA_VERSION } from '../src/server/storage/store-session.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ACQUITS,
  closeScan,
  onPath,
  provenPublic,
  REVOKE,
  stripped,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { backendOf, CONVICTS, scripted, type Scan } from './helpers/post-loop-close.ts'
import { kx, ORIGIN, PERSONAS, ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'

const ME = '/api/me'
const ROUTES = [
  { method: 'GET', pathTemplate: ME },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/revoke' },
].map(route => ({
  ...{ ...route, origin: ORIGIN, provenance: 'declared' as const },
  routeKey: `${route.method} ${route.pathTemplate}`,
}))
/** An identity read may excuse the actor, so a conviction that never saw it is argued again. */
const IDENTITY: RecordedHit = {
  ...{ who: 'member_a', status: 200, method: 'GET', path: ME },
  response: '{"id":"u-7","login":"member_a"}',
}
const DONE = {
  ...({ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 } as const),
  ...({ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null } as const),
}

const rowsIn = (storage: Scan['storage'], runId: string) =>
  storage.listPolicyCorroboratedAssessmentsForRun(runId)
const judgedIn = (storage: Scan['storage'], runId: string) =>
  storage.eventsOfKinds(runId, [TIER2_JUDGED_EVENT.leadJudged])

async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

type Reply = (nth: number) => AttorneyInvocation | Promise<AttorneyInvocation>

/** A scan under way whose reviewer answers the n-th review of an operation with `replies`, by its last path segment. */
async function scanning(t: TestContext, replies: Readonly<Record<string, Reply>>) {
  const s = await closeScan(t)
  const session = Object.assign(
    s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] }),
    {
      ...{ routes: ROUTES, personas: PERSONAS },
    },
  )
  const asked: string[] = []
  const stream = createStreamingTier2Coordinator(
    session,
    scripted(async ({ leadId }) => {
      const lead = s.leads().find(l => l.id === leadId)
      const name = lead?.pathTemplate.split('/').at(-1) ?? ''
      asked.push(name)
      const reply = replies[name] ?? replies['*']
      assert.ok(reply, name)
      return reply(asked.filter(a => a === name).length)
    }),
  )
  t.after(() => stream.dispose())
  Object.defineProperty(session, 'tier2Stream', { value: stream })
  stream.start()
  const rows = () => rowsIn(s.storage, s.runId)
  const close = async () => {
    await closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
    )
    assert.deepEqual(s.storage.eventsOfKinds(s.runId, ['seam.close.step_failed']), [])
    assert.deepEqual(s.storage.eventsOfKinds(s.runId, [TIER2_STREAM_FAULT_EVENT]), [])
  }
  return { s, session, stream, asked, rows, close, judged: () => judgedIn(s.storage, s.runId) }
}

/** A scan whose one review convicted. */
async function convicted(t: TestContext, second: AttorneyInvocation = CONVICTS) {
  const run = await scanning(t, { rotate: nth => (nth === 1 ? CONVICTS : second) })
  run.s.seal(stripped())
  await until('the conviction is stored', () => run.rows().length === 1)
  return run
}

describe('1. a verdict outlives the process that paid for it', () => {
  test('TP: what a kill in the middle of the scan leaves on the disk holds the row and its event', async t => {
    const run = await convicted(t)
    assert.equal(run.session.closed, false)
    assert.equal(run.s.storage.run(run.s.runId).status, 'running')
    // The files as they are now, the write-ahead log included: no close, no dispose, no checkpoint.
    const left = storeScratchDir('kovo-run1-killed-')
    t.after(() => rmSync(left, { recursive: true, force: true }))
    cpSync(run.s.storage.directory, left, { recursive: true })
    const reopened = new Store(left)
    try {
      const [row, ...others] = rowsIn(reopened, run.s.runId)
      assert.deepEqual(others, [])
      assert.deepEqual([row, row?.standing.kind], [run.rows()[0], 'standing'])
      const events = judgedIn(reopened, run.s.runId)
      assert.deepEqual(
        events.map(e => [e.detail['leadId'], e.detail['packetSha256']]),
        [[row?.leadId, row?.packetSha256]],
      )
    } finally {
      reopened.close()
    }
  })

  test('TP: a resumed run keeps it and argues nothing', async t => {
    const run = await convicted(t)
    const stored = run.rows()
    await run.stream.dispose()
    const { argued } = await run.s.close(
      Object.assign(run.s.open(), { routes: ROUTES, personas: PERSONAS }),
      'complete',
    )
    assert.deepEqual([argued, run.rows(), run.judged().length], [[], stored, 1])
  })

  test('CLEAN: an early acquittal is left to the close, which a sibling may still make reopen it', async t => {
    const run = await scanning(t, { rotate: () => ACQUITS })
    run.s.seal(stripped())
    await until('it is reviewed', () => run.asked.length === 1)
    await new Promise(resolve => setTimeout(resolve, 20))
    assert.deepEqual([run.rows(), run.s.abstained()], [[], []])
    await run.close()
    assert.deepEqual([run.rows(), run.s.abstained().length], [[], 1])
  })
})

describe('2. the close has the last word', () => {
  test('TP: the same verdict is written once, and its review is not repeated', async t => {
    const run = await convicted(t)
    const stored = run.rows()
    await run.close()
    assert.deepEqual([run.rows(), run.judged().length, run.asked], [stored, 1, ['rotate']])
    const [settled] = run.s.storage.eventsOfKinds(run.s.runId, [TIER2_JUDGED_EVENT.settled])
    assert.deepEqual(settled?.detail['outcomes'], { judged: 1 })
  })

  test('CLEAN: a Tier 1 finding on the operation withdraws it at once, and the close adds none', async t => {
    const run = await convicted(t)
    run.session.findingSink.confirm(committedFinding({ path: ROTATE, exchangeIds: ['elsewhere'] }))
    run.stream.onConfirmedOperation()
    assert.deepEqual(run.rows(), [])
    await run.close()
    assert.deepEqual([run.rows(), run.asked], [[], ['rotate']])
  })

  test('TP twin: a Tier 1 finding on another operation leaves it', async t => {
    const run = await convicted(t)
    run.session.findingSink.confirm(committedFinding({ path: REVOKE, exchangeIds: ['elsewhere'] }))
    run.stream.onConfirmedOperation()
    await run.close()
    assert.equal(run.rows().length, 1)
  })

  test('CLEAN: evidence that refutes the lead leaves no row', async t => {
    const run = await convicted(t)
    await run.stream.handOverHistory()
    run.s.seal(provenPublic(stripped()))
    await run.close()
    assert.deepEqual([run.rows(), run.asked], [[], ['rotate']])
  })

  test('CLEAN: argued again on new evidence and acquitted, it is withdrawn', async t => {
    const run = await convicted(t, ACQUITS)
    run.s.record([IDENTITY])
    await run.close()
    assert.deepEqual([run.rows(), run.asked], [[], ['rotate', 'rotate']])
    assert.equal(run.s.abstained().length, 1)
  })

  test('TP twin: convicted again, the row is the one of the second review', async t => {
    const run = await convicted(t)
    const [first] = run.rows()
    run.s.record([IDENTITY])
    await run.close()
    const [second, ...others] = run.rows()
    assert.deepEqual(others, [])
    assert.equal(second?.leadId, first?.leadId)
    assert.notEqual(second?.packetSha256, first?.packetSha256)
    assert.equal(run.judged().at(-1)?.detail['packetSha256'], second?.packetSha256)
  })

  test('a verdict the scan stored is not counted as still to judge', async t => {
    const revoke = Promise.withResolvers<AttorneyInvocation>()
    const run = await scanning(t, { rotate: () => CONVICTS, revoke: () => revoke.promise })
    run.s.seal(stripped())
    run.s.seal(onPath(stripped(), REVOKE))
    await until('one is judged', () => run.rows().length === 1 && run.asked.length === 2)
    const { storage, runId } = run.s
    storage.event(runId, 'scope.approved', 'The scan goes on.', {})
    storage.event(runId, 'v9.option7.completed', 'The scan is over.', {})
    const closed = run.close()
    await until(
      'the judging begins',
      () => storage.eventsOfKinds(runId, [TIER2_JUDGED_EVENT.started]).length === 1,
    )
    assert.equal(readRunProgress(storage, storage.run(runId), []).progress.toJudge, 1)
    revoke.resolve(CONVICTS)
    await closed
    assert.equal(run.rows().length, 2)
  })
})

/** Heap in use once everything unreachable is gone. */
async function heapInUse(): Promise<number> {
  setFlagsFromString('--expose-gc')
  const gc = runInNewContext('gc') as () => void
  for (let turn = 0; turn < 3; turn += 1) {
    await new Promise(resolve => setImmediate(resolve))
    gc()
  }
  return process.memoryUsage().heapUsed
}

test('3. what a scan holds does not grow with the bodies it recorded', async t => {
  const PAGE_BYTES = 1 << 18
  let bodyBytes = 1 << 10
  const bodyOf = (name: string): string => JSON.stringify({ page: name.padEnd(bodyBytes, name) })
  /** An attempt on an operation of its own, beside an earlier whole page that its reviewer can read. */
  const attempt = (n: number): KernelInputSnapshotV1 => {
    const s = onPath(stripped(), `/api/orgs/org-a/${'abcdefghijklmnopqrstuvwxyz'[n]}keys/rotate`)
    const page = {
      ...kx(`page-${n}`, 0, 'POST', '/api/notes', 'viewer_a', 200, {}),
      responseBody: bodyOf(`s${n}-`),
    }
    return {
      ...s,
      facts: [...s.facts, page] as KernelInputSnapshotV1['facts'],
      claims: { ...s.claims, priorRunGrants: [`page-${n}`] },
    }
  }
  let read = 0
  const run = await scanning(t, { '*': () => CONVICTS })
  const scan = async (from: number, to: number) => {
    for (let n = from; n < to; n += 1) {
      run.s.record([
        {
          who: 'viewer_a',
          status: 200,
          method: 'POST',
          path: `/api/pages/${n}`,
          response: bodyOf(`r${n}-`),
        },
      ])
      run.s.seal(attempt(n))
      await until(`verdict ${n} is stored`, () => run.rows().length === n + 1)
      read += 1
    }
    return heapInUse()
  }
  // The same scan over small bodies first: what the process itself keeps (compiled code, one row per lead) is there by then.
  const WARM = 14
  const ROUNDS = 4
  const warm = await scan(0, WARM)
  bodyBytes = PAGE_BYTES
  const end = await scan(WARM, WARM + ROUNDS)
  assert.equal(read, WARM + ROUNDS)
  // Each round recorded two pages, so a scan that kept one copy of either would hold half of what was recorded.
  const recorded = 2 * ROUNDS * PAGE_BYTES
  assert.ok(end - warm < recorded / 4, `holds ${end - warm} more bytes after ${recorded} recorded`)
  // The store still has all of it: the close settles every verdict on evidence read back.
  await run.close()
  assert.deepEqual([run.rows().length, run.asked.length], [WARM + ROUNDS, WARM + ROUNDS])
})

test('4. the store schema did not move', () => {
  assert.equal(STORE_SCHEMA_VERSION, 24)
})
