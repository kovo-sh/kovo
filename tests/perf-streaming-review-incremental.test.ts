/**
 * Rung 1 (hermetic, `$0`): the streaming Tier 2 review reads what the run recorded since its last reading, never the whole
 * run again, and sees exactly what a whole reading sees.
 *   1. after every step of a scan (attempts, writes, forks, a flip, a pruned row, an unreadable capsule) the evidence read
 *      over one history equals a fresh `readRunEvidence`, down to what each open lead is reviewed on;
 *   2. no capsule and no exchange is read twice, by the evidence or by the real coordinator, and a reading that threw is
 *      taken up where it stopped;
 *   3. an evidence with no history of its own keeps nothing past `release`.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  createRunEvidenceHistory,
  readRunEvidence,
  type RunEvidence,
} from '../src/server/orchestration/run-evidence.ts'
import {
  judgedRoutesOf,
  observedDenialsReaderOf,
  reviewChoicesOf,
} from '../src/server/orchestration/run-session-judged.ts'
import { reconcileOpenLeads } from '../src/server/orchestration/run-session-leads.ts'
import type { RunSession } from '../src/server/orchestration/run-session.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import {
  closeScan,
  onPath,
  probedBy,
  provenPublic,
  REVOKE,
  stripped,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { backendOf, scripted, type Scan } from './helpers/post-loop-close.ts'
import {
  LIST,
  ORIGIN,
  PERSONAS,
  rejectedAs,
  ROTATE,
} from './helpers/review-lead-premise-fixture.ts'

const EDGES = { backend: backendOf(() => ''), profiles: [] }
const HEAD_SHA = 'a'.repeat(40)
const INVITE = '/api/orgs/org-a/invites/send'
const ROUTES = [LIST, `${LIST}/{keyId}`, ROTATE, REVOKE, INVITE].flatMap(path =>
  ['GET', 'POST'].map(method => {
    const pathTemplate = path.replace('org-a', '{orgId}')
    return { method, pathTemplate, origin: ORIGIN, routeKey: `${method} ${pathTemplate}` }
  }),
)

const hit = (
  who: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<RecordedHit> = {},
): RecordedHit => ({
  ...{ who, method, path, status },
  response: status === 200 ? '{"id":"k1","label":"nightly"}' : '{"error":"forbidden"}',
  ...over,
})

async function openScan(t: TestContext) {
  const s = await closeScan(t)
  const session = Object.assign(s.open('ahead', undefined, EDGES), {
    ...{ routes: ROUTES, personas: PERSONAS },
  })
  return { s, session }
}

/** Everything a reading decides on, and what each open lead is reviewed on. */
function readingOf(session: RunSession, s: Scan, evidence: RunEvidence) {
  const capsuleIds = s.storage.listKernelInputSnapshots(s.runId).map(r => r.id)
  const wire = evidence.wire()
  const snapshots = capsuleIds.map(kisSnapshotId => evidence.snapshotOf({ kisSnapshotId }))
  const exchanges = wire.map(r => evidence.readExchange(r.id))
  const open = reconcileOpenLeads(session.graph, session.run, evidence)
  const routes = judgedRoutesOf(session)
  const observedDenialsOf = observedDenialsReaderOf(session, evidence, routes)
  const { leads, duplicates, settledChoices } = reviewChoicesOf(
    session,
    { evidence, routes, observedDenialsOf },
    open,
    HEAD_SHA,
  )
  return {
    ...{ sealed: evidence.sealed(), wire, snapshots, exchanges, open, leads, duplicates },
    // Per exchange: the flips its own universe saw, and every flip at once.
    flips: exchanges.flatMap(f => (f === null ? [] : [evidence.authority.flips([f])])),
    pooledFlips: exchanges.flatMap(f =>
      f === null ? [] : [evidence.authority.flips([{ ...f, exchangeId: '' }])],
    ),
    denials: open.map(observedDenialsOf),
    choices: [...settledChoices.values()],
    forkScoped: evidence.forkScoped(),
  }
}

describe('1. a reading over the history equals a whole one', () => {
  test('after every step of a scan', async t => {
    const { s, session } = await openScan(t)
    const history = createRunEvidenceHistory()
    const read = (over?: () => typeof history) => {
      const evidence = readRunEvidence(
        session.graph,
        s.runId,
        session.confirmedOperations,
        () => [],
        ...(over === undefined ? [] : [over]),
      )
      try {
        return readingOf(session, s, evidence)
      } finally {
        evidence.release()
      }
    }
    const agree = (step: string) => {
      const incremental = read(() => history)
      assert.deepEqual(incremental, read(), step)
      return incremental
    }

    const empty = agree('nothing recorded')
    assert.deepEqual([empty.wire.length, empty.open.length], [0, 0])

    s.record([hit('member_a', 'GET', LIST, 403), hit('owner_a', 'GET', LIST, 200)])
    s.seal(stripped())
    const first = agree('a first attempt')
    assert.equal(first.leads.length, 1)
    assert.ok(first.denials[0]!.length > 0, 'the lead is shown a sibling denial')

    s.record([hit('owner_a', 'POST', REVOKE, 200, { forkId: 'fork-1', request: '{"id":"k1"}' })])
    s.record([hit('viewer_a', 'GET', `${LIST}/7`, 403, { forkId: null })])
    s.seal(onPath(stripped(), REVOKE))
    assert.equal(agree('another operation, a fork and an unattested row').open.length, 2)

    s.seal(probedBy(stripped(), 'viewer_a'))
    s.seal(rejectedAs(onPath(stripped(), INVITE), 'intervening_mutation'))
    agree('an alternate witness and a polluted attempt in one step')

    // The early refusal was read long before the write and the serve that flip it.
    s.record([hit('owner_a', 'PATCH', LIST, 200), hit('member_a', 'GET', LIST, 200)])
    const flipped = agree('an authority flip across two steps')
    assert.ok(flipped.flips.some(f => f.kind === 'flipped'))

    s.seal(provenPublic(stripped()))
    const refuted = agree('a later attempt refutes an earlier one')
    const operationsOf = (r: typeof refuted) => r.open.map(l => l.operationKey)
    assert.ok(operationsOf(flipped).includes(`POST ${ROTATE}`))
    assert.ok(!operationsOf(refuted).includes(`POST ${ROTATE}`))

    s.storage.client.prepare('DELETE FROM broker_exchanges WHERE id = ?').run(refuted.wire[1]!.id)
    const pruned = agree('retention pruned a row already read')
    assert.equal(pruned.wire.length, refuted.wire.length - 1)

    s.record([hit('editor_a', 'GET', LIST, 200)])
    agree('a row after the pruned one')

    s.storage.insertKernelInputSnapshot({
      ...{ runId: s.runId, oracle: 'access_control', opId: null, outcome: 'rejected' },
      ...{ reasonCode: null, snapshotJson: '{not json', exchanges: [] },
    })
    const unreadable = agree('an unreadable capsule')
    assert.deepEqual([unreadable.sealed.unreadable, unreadable.open.length], [1, 0])
    s.seal(onPath(stripped(), REVOKE))
    assert.equal(agree('it still fails every later selection closed').sealed.unreadable, 1)
  })
})

describe('2. nothing is read twice', () => {
  test('attempt N reads its own capsule and its own rows alone', async t => {
    const { s, session } = await openScan(t)
    const listed = t.mock.method(s.storage, 'listKernelInputSnapshots')
    const hydrated = t.mock.method(s.storage, 'getExchange')
    const history = createRunEvidenceHistory()
    for (let n = 1; n <= 5; n += 1) {
      const ids = s.record([
        hit('member_a', 'GET', `${LIST}/${n}`, 200),
        hit('viewer_a', 'GET', LIST, 403),
      ])
      const capsule = s.seal(onPath(stripped(), `/api/orgs/org-a/keys-${n}/rotate`))
      listed.mock.resetCalls()
      hydrated.mock.resetCalls()
      const evidence = readRunEvidence(
        session.graph,
        s.runId,
        session.confirmedOperations,
        () => [],
        () => history,
      )
      assert.equal(evidence.sealed().evaluated, n)
      assert.equal(evidence.wire().length, 2 * n)
      evidence.release()
      assert.deepEqual(
        listed.mock.calls.map(c => c.result!.map(r => r.id)),
        [[capsule]],
      )
      assert.deepEqual(
        hydrated.mock.calls.map(c => c.arguments[1]),
        ids,
      )
    }
  })

  test('the coordinator holds one history for the whole scan', async t => {
    const { s, session } = await openScan(t)
    const listed = t.mock.method(s.storage, 'listKernelInputSnapshots')
    let asked = 0
    const stream = createStreamingTier2Coordinator(
      session,
      scripted(async () => {
        asked += 1
        return { kind: 'no_verdict', detail: 'scripted abstain' }
      }),
    )
    t.after(() => stream.dispose())
    stream.start()
    const paths = [ROTATE, REVOKE, INVITE]
    for (const [i, path] of paths.entries()) {
      s.record([hit('member_a', 'GET', LIST, 403), hit('owner_a', 'GET', LIST, 200)])
      s.seal(onPath(stripped(), path))
      const deadline = performance.now() + 10_000
      while (asked <= i) {
        assert.ok(performance.now() < deadline, `never reviewed: ${path}`)
        await new Promise(resolve => setTimeout(resolve, 5))
      }
    }
    const capsules = listed.mock.calls.flatMap(c => c.result!.map(r => r.id))
    assert.equal(capsules.length, paths.length)
    assert.equal(new Set(capsules).size, paths.length)
    const counts = session.graph.trace.snapshot() as Record<string, number>
    assert.equal(counts['seam.lead.wire_rows_decoded'], 2 * paths.length)
    assert.ok(counts['seam.evidence.index_built']! >= paths.length)
    assert.deepEqual(
      s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === TIER2_STREAM_FAULT_EVENT),
      [],
    )
  })

  test('a store fault mid-reading loses and repeats no capsule', async t => {
    const { s, session } = await openScan(t)
    s.seal(stripped())
    s.seal(onPath(stripped(), REVOKE))
    const history = createRunEvidenceHistory()
    const read = (over?: () => typeof history) =>
      readRunEvidence(session.graph, s.runId, session.confirmedOperations, () => [], over)
    const { createKisExchangeReader } = s.storage
    let bodies = 0
    const broken = t.mock.method(
      s.storage,
      'createKisExchangeReader',
      function (this: typeof s.storage, runId: string) {
        const reader = createKisExchangeReader.call(this, runId)
        const failing = (sha256: string) => {
          bodies += 1
          if (history.tally.read === 1) throw new Error('disk I/O error')
          return reader.read(sha256)
        }
        return { ...reader, read: failing }
      },
    )
    const faulted = read(() => history)
    assert.throws(() => faulted.sealed(), /disk I\/O error/)
    faulted.release()
    assert.ok(bodies > 0)
    broken.mock.restore()
    assert.equal(history.tally.read, 1)
    assert.deepEqual(read(() => history).sealed(), read().sealed())
  })
})

test('3. an evidence with no history of its own keeps nothing past release', async t => {
  const { s, session } = await openScan(t)
  s.record([hit('member_a', 'GET', LIST, 200)])
  s.seal(stripped())
  const evidence = readRunEvidence(session.graph, s.runId, session.confirmedOperations)
  const before = [evidence.sealed(), evidence.wire()]
  evidence.release()
  const hydrated = t.mock.method(s.storage, 'getExchange')
  assert.deepEqual([evidence.sealed(), evidence.wire()], before)
  assert.equal(hydrated.mock.callCount(), 1, 'read whole again')
  evidence.release()
})
