/**
 * Rung 1 (`$0`): the production review coordinator, over a real store and run session, drops a sealed case because another
 * persona's write had changed the lab copy its proof ran on, and the run's board opens the lead again. The same wire on the
 * live target, which no proof can leave, reopens nothing; without the write the case is argued.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { bindDroppedCases } from '../src/server/engine/coding-swarm/dropped-cases.ts'
import { createStreamingTier2Coordinator } from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { closeScan, stripped, type RecordedHit } from './helpers/close-scan.ts'
import { backendOf, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { MARKER, PERSONAS, ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const WRITE = { who: 'owner_a', method: 'PATCH', path: '/api/members/9', response: '{"ok":true}' }

/** The sealed round as the broker recorded it on `forkId`, after `earlier`; its capsule names the recorded rows. */
function recordRound(
  s: Awaited<ReturnType<typeof closeScan>>,
  forkId: string | undefined,
  earlier: readonly RecordedHit[],
) {
  const at = forkId === undefined ? {} : { forkId }
  s.record(earlier.map(h => ({ ...h, ...at })))
  const sealed = stripped()
  const ids = s.record(
    sealed.facts.map(f => ({
      ...{ who: f.actorPersona ?? null, method: f.method, path: f.path, status: f.status, ...at },
      ...(typeof f.requestBody === 'object' ? { request: JSON.stringify(f.requestBody) } : {}),
      response: f.responseBody ?? '{}',
    })),
  )
  const named = sealed.facts.reduce(
    (json, f, i) => json.replaceAll(JSON.stringify(f.exchangeId), JSON.stringify(ids[i])),
    JSON.stringify(sealed),
  )
  return JSON.parse(named) as KernelInputSnapshotV1
}

async function reviewed(
  t: TestContext,
  { forkId, earlier }: { forkId?: string; earlier: readonly RecordedHit[] },
) {
  const s = await closeScan(t)
  const capsule = recordRound(s, forkId, earlier)
  const { board, counters } = factBoundBoard()
  t.after(bindDroppedCases(s.runId, board, 'host', text => text.replaceAll('members', '<secret>')))
  // A real sealed outcome, of a round that sent the capsule's probe.
  const { out } = await proveOnForks({
    ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, guard: 'none' },
    script: crossScript(false).replaceAll('%72eports', 'reports'),
  })
  const timeline = out.timeline!.map(x => ({ ...x, exchangeId: capsule.claims.probe }))
  board.postLead('w1', 'src', 'a foreign report opens', { kind: 'model_authored' }, {
    ...{ origin: null, route: 'GET /api/reports/:id', oracle: 'cross_tenant_read' },
  } as Parameters<typeof board.postLead>[4])
  board.leads.observeProof('w1', ['p1'], { ...out, timeline })
  assert.equal(board.leads.rows()[0]!.state.kind, 'settled_policy_sealed')

  const session = Object.assign(
    s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] }),
    { personas: PERSONAS },
  )
  let argued = 0
  const reviewer = scripted(async () => {
    argued += 1
    return CONVICTS
  })
  const stream = createStreamingTier2Coordinator(session, reviewer)
  t.after(() => stream.dispose())
  stream.start()
  s.seal(capsule)
  const deadline = performance.now() + 10_000
  const isOver = () =>
    argued > 0 ||
    counters.has('board.lead_reopened_review_dropped') ||
    counters.has('board.dropped_case_without_clean_copy')
  while (!isOver()) {
    assert.ok(performance.now() < deadline, 'the review never decided the case')
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  const notes = board
    .readDeltaSince(0)
    .events.flatMap(e => (e.kind === 'note' && e.audience === 'board' ? [e.text] : []))
  return { argued, notes, state: board.leads.rows()[0]!.state.kind }
}

/** The probe's own request, refused before the write. */
const REFUSED: RecordedHit = {
  ...{ who: 'member_a', method: 'POST', path: ROTATE, status: 403 },
  ...{ request: JSON.stringify({ label: MARKER }), response: '{"error":"forbidden"}' },
}
const CHANGED = [REFUSED, { ...WRITE, status: 200 }]

test('a case dropped on a changed copy reopens its lead, naming the write', async t => {
  const { argued, notes, state } = await reviewed(t, { forkId: 'fork-b', earlier: CHANGED })
  assert.equal(argued, 0)
  assert.equal(state, 'open')
  assert.equal(notes.length, 1)
  assert.match(notes[0]!, /dropped proof w1:p1, because .*: .*PATCH \/api\/<secret>\/9 -> 200/)
})

test('the same case on the live target stays settled: no proof there meets a clean copy', async t => {
  const { argued, notes, state } = await reviewed(t, { earlier: CHANGED })
  assert.deepEqual(
    { argued, notes, state },
    { argued: 0, notes: [], state: 'settled_policy_sealed' },
  )
})

test('without the write the case is argued and its lead stays settled', async t => {
  const { argued, notes, state } = await reviewed(t, { forkId: 'fork-b', earlier: [] })
  assert.deepEqual(
    { argued, notes, state },
    { argued: 1, notes: [], state: 'settled_policy_sealed' },
  )
})
