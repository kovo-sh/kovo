/**
 * Rung 1 (hermetic, `$0`): a Tier 2 conviction the run already holds is neither lost nor bought twice. Real session, real
 * `Store`, sealed capsules and git intake; only the reviewer is scripted.
 *   1. a recorded conviction survives every later close on the same evidence without another conversation, and any new
 *      evidence (a denial, a commit) or an operator's re-verify request is argued again (clean twin);
 *   2. a conviction the scan was already given is recorded when the close is aborted before it settles, and what was not
 *      answered, was acquitted, or now shows an identity read its reviewer never saw is not (clean twin).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { createStreamingTier2Coordinator } from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  ACQUITS,
  closeScan,
  onPath,
  REVOKE,
  stripped,
  type RecordedHit,
} from './helpers/close-scan.ts'
import { backendOf, CONVICTS, scripted, type Scan } from './helpers/post-loop-close.ts'
import { LIST, ORIGIN, PERSONAS, ROTATE } from './helpers/review-lead-premise-fixture.ts'

const ME = '/api/me'
const HISTORY = `${ROTATE}/7/history`
const ROUTES = [
  { method: 'GET', pathTemplate: ME },
  { method: 'GET', pathTemplate: '/api/orgs/{orgId}/api-keys' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
].map(route => ({ ...route, origin: ORIGIN, routeKey: `${route.method} ${route.pathTemplate}` }))
const list = (who: string, status: number): RecordedHit => ({
  ...{ who, status, method: 'GET', path: LIST },
  response: status === 200 ? '{"keys":[]}' : '{"error":"forbidden"}',
})
const REFUSED = [list('member_a', 403), list('owner_a', 200)]
const IDENTITY: RecordedHit = {
  ...{ who: 'member_a', status: 200, method: 'GET', path: ME },
  response: '{"id":"u-7","login":"member_a"}',
}
const DONE = {
  ...({ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 } as const),
  ...({ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null } as const),
}

const rows = (s: Scan) => s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)
const eventsOf = (s: Scan, kind: string) => s.storage.eventsOfKinds(s.runId, [kind])
const openOn = (s: Scan, ...edges: Parameters<Scan['open']>) =>
  Object.assign(s.open(...edges), { routes: ROUTES, personas: PERSONAS })

async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

describe('1. a recorded conviction outlives a close', () => {
  const convicted = async (t: TestContext) => {
    const s = await closeScan(t)
    s.seal(stripped())
    const first = await s.closePaused(openOn(s), async () => CONVICTS)
    assert.equal(first.argued.length, 1)
    const stored = rows(s)
    assert.deepEqual(
      stored.map(r => [r.label, r.standing.kind]),
      [['EXPLICIT_RESTRICTION_VIOLATED', 'standing']],
    )
    return { s, stored, leadId: first.argued[0]! }
  }
  const failing = async (): Promise<AttorneyInvocation> => {
    throw new Error('the model is down')
  }

  test('TP: the same evidence keeps it, with no conversation, over a model that fails', async t => {
    const { s, stored } = await convicted(t)
    for (let nth = 0; nth < 2; nth += 1)
      assert.deepEqual((await s.closePaused(openOn(s), failing)).argued, [])
    assert.deepEqual(rows(s), stored)
    const [, again] = eventsOf(s, TIER2_JUDGED_EVENT.settled).map(e => e.detail)
    assert.deepEqual(again?.['outcomes'], { 'source_excluded.already_judged': 1 })
    assert.equal(eventsOf(s, TIER2_JUDGED_EVENT.leadJudged).length, 1)
  })

  test('TP: a close whose signal is aborted keeps it too', async t => {
    const { s, stored } = await convicted(t)
    const stop = new AbortController()
    const session = openOn(s, 'ahead', stop.signal)
    stop.abort(new Error('the operator stopped the run'))
    assert.deepEqual((await s.close(session, 'complete', failing)).argued, [])
    assert.deepEqual(rows(s), stored)
  })

  test('CLEAN: a new denial is argued again, once', async t => {
    const { s, leadId } = await convicted(t)
    s.record(REFUSED)
    const again = await s.closePaused(openOn(s), async () => CONVICTS)
    assert.deepEqual(again.argued, [leadId])
    assert.deepEqual((await s.close(openOn(s), 'complete', failing)).argued, [])
  })

  test('CLEAN: a new identity read is argued again', async t => {
    const { s, leadId } = await convicted(t)
    s.record([IDENTITY])
    assert.deepEqual((await s.close(openOn(s), 'complete')).argued, [leadId])
  })

  test('CLEAN: a new commit is argued again', async t => {
    const { s, leadId } = await convicted(t)
    const { projectId } = s.storage.run(s.runId)
    const repo = join(projectReposDir(s.storage.directory, projectId), 'acme', 'app')
    appendFileSync(join(repo, 'src/keys.js'), '// later\n')
    const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
    execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'later'], { stdio: 'ignore' })
    assert.deepEqual((await s.close(openOn(s), 'complete')).argued, [leadId])
  })

  test('CLEAN: a lead the operator asked to re-verify is argued again', async t => {
    const { s, leadId } = await convicted(t)
    s.storage.setVerificationLeadDisposition(s.runId, leadId, 'reverify_requested')
    assert.deepEqual((await s.close(openOn(s), 'complete')).argued, [leadId])
  })
})

/** When the close is aborted: while its intake is still pinned, or once its pass took over the early reviews. */
type AbortAt = 'before_plan' | 'at_claim'

describe('2. a conviction the scan already has outlives the abort of its close', () => {
  const aborted = async (
    t: TestContext,
    at: AbortAt,
    /** By the last path segment of the operation; `null`: a reviewer that never answers. */
    replies: Readonly<Record<string, AttorneyInvocation | null>>,
    beforeClose: (s: Scan) => void = () => undefined,
  ) => {
    const s = await closeScan(t)
    const stop = new AbortController()
    const session = openOn(s, 'ahead', stop.signal, { backend: backendOf(() => ''), profiles: [] })
    // The operator pauses the run, which tears its session down; a resume may review it again.
    const abort = (): void => {
      if (stop.signal.aborted) return
      s.pause()
      stop.abort(new Error('the run is torn down'))
    }
    const asked: string[] = []
    let answered = 0
    const stream = createStreamingTier2Coordinator(
      session,
      scripted(async ({ leadId }) => {
        const name = s
          .leads()
          .find(l => l.id === leadId)!
          .pathTemplate.split('/')
          .at(-1)!
        asked.push(name)
        const reply = replies[name]
        if (!reply) return new Promise<never>(() => undefined)
        answered += 1
        return reply
      }),
    )
    t.after(() => stream.dispose())
    Object.defineProperty(session, 'tier2Stream', { value: stream })
    stream.start()
    const paths = { rotate: ROTATE, revoke: REVOKE, history: HISTORY }
    for (const [name, path] of Object.entries(paths))
      if (name in replies) s.seal(onPath(stripped(), path))
    const expected = Object.values(replies)
    await until('every early review is open', () => asked.length === expected.length)
    await until('the replies are in', () => answered === expected.filter(r => r !== null).length)
    await new Promise(resolve => setTimeout(resolve, 20)) // their checks end
    beforeClose(s)
    const { trace } = session.graph
    const count = trace.count.bind(trace)
    trace.count = (name, by) => {
      count(name, by)
      if (at === 'at_claim' && name === 'policy.review.streamed.claimed') abort()
    }
    await closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      (_s, reviewed, parent, released) => {
        const review = stream.drainAndFinalize(reviewed, parent, released)
        if (at === 'before_plan') abort()
        return review
      },
    )
    assert.ok(stop.signal.aborted)
    assert.deepEqual(eventsOf(s, 'seam.close.step_failed'), [])
    assert.equal(asked.length, expected.length, 'the close opens no conversation')
    return { s, convicted: rows(s).map(r => r.pathTemplate.split('/').at(-1)) }
  }

  for (const at of ['before_plan', 'at_claim'] as const) {
    test(`TP: it is recorded once, and only it (${at})`, async t => {
      const { s, convicted } = await aborted(t, at, { rotate: CONVICTS, revoke: null })
      assert.deepEqual(convicted, ['rotate'])
      assert.equal(eventsOf(s, TIER2_JUDGED_EVENT.leadJudged).length, 1)
      const { argued } = await s.close(openOn(s), 'complete')
      assert.equal(argued.length, 1, 'a resumed run argues the unanswered one alone')
    })

    test(`TP: two on one resource, each held for the other, are recorded (${at})`, async t => {
      const { s, convicted } = await aborted(t, at, { rotate: CONVICTS, history: CONVICTS })
      assert.deepEqual(convicted.toSorted(), ['history', 'rotate'])
      assert.equal(eventsOf(s, TIER2_JUDGED_EVENT.leadJudged).length, 2)
    })

    test(`CLEAN: an acquittal stays unsettled (${at})`, async t => {
      const { s, convicted } = await aborted(t, at, { rotate: ACQUITS })
      assert.deepEqual([convicted, s.abstained()], [[], []])
    })

    test(`CLEAN: an identity read its reviewer never saw voids it (${at})`, async t => {
      const reply = { rotate: CONVICTS }
      const { convicted } = await aborted(t, at, reply, s => void s.record([IDENTITY]))
      assert.deepEqual(convicted, [])
    })
  }
})
