/**
 * Run timeline, post-loop review, steps 2 to 4 (<10s, no Docker, no real LLM): the real `closeRunSession` over the real
 * `Store`, git intake and review pass records how it disconnected, what it prepared and how each review ended. The
 * reviewer cases run the real live binder (turn driver, provider transport, transcript writer) against a loopback
 * `/v1/responses` server: only the model and the container exec boundary are stand-ins.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import { runTimelineResponse, type RunTimeline } from '../src/server/api/routes/run-timeline.ts'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import {
  POST_LOOP_EVENT_KINDS,
  PostLoopStepAttempt,
} from '../src/server/observability/post-loop-timeline.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
} from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { reviewFailureOf, withRefusalCause } from '../src/server/orchestration/review-failure.ts'
import { reviewTranscriptDir } from '../src/server/orchestration/reviewer-conversation.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../src/server/orchestration/run-session-close.ts'
import {
  bindLiveAttorney,
  startTier2JudgedPass,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import { redact } from '../src/server/redact.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import { createSessionQuery } from '../src/server/session-query/index.ts'
import {
  runTier2JudgedPass,
  type AttorneyInvocation,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { ACQUITS, closeScan, REVOKE, stripped, type Argue } from './helpers/close-scan.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { synthProfile } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { stubWorkerBackend, stubWorkerSession } from './helpers/worker-backend-stub.ts'

const SECRET = 'plantedcookievalue51c2d8e0'
type Scan = Awaited<ReturnType<typeof closeScan>>
type Session = ReturnType<Scan['open']>

const verdict = (patch: Record<string, unknown>): AttorneyInvocation => {
  assert.ok(ACQUITS.kind === 'submitted')
  return { kind: 'submitted', args: { ...(ACQUITS.args as object), ...patch } }
}
const cite = (line: number, role: string) => ({
  ...{ path: 'src/keys.js', startLine: line, endLine: line, role },
})
const CONVICTS = verdict({
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
})

const scripted =
  (argue: Argue, spanClaims: AttorneyPort['spanClaims'] = SCRIPTED_SPAN_CLAIMS) =>
  (): ReturnType<Tier2AttorneyBinder> => ({
    ...{ kind: 'bound', model: 'scripted', port: { argue, spanClaims } },
    ...{ close: async () => undefined, spendUsd: () => 0 },
  })

/** Closes the run for real with `binder` behind its review. `wallMs` replaces the pass's registered wall. */
const close = (
  s: Scan,
  binder: Tier2AttorneyBinder,
  {
    session = s.open(),
    disposeClones = () => undefined,
    wallMs,
  }: { session?: Session; disposeClones?: () => void; wallMs?: number } = {},
) =>
  closeRunSession(
    session,
    {
      ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
      ...{ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null },
    },
    disposeClones,
    null,
    (own, reviewed, parent) =>
      startPostLoopReview(
        own,
        reviewed,
        (rs, plan, intake, wall) =>
          startTier2JudgedPass(
            rs,
            plan,
            intake,
            wallMs === undefined
              ? wall
              : openReviewWall({ signal: parent, runtime: liveHostRuntime }, wallMs),
            binder,
          ),
        parent,
      ),
  )

/** Every pass, through the API, and the raw records behind them. */
async function served(s: Scan) {
  using _env = withEnv({ KOVO_DEV_RUN_TIMELINE: '1' })
  const response = runTimelineResponse(() => s.storage, { kind: 'timeline', runId: s.runId })
  assert.equal(response.status, 200)
  const timeline = (await response.json()) as RunTimeline
  const phase = timeline.phases.find(row => row.kind === 'post_loop')
  assert.ok(phase?.kind === 'post_loop')
  assert.equal(timeline.unreadableRecords, 0)
  const events = s.storage.eventsOfKinds(s.runId, POST_LOOP_EVENT_KINDS)
  return { timeline, events, passes: phase.passes, last: phase.passes.at(-1)! }
}

const states = (steps: readonly { readonly state: { readonly kind: string } }[]) =>
  steps.map(({ state }) => state.kind)

const board = (s: Scan, seq: number, route: string | null, text: string): void =>
  bindSwarmLeadPersistence(
    s.storage,
    s.storage.run(s.runId),
    [],
  )({
    ...{ source: 'board_lead', workerId: 'w1', mode: 'root', area: 'src/keys', targetArea: null },
    ...{ boardSeq: seq, attachedFrom: null, oracle: 'intra_tenant_rbac', text },
    ...{ route: route === null ? null : `POST ${route}`, origin: null, routePath: route },
  })

test('a failed closing step is recorded with its error while the rest go on', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const session = s.open()
  const releasing: Session = Object.create(session, {
    releaseForks: {
      value: async (onFault: (error: unknown) => void) => onFault(new Error('fork 2 is stuck')),
    },
  })
  await close(
    s,
    scripted(async () => ACQUITS),
    {
      session: releasing,
      disposeClones: () => {
        throw new Error('the copy would not close')
      },
    },
  )
  const { last } = await served(s)
  assert.deepEqual(states(last.disconnect), ['succeeded', 'failed', 'succeeded', 'failed'])
  const [, clones, , forks] = last.disconnect
  assert.ok(clones?.state.kind === 'failed' && forks?.state.kind === 'failed')
  assert.deepEqual(
    [clones.state.why, forks.state.why],
    ['the copy would not close', 'fork 2 is stuck'],
  )
  for (const step of last.disconnect) assert.ok(step.startedAt! > 0 && step.durationMs! >= 0)
  const reported = s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === 'seam.close.step_failed')
  assert.deepEqual(
    reported.map(event => event.detail['step']),
    ['dispose_clones'],
  )
  assert.equal(last.leads[0]?.result.kind, 'no_violation', 'the review still ran')
})

test('a review skipped as a whole says why, and nothing after it reads as run', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const session: Session = Object.create(s.open(), { repoDir: { value: null } })
  await close(s, () => assert.fail('no reviewer is bound'), { session })
  const { last } = await served(s)
  assert.deepEqual(last.skipped, { reason: 'no_mounted_repo', facts: {} })
  assert.deepEqual(last.review, { kind: 'not_run', why: 'no_mounted_repo' })
  assert.deepEqual(new Set(states(last.prepare)), new Set(['not_reached']))
})

test('each settled review keeps its own result, its time and what was prepared for it', async t => {
  const resultOf = async (argue: Argue, spanClaims?: AttorneyPort['spanClaims']) => {
    const s = await closeScan(t)
    s.seal(stripped())
    await close(s, scripted(argue, spanClaims))
    const { last, events } = await served(s)
    const [row, ...rest] = last.leads
    assert.ok(row && rest.length === 0)
    return { row, last, events, s }
  }
  let shown = ''
  const live = await resultOf(async brief => {
    shown = brief.caseFile
    return CONVICTS
  })
  assert.deepEqual(live.row.result, { kind: 'flaw_seen_live' })
  assert.deepEqual(live.row.factCheck, { kind: 'consistent' })
  assert.ok(live.row.startedAt! > 0 && live.row.durationMs! >= 0)
  assert.deepEqual(live.last.review, { kind: 'succeeded' })
  assert.deepEqual(states(live.last.prepare), [
    ...['succeeded', 'succeeded', 'not_reached', 'succeeded', 'succeeded'],
  ])
  const { reviewers } = live.last
  const run = live.s.storage.run(live.s.runId)
  assert.deepEqual(
    [reviewers?.model, reviewers?.lanes, reviewers?.budget.limitUsd, reviewers?.budget.spentUsd],
    ['scripted', run.workerConcurrency, run.budgetUsd, run.spentUsd],
  )
  const bodies = live.events.map(event => (event.detail as { body?: Record<string, unknown> }).body)
  const written = bodies.find(body => body?.['kind'] === 'case_files_written')
  const [file] = written!['cases'] as { caseFile: string; packetSha256: string }[]
  assert.equal(file?.caseFile, shown, 'the whole case file, not its fingerprint')
  const [judged] = live.s.storage.listPolicyCorroboratedAssessmentsForRun(live.s.runId)
  assert.ok(judged)
  assert.equal(file?.packetSha256, live.row.packetSha256)

  assert.equal((await resultOf(async () => ACQUITS)).row.result.kind, 'no_violation')
  const unsure = verdict({ label: 'INSUFFICIENT_EVIDENCE' })
  assert.equal((await resultOf(async () => unsure)).row.result.kind, 'not_enough_evidence')
  const dropped = await resultOf(async () => CONVICTS, {
    verify: async () => ({ kind: 'contradicted', detail: 'line 2 guards it' }),
  })
  assert.deepEqual(dropped.row.result, {
    ...{ kind: 'verdict_dropped', reason: 'span_claim_mismatch', detail: 'line 2 guards it' },
  })
  const silent = await resultOf(async () => ({ kind: 'no_verdict', detail: 'said nothing' }))
  assert.equal(silent.row.result.kind, 'failed_unusable_reply')
  assert.equal(silent.last.review.kind, 'failed', 'one unreviewed lead marks the step')
})

test('a host failure is told apart by its typed error, and the time limit by the wall', async t => {
  const failWith = async (error: unknown) => {
    const s = await closeScan(t)
    s.seal(stripped())
    await close(
      s,
      scripted(async () => {
        throw error
      }),
    )
    return (await served(s)).last.leads[0]?.result
  }
  const model = new ProviderFailureError('upstream 503', { kind: 'server', status: 503 })
  assert.equal((await failWith(model))?.kind, 'failed_model')
  const host = await failWith(new Error('sandbox would not open'))
  assert.ok(host?.kind === 'failed_host' && host.error.message === 'sandbox would not open')
  const refused = new SwarmTurnRefusedError('the run refused another LLM turn')
  assert.equal(reviewFailureOf(refused), 'failed_host', 'a bare refusal names no limit')
  const spent = await failWith(withRefusalCause(refused, 'budget_exhausted'))
  assert.ok(spent?.kind === 'failed_budget')
  assert.equal(spent.error.message, 'the run refused another LLM turn')

  const s = await closeScan(t)
  s.seal(stripped())
  await close(
    s,
    scripted(() => new Promise(() => {})),
    { wallMs: 50 },
  )
  const { last } = await served(s)
  assert.deepEqual(last.leads[0]?.result, { kind: 'failed_timeout' })
  assert.ok(last.leads[0]!.durationMs! > 0)
})

test('no lead disappears: merged posts name their lead, skipped ones their reason', async t => {
  const s = await closeScan(t)
  board(s, 1, REVOKE, 'No role check.')
  board(s, 2, REVOKE, 'Any member can revoke.')
  board(s, 3, null, 'Something looks off.')
  const argued: string[] = []
  const argue: Argue = async brief => {
    argued.push(brief.leadId)
    return ACQUITS
  }
  await close(s, scripted(argue))
  const { last } = await served(s)
  const posts = s.storage.listBoardLeads(s.runId).map(post => post.id)
  const results = new Map(last.leads.map(row => [row.leadId, row.result]))
  assert.deepEqual([...results.keys()].sort(), [...posts].sort())
  const [first] = argued
  assert.equal(argued.length, 1)
  assert.equal(results.get(first!)?.kind, 'no_violation')
  const others = posts.filter(id => id !== first).map(id => results.get(id))
  assert.deepEqual(
    others.toSorted((a, b) => a!.kind.localeCompare(b!.kind)),
    [
      { kind: 'merged', into: first },
      { kind: 'skipped', reason: 'unrouted_board_lead', detail: null },
    ],
  )

  // The next close of the run has its own rows, and skips what this one acquitted.
  await close(s, scripted(argue))
  const { passes } = await served(s)
  assert.equal(new Set(passes.map(pass => pass.attemptId)).size, 2)
  assert.equal(passes[0]!.leads.find(row => row.leadId === first)?.result.kind, 'no_violation')
  const again = passes[1]!.leads.find(row => row.leadId === first)?.result
  assert.deepEqual(again, { kind: 'skipped', reason: 'already_acquitted', detail: null })
  assert.equal(argued.length, 1)
})

test('an interrupted review says what was not reached, and an older run has no pass', async t => {
  const older = await closeScan(t)
  assert.deepEqual((await served(older)).passes, [])

  const s = await closeScan(t)
  s.seal(stripped())
  const stop = new AbortController()
  const session = s.open('ahead', stop.signal)
  await close(
    s,
    scripted(() => {
      stop.abort(new Error('the operator stopped the run'))
      return new Promise(() => {})
    }),
    { session },
  )
  assert.deepEqual((await served(s)).last.leads[0]?.result, { kind: 'interrupted' })

  const superseded = s.open()
  s.storage.updateRun(s.runId, { status: 'paused' })
  await close(s, () => assert.fail('a session without the run reviews nothing'), {
    session: superseded,
  })
  await new Promise(setImmediate) // this close was synchronous; its fork teardown ends just after it
  const { last } = await served(s)
  assert.deepEqual(states(last.disconnect), ['succeeded', 'succeeded', 'not_run', 'succeeded'])
  assert.deepEqual(last.review, { kind: 'not_reached' })
  assert.deepEqual(new Set(states(last.prepare)), new Set(['not_reached']))
})

test('a lost trace write is counted and changes nothing about the review', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  s.storage.client.exec(
    `CREATE TRIGGER refuse BEFORE INSERT ON events WHEN json_extract(NEW.detail, '$.body.kind') = 'leads_planned'
     BEGIN SELECT RAISE(ABORT, 'refused'); END`,
  )
  await close(
    s,
    scripted(async () => CONVICTS),
  )
  assert.equal((await served(s)).timeline.lostWrites, 1)
  assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 1)
  assert.equal(s.storage.run(s.runId).status, 'complete')
})

// --- The real reviewer --------------------------------------------------------------------------------------------

interface Reply {
  readonly text: string
  readonly calls: readonly { readonly name: string; readonly arguments: Record<string, unknown> }[]
}

/** A loopback model that answers its n-th request with `replies[n]`; `bodies` are the requests as sent. */
async function modelServer(t: TestContext, replies: readonly Reply[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const bodies: string[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const seq = bodies.push(Buffer.concat(chunks).toString('utf8')) - 1
      const { text, calls } = replies[seq % replies.length]!
      const wire = {
        ...{ responseId: `resp_${seq}`, model: 'kovo-synth', text },
        calls: prepareCalls([...calls], seq % replies.length),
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
  return {
    bodies,
    profile: synthProfile({ baseUrlFor: () => baseUrl } as never, 's', 'synth', 100),
  }
}

const backendOf = (shell: () => string) =>
  stubWorkerBackend({
    openSession: async () =>
      stubWorkerSession({
        shellExec: async () => ({
          exitCode: 0,
          signal: null,
          timedOut: false,
          durationMs: 1,
          totalBytes: 0,
          truncated: false,
          stdout: shell(),
          stderr: '',
        }),
      }),
  })

/** The production binder on the loopback model. */
const liveBinder =
  (
    profile: Awaited<ReturnType<typeof modelServer>>['profile'],
    shell: () => string = () => '',
  ): Tier2AttorneyBinder =>
  input =>
    bindLiveAttorney({
      ...input,
      config: { kind: 'run_pool' },
      session: Object.create(input.session, {
        graph: {
          value: Object.create(input.session.graph, {
            backend: { value: backendOf(shell) },
            profiles: { value: [profile] },
          }),
        },
      }),
    })

const SHELL = { name: 'bash', arguments: { command: 'cat /repos/src/keys.js' } }
const acquittal = {
  name: 'submit_verdict',
  arguments: (ACQUITS as { readonly args: Record<string, unknown> }).args,
}

test('a conversation is saved once beside the loop, without a planted credential anywhere', async t => {
  const model = await modelServer(t, [
    { text: `Let me read it. ${SECRET}`, calls: [SHELL] },
    { text: 'I am thinking about it.', calls: [] },
    { text: 'Open by design.', calls: [acquittal] },
  ])
  const s = await closeScan(t, {
    personas: [{ handle: 'member_a', roleLabel: 'Member', authKind: 'cookie', secret: SECRET }],
  })
  board(s, 1, REVOKE, `No role check. Seen with ${SECRET}.`)
  await close(
    s,
    liveBinder(model.profile, () => `const key = '${SECRET}'`),
  )
  const { last, events, timeline } = await served(s)
  const [row] = last.leads
  assert.equal(row?.result.kind, 'no_violation', JSON.stringify(row?.result))
  assert.equal(model.bodies.length, 3)
  assert.equal(row.turns.length, 3)
  const dir = reviewTranscriptDir(s.storage.directory, s.runId)
  const turns = row.turns.map(({ file, branch, index }) => {
    const read = createSessionQuery(dir).turn(parseSessionId(file)!, {
      ...{ branchId: branch, branchTurn: index },
    })
    assert.ok(read.kind === 'read' && read.turns.length === 1)
    return read.turns[0]!
  })
  assert.match(turns[0]!.text.join(''), /^Let me read it\./)
  assert.deepEqual(
    turns.map(turn => turn.toolCalls.map(call => [call.name, call.result.kind])),
    [[['bash', 'returned']], [], [['submit_verdict', 'returned']]],
  )
  const said = events.flatMap(event => {
    const { body } = event.detail as { body?: { kind: string; hostMessages?: string[] } }
    return body?.kind === 'review_turn' ? [body.hostMessages!] : []
  })
  assert.deepEqual(
    said.map(texts => texts.length),
    [0, 1, 1],
    'the wrap-up notice of a short wall, then the one after a text-only reply',
  )
  assert.match(said[2]![0]!, /That reply called no tool/)
  const [shell] = turns[0]!.toolCalls
  assert.ok(shell?.result.kind === 'returned')
  assert.match(shell.result.text, /const key = /)

  const sessions = join(s.storage.directory, 'agent-sessions')
  assert.deepEqual(
    readdirSync(sessions).filter(name => name.endsWith('.sqlite')),
    [],
    'nothing lands where the loop’s turns are counted',
  )
  const files = readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .map(name => join(dir, name))
    .filter(path => statSync(path).isFile())
  assert.ok(files.length > 0)
  for (const path of files) assert.equal(readFileSync(path).includes(SECRET), false, path)
  assert.equal(JSON.stringify([events, timeline]).includes(SECRET), false)
})

test('a spent budget reads as a budget failure, not as an answer', async t => {
  const model = await modelServer(t, [{ text: '', calls: [acquittal] }])
  const s = await closeScan(t)
  s.seal(stripped())
  const session = s.open()
  const binder: Tier2AttorneyBinder = input => {
    s.storage.updateRun(s.runId, { spentUsd: s.storage.run(s.runId).budgetUsd })
    return liveBinder(model.profile)(input)
  }
  await close(s, binder, { session })
  const { last } = await served(s)
  assert.equal(last.leads[0]?.result.kind, 'failed_budget', JSON.stringify(last.leads[0]?.result))
  assert.equal(last.reviewers?.budget.remainingUsd, 0)
  assert.equal(last.review.kind, 'failed')
  assert.deepEqual([model.bodies.length, last.leads[0]!.turns.length], [0, 0])
  assert.equal(existsSync(reviewTranscriptDir(s.storage.directory, s.runId)), false)

  // Spent in the middle of a conversation: the turn driver only refuses the next turn.
  const mid = await closeScan(t)
  mid.seal(stripped())
  const reading = await modelServer(t, [{ text: 'Reading.', calls: [SHELL] }])
  const spend = () => {
    mid.storage.updateRun(mid.runId, { spentUsd: mid.storage.run(mid.runId).budgetUsd })
    return 'the source'
  }
  await close(mid, liveBinder(reading.profile, spend))
  const cut = (await served(mid)).last.leads[0]
  assert.equal(cut?.result.kind, 'failed_budget', JSON.stringify(cut?.result))
  assert.deepEqual(
    [reading.bodies.length, cut.turns.length],
    [1, 2],
    'the refused turn is recorded',
  )
})

const recorderOf = (s: Scan) =>
  new PostLoopStepAttempt(s.storage, s.runId, liveHostRuntime, text => redact(text)).review(
    reviewFailureOf,
  )

async function pinnedRepoOf(s: Scan): Promise<PinnedRepo> {
  const { repoDir, intakeSnapshotParent } = s.open()
  const pin = await pinRepoIntake(repoDir!, intakeSnapshotParent, livePhase2Signal())
  assert.ok(pin.kind === 'pinned')
  return pin.repo
}

test('every message to a reviewer is byte-identical with recording on and off', async t => {
  const model = await modelServer(t, [
    { text: 'Reading.', calls: [SHELL] },
    { text: 'Still thinking.', calls: [] },
    { text: '', calls: [{ name: 'submit_verdict', arguments: {} }] },
  ])
  const s = await closeScan(t)
  s.seal(stripped())
  const repo = await pinnedRepoOf(s)
  const recorder = recorderOf(s)
  const converse = async (timeline: typeof UNRECORDED_REVIEW) => {
    const from = model.bodies.length
    const reviewer = bindPinnedRepoReviewer({
      session: {
        ...{ run: s.storage.run(s.runId), assignment: { id: 'w1' } as never },
        ...{ secrets: [], turnSource: 'llm' },
        graph: {
          ...{ storage: s.storage, signal: brandPhase1AbortSignal(new AbortController().signal) },
          ...{ backend: backendOf(() => 'one line'), profiles: [model.profile] },
          runtime: liveHostRuntime,
        },
      },
      ...{ config: { kind: 'run_pool' }, repo, leadCount: 1, signal: livePhase2Signal() },
      ...{ deadlineMs: Date.now() + 600_000, maxWallMs: 600_000, reviewerId: 'tier2-attorney' },
      ...{ sandboxCloseFailedEvent: 'policy.tier2_judged.sandbox_close_failed', timeline },
    })
    assert.ok(reviewer.kind === 'bound')
    const brief = {
      ...{ leadId: 'lead-1', system: 'Review the source.', caseFile: 'One case.' },
      verdictTool: {
        ...{ name: 'submit_verdict', description: 'Submit.' },
        parameters: { type: 'object', properties: {} },
      },
    }
    const end = await reviewer.review(
      brief,
      {
        submit: () => ({ kind: 'accepted', end: 'verdict' }),
        unfinished: () => 'unfinished',
      },
      new AbortController().signal,
    )
    await reviewer.close()
    assert.equal(end, 'verdict')
    return model.bodies.slice(from)
  }
  const plain = await converse(UNRECORDED_REVIEW)
  const recorded = await converse(recorder)
  assert.equal(plain.length, 3)
  assert.deepEqual(recorded, plain)

  // The briefs of a whole pass, on one seeded draw, and what the pass settled.
  const evidence = evidenceOf(s, s.runId)
  await close(
    s,
    scripted(async () => ACQUITS),
  ) // stores the lead
  const briefsWith = async (timeline: typeof UNRECORDED_REVIEW) => {
    const briefs: unknown[] = []
    const summary = await runTier2JudgedPass({
      ...{ timeline, repo, leads: s.leads(), source: NO_SOURCE_FACTS, effects: WIRE_ONLY },
      snapshotOf: (lead, witness) => evidence.snapshotOf(lead, witness, new Map()),
      ...{ authority: NO_RUN_AUTHORITY, observedDenialsOf: () => [], record: () => undefined },
      ...{ onAbstain: () => undefined, liveness: LEXICAL_SPAN_LIVENESS, secrets: [], lanes: 1 },
      attorney: {
        spanClaims: SCRIPTED_SPAN_CLAIMS,
        argue: async brief => {
          briefs.push(structuredClone(brief))
          return CONVICTS
        },
      },
      ...{ random: { kind: 'seeded', seed: 7 }, signal: new AbortController().signal },
    })
    return { briefs, summary }
  }
  const off = await briefsWith(UNRECORDED_REVIEW)
  assert.equal(off.briefs.length, 1)
  assert.deepEqual(await briefsWith(recorder), off)
})
