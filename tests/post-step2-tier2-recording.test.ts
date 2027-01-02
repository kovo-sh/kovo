/**
 * Run timeline, post-loop review, steps 2 to 4 (<10s, no Docker, no real LLM): the real `closeRunSession` over the real
 * `Store`, git intake and review pass records how it disconnected, what it prepared and how each review ended. The
 * reviewer cases run the real live binder (turn driver, provider transport, transcript writer) against a loopback
 * `/v1/responses` server: only the model and the container exec boundary are stand-ins.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { PostLoopStepAttempt } from '../src/server/observability/post-loop-timeline.ts'
import { bindPinnedRepoReviewer } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { reviewFailureOf, withRefusalCause } from '../src/server/orchestration/review-failure.ts'
import { reviewTranscriptDir } from '../src/server/orchestration/reviewer-conversation.ts'
import type { Tier2AttorneyBinder } from '../src/server/orchestration/run-session-judged.ts'
import { redact } from '../src/server/redact.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import { createSessionQuery } from '../src/server/session-query/index.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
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
import {
  backendOf,
  board,
  cite,
  close,
  CONVICTS,
  liveBinder,
  modelServer,
  scripted,
  served,
  SHELL,
  verdict,
  type Scan,
  type Session,
} from './helpers/post-loop-close.ts'
import { placeRun } from './helpers/place-run.ts'

const SECRET = 'plantedcookievalue51c2d8e0'
const states = (steps: readonly { readonly state: { readonly kind: string } }[]) =>
  steps.map(({ state }) => state.kind)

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

test('the closed forks are recorded between the pin and the plan, however long either took', async t => {
  const orderWhen = async (forks: 'end_at_once' | 'end_after_the_pin') => {
    const s = await closeScan(t)
    s.seal(stripped())
    const pinned = Promise.withResolvers<void>()
    const stop = s.storage.onRunEvent(s.runId, ({ message }) => {
      if (message.endsWith('source pinned')) setImmediate(pinned.resolve)
    })
    const session: Session = Object.create(s.open(), {
      releaseForks: {
        value: () => (forks === 'end_at_once' ? Promise.resolve() : pinned.promise),
      },
    })
    await close(
      s,
      scripted(async () => ACQUITS),
      { session },
    )
    stop()
    const { events } = await served(s)
    const bodies = events.map(e => e.detail['body'] as { kind: string; step?: string } | undefined)
    return bodies
      .map(body => body?.step ?? body?.kind)
      .filter(name => ['source_pinned', 'release_forks', 'leads_planned'].includes(name ?? ''))
  }
  const order = ['source_pinned', 'release_forks', 'leads_planned']
  assert.deepEqual(await orderWhen('end_at_once'), order)
  assert.deepEqual(await orderWhen('end_after_the_pin'), order)
})

test('a review skipped as a whole says why, and nothing after it reads as run', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  const session: Session = Object.create(s.open(), { repoDir: { value: '/gone/checkout' } })
  await close(s, () => assert.fail('no reviewer is bound'), { session })
  const { last } = await served(s)
  assert.equal(last.skipped?.reason, 'repo_unpinned')
  assert.match(String(last.skipped?.facts['detail']), /ENOENT/)
  assert.deepEqual(last.review, { kind: 'not_run', why: 'repo_unpinned' })
  const [pinned, ...after] = states(last.prepare)
  assert.equal(pinned, 'failed')
  assert.ok(after.length > 0)
  assert.deepEqual(new Set(after), new Set(['not_reached']))
})

/** A conviction whose handler line does not exist: the host drops it. */
const UNCITED = verdict({
  ...(CONVICTS as { args: object }).args,
  citations: [cite(40), cite(2)],
})

test('each settled review keeps its own result, its time and what was prepared for it', async t => {
  const resultOf = async (argue: Argue) => {
    const s = await closeScan(t)
    s.seal(stripped())
    await close(s, scripted(argue))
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
  assert.equal(live.row.advisoryFlaw, 'source_and_live_traffic')
  assert.equal(live.row.factCheck, null, 'a conviction asks no second model')
  assert.ok(live.row.startedAt! > 0 && live.row.durationMs! >= 0)
  assert.deepEqual(live.last.review, { kind: 'succeeded' })
  assert.deepEqual(states(live.last.prepare), [
    ...['succeeded', 'succeeded', 'not_reached', 'succeeded', 'succeeded'],
  ])
  const { reviewers } = live.last
  const run = live.s.storage.run(live.s.runId)
  assert.deepEqual(
    [reviewers?.model, reviewers?.lanes, reviewers?.budget.limitUsd, reviewers?.budget.spentUsd],
    ['scripted', 1, run.budgetUsd, run.spentUsd], // one lane per case, whatever the run's worker width
  )
  const bodies = live.events.map(event => (event.detail as { body?: Record<string, unknown> }).body)
  const written = bodies.find(body => body?.['kind'] === 'case_files_written')
  const [file] = written!['cases'] as { caseFile: string; packetSha256: string }[]
  assert.equal(file?.caseFile, shown, 'the whole case file, not its fingerprint')
  const [judged] = live.s.storage.listPolicyCorroboratedAssessmentsForRun(live.s.runId)
  assert.ok(judged)
  assert.equal(file?.packetSha256, live.row.packetSha256)

  /** The verdict keys the real close wrote, read back from the run's timeline. */
  const statedIn = (events: typeof live.events) =>
    events
      .map(event => (event.detail as { body?: Record<string, unknown> }).body)
      .filter(body => body?.['kind'] === 'verdict_given')
      .map(body => {
        const {
          reasoning: _,
          citations: __,
          ...stated
        } = body!['verdict'] as Record<string, unknown>
        return stated
      })
  assert.deepEqual(statedIn(live.events), [{ verdict: 'violation', violationConfidence: 'high' }])
  const acquitted = await resultOf(async () => ACQUITS)
  assert.equal(acquitted.row.result.kind, 'no_violation')
  assert.deepEqual(statedIn(acquitted.events), [{ verdict: 'intentionally_open' }])
  const likely = await resultOf(async () =>
    verdict({ ...statedAs('medium'), citations: [cite(1), cite(2)] }),
  )
  assert.equal(likely.row.result.kind, 'not_enough_evidence')
  assert.deepEqual(statedIn(likely.events), [
    { verdict: 'violation', violationConfidence: 'medium' },
  ])
  const unsure = await resultOf(async () => verdict({ ...statedAs('low') }))
  assert.equal(unsure.row.result.kind, 'not_enough_evidence')
  assert.deepEqual(statedIn(unsure.events), [{ verdict: 'inconclusive' }])
  const dropped = await resultOf(async () => UNCITED)
  assert.deepEqual(dropped.row.result, {
    ...{
      kind: 'verdict_dropped',
      reason: 'span_unverified',
      detail: 'src/keys.js:40-40: line_range',
    },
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

test('the argued lead keeps its result across closes; board posts stay on the board and get no review row', async t => {
  const s = await closeScan(t)
  s.seal(stripped())
  board(s, 1, REVOKE, 'No role check.')
  board(s, 2, REVOKE, 'Any member can revoke.')
  board(s, 3, null, 'Something looks off.')
  const argued: string[] = []
  const argue: Argue = async brief => {
    argued.push(brief.leadId)
    s.pause()
    return ACQUITS
  }
  await close(s, scripted(argue))
  const { last } = await served(s)
  const posts = s.storage.listBoardLeads(s.runId).map(post => post.id)
  const results = new Map(last.leads.map(row => [row.leadId, row.result]))
  const [first] = argued
  assert.equal(argued.length, 1)
  assert.equal(posts.length, 3, 'every post stays stored')
  assert.deepEqual([...results.keys()], [first!])
  assert.equal(results.get(first!)?.kind, 'no_violation')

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
      s.pause()
      stop.abort(new Error('the operator paused the run'))
      return new Promise(() => {})
    }),
    { session },
  )
  assert.deepEqual((await served(s)).last.leads[0]?.result, { kind: 'interrupted' })

  const superseded = s.open()
  placeRun(s.storage, s.runId, { status: 'paused' })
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
  const sealed = stripped()
  s.seal({
    ...sealed,
    facts: sealed.facts.map(f =>
      f.exchangeId === sealed.claims.probe
        ? { ...f, requestHeaders: { ...f.requestHeaders, cookie: `sid=${SECRET}` } }
        : f,
    ),
  })
  await close(
    s,
    liveBinder(model.profile, () => `const key = '${SECRET}'`),
    { wallMs: 60_000 },
  )
  const { last, events, timeline } = await served(s)
  const [row] = last.leads
  assert.equal(row?.result.kind, 'no_violation', JSON.stringify(row?.result))
  assert.equal(model.bodies.length, 3)
  assert.equal(row.turns.length, 3)
  const dir = reviewTranscriptDir(s.storage.directory, s.runId)
  const turns = row.turns.map(({ file, branch, index }) => {
    const found = createSessionQuery(dir).turns(parseSessionId(file)!, [
      { branchId: branch, branchTurn: index },
    ])
    assert.ok(found.ok)
    const [read] = found.value
    assert.ok(read?.kind === 'read' && read.turns.length === 1)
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
      expireWallIfDue: () => undefined,
      ...{ sandboxCloseFailedEvent: 'policy.tier2_judged.sandbox_close_failed', timeline },
    })
    assert.ok(reviewer.kind === 'bound')
    const brief = {
      ...{ leadId: 'lead-1', system: 'Review the source.', caseFile: 'One case.' },
      priorBodies: [],
      ...NOTHING_OMITTED,
      verdictTool: {
        ...{ name: 'submit_verdict', description: 'Submit.' },
        parameters: { type: 'object', properties: {} },
      },
    }
    const end = await reviewer.review(
      brief,
      {
        submit: () => ({ kind: 'accepted', end: 'verdict' }),
        turnEnded: () => undefined,
        exchangeRead: () => undefined,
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
      snapshotOf: (_lead, witness) => evidence.snapshotOf(witness),
      settledChoices: new Map(),
      ...{ authority: NO_RUN_AUTHORITY, observedDenialsOf: () => [], record: () => undefined },
      ...{ onAbstain: () => undefined, liveness: LEXICAL_SPAN_LIVENESS, secrets: [], lanes: 1 },
      onProviderStrain: () => () => undefined,
      attorney: {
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
