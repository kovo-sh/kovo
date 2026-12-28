/**
 * Rung-1 (<5s, no network): the live attorney conversation's ONE structured `span_unverified` resubmission, end to end
 * through `startPostLoopReview` against the REAL `Store`, the pinned intake commit and the unchanged host gate.
 *
 * - TP recovery: a violation verdict citing one valid span plus one span past EOF gets the exact `path:start-end`
 *   and the committed file's line count back, drops the bad span on its single resubmission, and settles `judged`.
 * - Clean-twin fail-closed: a fabricated span that still fails on the resubmission settles `abstain.no_restriction_span`
 *   (0 FP, nothing persisted), and the resubmission ends the conversation (never a second span retry).
 * - Uncited conviction: `citations: []` is answered with the missing roles; citing both then judges, a model that never
 *   cites settles `abstain.no_citation`. An uncited acquittal is asked once for its line, then settles
 *   `abstain.acquittal_uncited`; a cited one ends the conversation at once.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { bothRoles } from './helpers/review-offer.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { type Tier2AttorneyBinder } from '../src/server/orchestration/run-session-judged.ts'
import { runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  pinRepoIntake,
  type SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { evidenceOf } from './helpers/lead-witness.ts'

const KEYS_JS = [
  'export function rotateKeys(req, res) {',
  "  if (req.user.role !== 'owner') return res.status(403).end()",
  '  return res.json(rotate(req.params.org))',
  '}',
  '',
].join('\n')

async function fixture(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-judged-span-retry-'))
  const repo = join(dir, 'repo')
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(join(repo, 'src/keys.js'), KEYS_JS)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const storage = new Store(join(dir, 'store'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  assert.ok(
    saveKernelInputSnapshot(storage, JSON.parse(strippedSnapshotRow().snapshotJson), {
      runId: run.id,
    }).saved,
  )
  settleRunSessionLeads(
    { storage, trace: createSeamTrace() },
    { id: run.id },
    evidenceOf({ storage, trace: createSeamTrace() }, run.id),
  )
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const recording = new Proxy(storage, {
    get(target, prop) {
      if (prop === 'event')
        return (id: string, kind: string, message: string, detail?: Record<string, unknown>) => {
          events.push({ kind, detail: detail ?? {} })
          return target.event(id, kind, message, detail)
        }
      const value: unknown = Reflect.get(target, prop, target)
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
  const session: JudgedPassSession = {
    run: storage.run(run.id),
    assignment: { id: 'w-span-retry' } as JudgedPassSession['assignment'],
    repoDir: repo,
    intakeSnapshotParent: join(dir, 'intake-pins'),
    secrets: [],
    turnSource: 'llm',
    routes: [],
    personas: new Map(),
    maxDurationMs: 60_000,
    graph: {
      runtime: liveHostRuntime,
      trace: createSeamTrace(),
      storage: recording,
      signal: brandPhase1AbortSignal(new AbortController().signal),
      backend: null,
      profiles: [],
    },
  }
  return { storage, runId: run.id, session, events }
}

const verdict = (citations: readonly SpanCitation[], label = 'EXPLICIT_RESTRICTION_VIOLATED') =>
  JSON.stringify({
    violationCase: 'Rotation is owner-only.',
    steelmanDefense: 'Members may be allowed to rotate.',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label,
    citations: citations.flatMap(bothRoles),
  })

/**
 * The live loop's `submit_verdict` handling over scripted calls (each rejection's tool result is recorded, the next
 * scripted call is the resubmission); `consumed` counts the calls the conversation actually made.
 */
const scripted = (
  script: readonly string[],
  log: { toolResults: string[]; consumed: number },
): Tier2AttorneyBinder => {
  return input => {
    const port: AttorneyPort = {
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => {
        const submissions = createVerdictSubmissions(brief, {
          repo: input.repo,
          liveness: LEXICAL_SPAN_LIVENESS,
        })
        for (const raw of script) {
          log.consumed += 1
          const checked = submissions.submit(1, raw)
          if (checked.kind !== 'rejected') return checked.invocation
          log.toolResults.push(checked.toolResult)
        }
        return submissions.unfinished()
      },
    }
    return {
      kind: 'bound',
      model: 'scripted',
      port,
      close: async () => undefined,
      spendUsd: () => 0,
    }
  }
}

const GUARD = { path: 'src/keys.js', startLine: 2, endLine: 2 }
const PAST_EOF = { path: 'src/keys.js', startLine: 40, endLine: 42 }

const outcomesOf = (events: Array<{ kind: string; detail: Record<string, unknown> }>) =>
  events.find(e => e.kind === 'policy.tier2_judged.settled')!.detail.outcomes

test('TP recovery: one out-of-EOF span gets the file line count and the corrected resubmission judges', async t => {
  const { storage, runId, session, events } = await fixture(t)
  const log = { toolResults: [] as string[], consumed: 0 }
  await runJudgedPass(session, scripted([verdict([GUARD, PAST_EOF]), verdict([GUARD])], log))
  assert.equal(log.consumed, 2)
  assert.equal(log.toolResults.length, 1)
  const [feedback] = log.toolResults
  assert.match(feedback!, /^submit_verdict rejected \(span_unverified\): 2 of 4 cited spans/)
  assert.ok(
    feedback!.includes(
      'src/keys.js:40-42: line_range (src/keys.js has 4 lines at the intake commit)',
    ),
    feedback,
  )
  assert.ok(!feedback!.includes('src/keys.js:2-2'), 'a verified span is never named')
  assert.deepEqual(outcomesOf(events), { judged: 1 })
  const [persisted] = storage.listPolicyCorroboratedAssessmentsForRun(runId)
  assert.ok(persisted)
})

test('clean-twin: a fabricated span that still fails on the one resubmission abstains (0 FP, one retry)', async t => {
  const { storage, runId, session, events } = await fixture(t)
  const log = { toolResults: [] as string[], consumed: 0 }
  const fabricated = { path: 'src/admin-guard.js', startLine: 1, endLine: 3 }
  const script = [
    verdict([fabricated]),
    verdict([{ path: 'src/keys.js', startLine: 9, endLine: 9 }]),
    verdict([GUARD]), // never reached: the resubmission ended the conversation
  ]
  await runJudgedPass(session, scripted(script, log))
  assert.equal(log.consumed, 2)
  assert.equal(log.toolResults.length, 1)
  assert.ok(
    log.toolResults[0]!.includes('src/admin-guard.js:1-3: not_a_committed_file'),
    log.toolResults[0],
  )
  assert.deepEqual(outcomesOf(events), { 'abstain.no_restriction_span': 1 })
  const abstained = events.find(e => e.kind === 'policy.tier2_judged.lead_abstained')!
  assert.match(JSON.stringify(abstained.detail), /src\/keys\.js:9-9: line_range/)
  assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
})

test('no span retry when the host gate abstains for another reason, nor when the conversation ends early', async t => {
  {
    const { session, events } = await fixture(t)
    const log = { toolResults: [] as string[], consumed: 0 }
    const script = [verdict([PAST_EOF], 'INSUFFICIENT_EVIDENCE'), verdict([GUARD])]
    await runJudgedPass(session, scripted(script, log))
    assert.deepEqual([log.consumed, log.toolResults.length], [1, 0])
    assert.deepEqual(outcomesOf(events), { 'abstain.label_insufficient_evidence': 1 })
  }
  {
    // The model stops after the span feedback: the conversation settles with the rejected verdict (fail closed).
    const { storage, runId, session, events } = await fixture(t)
    const log = { toolResults: [] as string[], consumed: 0 }
    await runJudgedPass(session, scripted([verdict([GUARD, PAST_EOF])], log))
    assert.equal(log.toolResults.length, 1)
    assert.deepEqual(outcomesOf(events), { 'abstain.span_unverified': 1 })
    assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
  }
})

test('an uncited conviction is asked for both roles: cited it judges, never cited it abstains (0 FP)', async t => {
  const run = async (script: readonly string[]) => {
    const { storage, runId, session, events } = await fixture(t)
    const log = { toolResults: [] as string[], consumed: 0 }
    await runJudgedPass(session, scripted(script, log))
    const persisted = storage.listPolicyCorroboratedAssessmentsForRun(runId).length
    return { log, outcomes: outcomesOf(events), persisted }
  }
  const cited = await run([verdict([]), verdict([GUARD])])
  assert.equal(cited.log.toolResults.length, 1)
  assert.match(
    cited.log.toolResults[0]!,
    /^submit_verdict rejected \(missing_citation_role: unguarded_path\)/,
  )
  assert.deepEqual([cited.outcomes, cited.persisted], [{ judged: 1 }, 1])

  // Asking again never spends the one span retry, and dropping every citation after it is no way out either.
  const both = await run([verdict([]), verdict([PAST_EOF]), verdict([]), verdict([GUARD])])
  assert.deepEqual([both.log.consumed, both.outcomes], [4, { judged: 1 }])

  const never = await run([verdict([]), verdict([])])
  assert.deepEqual([never.outcomes, never.persisted], [{ 'abstain.no_citation': 1 }, 0])

  // An acquittal owes a cited line too: cited it acquits at once, never cited it settles nothing.
  const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
  const acquitted = await run([verdict([GUARD], OPEN), verdict([GUARD])])
  assert.deepEqual([acquitted.log.consumed, acquitted.log.toolResults.length], [1, 0])
  assert.deepEqual(acquitted.outcomes, { 'abstain.label_intentionally_open': 1 })

  const uncited = await run([verdict([], OPEN), verdict([], OPEN), verdict([GUARD])])
  assert.deepEqual([uncited.log.consumed, uncited.log.toolResults.length], [2, 1])
  assert.match(uncited.log.toolResults[0]!, /^submit_verdict held \(acquittal_uncited\)/)
  assert.deepEqual([uncited.outcomes, uncited.persisted], [{ 'abstain.acquittal_uncited': 1 }, 0])
})
