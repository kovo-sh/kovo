/**
 * Rung-1 (<3s, no network): the live Tier 2 Judged wiring at run close, end to end against the REAL `Store`.
 *
 * A sealed premise-gap capsule settles one open `verification_leads` row; `startPostLoopReview` projects its blind
 * case file, hands it to the attorney port, resolves the citation at the pinned intake commit and persists ONLY a
 * `judged` verdict. The SARIF export emits it under `tierSection: 'policy_corroborated'` (`kind: 'review'`,
 * `level: 'none'`); the CLI exit stays `0` (an incomplete run stays `1`); the Tier 1 Proven count is unchanged. The live
 * binder never binds without an LLM turn source, a sandbox backend, or a resolvable attorney profile.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { bothRoles, offerOf } from './helpers/review-offer.ts'
import { determineExitCodeFromSarif } from '../scripts/lib/cli-exit-code.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { buildTier2AttorneyConfig } from '../src/server/core/config/schema.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  bindLiveAttorney,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import { reviewWallAfter, runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import {
  checkSubmitVerdictCall,
  type AttorneyInvocation,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  pinRepoIntake,
  type SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { saveKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { evidenceOf } from './helpers/lead-witness.ts'

/** The fixture's committed repo pinned in its own object store (a `repo_git` pin owns nothing to release). */
const pinnedRepoOf = async (session: JudgedPassSession) => {
  const pin = await pinRepoIntake(
    session.repoDir!,
    session.intakeSnapshotParent,
    livePhase2Signal(),
  )
  assert.ok(pin.kind === 'pinned' && pin.repo.store === 'repo_git', JSON.stringify(pin))
  return pin.repo
}

const KEYS_JS = [
  'export function rotateKeys(req, res) {',
  '  // owners only',
  "  if (req.user.role !== 'owner') return res.status(403).end()",
  '  return res.json(rotate(req.params.org))',
  '}',
  '',
].join('\n')

async function fixture(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-judged-live-'))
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
    assignment: { id: 'w-judged' } as JudgedPassSession['assignment'],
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

const stub = (citations: readonly SpanCitation[], cases: string[] = []): Tier2AttorneyBinder => {
  const port: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async brief => {
      cases.push(brief.caseFile)
      return {
        kind: 'submitted',
        args: {
          violationCase: 'Rotation may be admin-only.',
          steelmanDefense: 'Members may rotate.',
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          restrictionBasis: 'same_entity_read_restricted',
          requirementBasis: 'executable_production_code',
          label: 'EXPLICIT_RESTRICTION_VIOLATED',
          citations: citations.flatMap(bothRoles),
        },
      }
    },
  }
  return () => ({
    kind: 'bound',
    model: 'scripted',
    port,
    close: async () => undefined,
    spendUsd: () => 0,
  })
}

const sarif = (storage: Store, runId: string) => {
  const { log } = exportReportSarif(storage, runId)
  const results = log.runs[0]!.results
  return {
    log,
    confirmedCount: log.runs[0]!.properties.confirmedCount as number,
    failRows: results.filter(r => r.kind === 'fail').length,
    judged: results.filter(r => r.properties.kovo.tierSection === 'policy_corroborated'),
  }
}

test('Tier 2 Judged persists a git-pinned verdict and exports it under policy_corroborated (exit 0)', async t => {
  const { storage, runId, session, events } = await fixture(t)
  const before = sarif(storage, runId)
  assert.equal(before.judged.length, 0)
  const cases: string[] = []
  await runJudgedPass(session, stub([{ path: 'src/keys.js', startLine: 3, endLine: 3 }], cases))
  assert.equal(cases.length, 1)
  assert.ok(
    !cases[0]!.includes(strippedSnapshotRow().reasonCode!),
    'the reject code never reaches the attorney',
  )
  const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
  assert.deepEqual(settled.detail.outcomes, { judged: 1 })
  assert.equal(settled.detail.ciExitPolicy, 0)
  assert.equal(settled.detail.intakeHeadSha, (await pinnedRepoOf(session)).intakeHeadSha)

  // The conviction's argued case and branch facts round-trip through the store, keyed to the persisted row.
  const [stored] = storage.listPolicyCorroboratedAssessmentsForRun(runId)
  const judgedFacts = storage
    .eventsAfter(runId, 0)
    .filter(e => e.kind === 'policy.tier2_judged.lead_judged')
  assert.equal(judgedFacts.length, 1)
  assert.deepEqual(
    {
      leadId: judgedFacts[0]!.detail['leadId'],
      violationCase: judgedFacts[0]!.detail['violationCase'],
      executedBranchPolicy: judgedFacts[0]!.detail['executedBranchPolicy'],
      restrictionBasis: judgedFacts[0]!.detail['restrictionBasis'],
      requirementBasis: judgedFacts[0]!.detail['requirementBasis'],
      packetSha256: judgedFacts[0]!.detail['packetSha256'],
    },
    {
      leadId: stored!.leadId,
      violationCase: 'Rotation may be admin-only.',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      packetSha256: stored!.packetSha256,
    },
  )

  const after = sarif(storage, runId)
  assert.equal(after.judged.length, 1)
  const row = after.judged[0]!
  assert.equal(row.kind, 'review')
  assert.equal(row.level, 'none')
  assert.equal(row.properties.kovo.ciExitPolicy, 0)
  assert.equal(row.properties.kovo.runtimeConfirmed, false)
  assert.equal(after.confirmedCount - before.confirmedCount, 0)
  assert.equal(after.failRows - before.failRows, 0)
  assert.equal(determineExitCodeFromSarif(after.log, 'low', 'complete'), 0)
  assert.equal(determineExitCodeFromSarif(after.log, 'low', 'failed'), 1)

  // A replayed close is idempotent per (run, lead); a comment-line citation abstains and persists nothing new.
  storage.setVerificationLeadDisposition(runId, stored!.leadId, 'reverify_requested')
  await runJudgedPass(session, stub([{ path: 'src/keys.js', startLine: 3, endLine: 3 }]))
  await runJudgedPass(session, stub([{ path: 'src/keys.js', startLine: 2, endLine: 2 }]))
  assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 1)
  assert.deepEqual(events.at(-1)!.detail.outcomes, { 'abstain.no_restriction_span': 1 })
})

test('the pass seals a .git-less intake lazily, deletes the store when it settles, and an aborted seal skips', async t => {
  const { session, events } = await fixture(t)
  // The scanned tree carries no `.git`: only the pass seals it (an `intake_snapshot` store under the pins dir).
  rmSync(join(session.repoDir!, '.git'), { recursive: true, force: true })
  assert.equal(
    existsSync(session.intakeSnapshotParent),
    false,
    'nothing is sealed before the pass runs',
  )
  const stores: string[] = []
  await runJudgedPass(session, input => {
    stores.push(input.repo.store)
    assert.ok(existsSync(input.repo.gitDir), 'the sealed store is live while the attorney binds')
    return stub([{ path: 'src/keys.js', startLine: 3, endLine: 3 }])(input)
  })
  assert.deepEqual(stores, ['intake_snapshot'])
  const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
  assert.equal(settled.detail.intakeStore, 'intake_snapshot')
  assert.deepEqual(
    readdirSync(session.intakeSnapshotParent),
    [],
    'the pass deletes its sealed store',
  )

  // A run signal already aborted kills the seal: the pass is skipped fail-closed and no partial store survives.
  const aborted = new AbortController()
  aborted.abort(new Error('run stopped'))
  const stopped = {
    ...session,
    graph: { ...session.graph, signal: brandPhase1AbortSignal(aborted.signal) },
  }
  await runJudgedPass(stopped, () => assert.fail('an aborted seal never binds'))
  const skipped = events.filter(e => e.kind === 'policy.tier2_judged.skipped').map(e => e.detail)
  assert.deepEqual(skipped, [{ reason: 'repo_unpinned', sealAborted: true, detail: 'run stopped' }])
  assert.deepEqual(readdirSync(session.intakeSnapshotParent), [])
})

test('the pass wall never cuts the shared seal; a plain git failure is a repo_unpinned skip', async t => {
  const { session, events } = await fixture(t)
  // A review wall that ends after 1 ms: the intake is still sealed (under the run's own signal), and only the pass itself runs out.
  const pinned: string[] = []
  const graph = { ...session.graph, runtime: reviewWallAfter(1) }
  await runJudgedPass({ ...session, graph }, input => {
    pinned.push(input.repo.intakeHeadSha)
    return stub([])(input)
  })
  assert.equal(pinned.length, 1)
  // A corrupt index fails the seal's own `git add` with the run live.
  writeFileSync(join(session.repoDir!, '.git/index'), 'not a git index')
  await runJudgedPass(session, () => assert.fail('an unpinned intake never binds'))
  const [failed, ...rest] = events
    .filter(e => e.kind === 'policy.tier2_judged.skipped')
    .map(e => e.detail)
  assert.deepEqual(rest, [])
  assert.equal(failed!.reason, 'repo_unpinned')
  assert.equal(failed!.sealAborted, false)
  assert.match(String(failed!.detail), /^git failed \(exit \d+\): .*index/)
})

test('an abstained lead emits policy.tier2_judged.lead_abstained with its full detail and writes 0 findings', async t => {
  const { storage, runId, session, events } = await fixture(t)
  const findingsBefore = storage.queryFindings(runId).length
  const citations = bothRoles({ path: 'src/keys.js', startLine: 3, endLine: 3 })
  const port: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async () => ({
      kind: 'submitted',
      args: {
        violationCase: 'Rotation may be admin-only.',
        steelmanDefense: 'Rotation may be open to members.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'INSUFFICIENT_EVIDENCE',
        citations,
      },
    }),
  }
  await runJudgedPass(session, () => ({
    kind: 'bound',
    model: 'scripted',
    port,
    close: async () => undefined,
    spendUsd: () => 0,
  }))
  const abstained = events.filter(e => e.kind === 'policy.tier2_judged.lead_abstained')
  assert.equal(abstained.length, 1)
  const d = abstained[0]!.detail
  assert.equal(d.reason, 'label_insufficient_evidence')
  assert.equal(d.detail, 'INSUFFICIENT_EVIDENCE')
  assert.equal(d.label, 'INSUFFICIENT_EVIDENCE')
  assert.equal(d.steelmanDefense, 'Rotation may be open to members.')
  assert.deepEqual(d.citations, citations)
  assert.match(String(d.packetSha256), /^[0-9a-f]{64}$/)
  assert.equal(d.ciExitPolicy, 0)
  assert.equal(typeof d.leadId, 'string')
  const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
  assert.deepEqual(settled.detail.outcomes, { 'abstain.label_insufficient_evidence': 1 })
  assert.equal('abstentions' in settled.detail, false, 'the pass end event carries counts only')
  assert.equal(storage.queryFindings(runId).length, findingsBefore)
  assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
})

/**
 * An attorney port that replays the live loop's `submit_verdict` handling over scripted raw tool arguments: a rejected
 * call's tool result is handed back (recorded in `toolResults`) and the next scripted call is the resubmission; a
 * script that runs out settles with the last rejected invocation, exactly like the live conversation ending.
 */
const scriptedLoop = (script: readonly string[], toolResults: string[]): Tier2AttorneyBinder => {
  const port: AttorneyPort = {
    spanClaims: SCRIPTED_SPAN_CLAIMS,
    argue: async brief => {
      let rejected: AttorneyInvocation | null = null
      for (const raw of script) {
        const checked = checkSubmitVerdictCall(brief, raw)
        if (checked.kind === 'accepted') return checked.invocation
        toolResults.push(checked.toolResult)
        rejected = checked.invocation
      }
      return rejected ?? { kind: 'no_verdict', detail: 'ended_without_submit_verdict' }
    },
  }
  return () => ({
    kind: 'bound',
    model: 'scripted',
    port,
    close: async () => undefined,
    spendUsd: () => 0,
  })
}

const CITE = { path: 'src/keys.js', startLine: 3, endLine: 3 }

test('submit_verdict: alphabetical key order judges; an invalid call is a tool error the attorney resubmits after', async t => {
  // Provider serializers may emit keys alphabetically (citations, label, steelmanDefense): never a malformed reply.
  const alphabetical = JSON.stringify({
    citations: bothRoles(CITE),
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    restrictionBasis: 'same_entity_read_restricted',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    violationCase: 'Rotation may be admin-only.',
    steelmanDefense: 'Members may rotate.',
  })
  {
    const { session, events } = await fixture(t)
    const toolResults: string[] = []
    await runJudgedPass(session, scriptedLoop([alphabetical], toolResults))
    assert.deepEqual(toolResults, [])
    const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
    assert.deepEqual(settled.detail.outcomes, { judged: 1 })
  }
  // Unoffered label, then a malformed citation, then the corrected verdict: judged on the third call.
  {
    const { storage, runId, session, events } = await fixture(t)
    const toolResults: string[] = []
    const script = [
      JSON.stringify({
        violationCase: 'v',
        steelmanDefense: 'x',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'VIOLATED',
        citations: bothRoles(CITE),
      }),
      JSON.stringify({
        violationCase: 'Rotation may be admin-only.',
        steelmanDefense: 'x',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        citations: [{ file: 'src/keys.js', line: 3 }],
      }),
      alphabetical,
    ]
    await runJudgedPass(session, scriptedLoop(script, toolResults))
    assert.equal(toolResults.length, 2)
    assert.match(toolResults[0]!, /^submit_verdict rejected \(label_not_offered: VIOLATED\)/)
    for (const label of ['INTENTIONALLY_OPEN_OR_UNSPECIFIED', 'EXPLICIT_RESTRICTION_VIOLATED'])
      assert.ok(toolResults[0]!.includes(label), label)
    assert.match(toolResults[1]!, /citation_malformed: citations\[0\]/)
    assert.match(toolResults[1]!, /"startLine"/)
    const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
    assert.deepEqual(settled.detail.outcomes, { judged: 1 })
    assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 1)
  }
  // Never a valid verdict (blank steelman, then unparsable JSON, then an unexpected key): abstain, nothing persisted.
  {
    const { storage, runId, session, events } = await fixture(t)
    const toolResults: string[] = []
    const script = [
      JSON.stringify({
        violationCase: 'Rotation may be admin-only.',
        steelmanDefense: '  ',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        citations: bothRoles(CITE),
      }),
      '{"steelmanDefense": ',
      JSON.stringify({
        violationCase: 'Rotation may be admin-only.',
        steelmanDefense: 'x',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        citations: bothRoles(CITE),
        severity: 'high',
      }),
    ]
    await runJudgedPass(session, scriptedLoop(script, toolResults))
    assert.equal(toolResults.length, 3)
    assert.match(toolResults[0]!, /steelman_not_string: blank/)
    assert.match(toolResults[1]!, /^submit_verdict arguments: /)
    assert.match(toolResults[2]!, /unexpected_key: severity/)
    const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
    assert.deepEqual(settled.detail.outcomes, { 'abstain.malformed_reply': 1 })
    assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
  }
  // A conviction that holds a checked platform-global authority contradicts itself: rejected, never judged.
  {
    const { storage, runId, session, events } = await fixture(t)
    const toolResults: string[] = []
    const script = [
      JSON.stringify({
        violationCase: 'Rotation may be admin-only.',
        steelmanDefense: 'The platform admin flag is checked on this branch.',
        platformGlobalAuthority: 'checked_and_held',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        label: 'EXPLICIT_RESTRICTION_VIOLATED',
        citations: bothRoles(CITE),
      }),
    ]
    await runJudgedPass(session, scriptedLoop(script, toolResults))
    assert.equal(toolResults.length, 1)
    assert.match(
      toolResults[0]!,
      /^submit_verdict rejected \(restriction_contradicts_platform_global_authority: /,
    )
    const settled = events.find(e => e.kind === 'policy.tier2_judged.settled')!
    assert.deepEqual(settled.detail.outcomes, { 'abstain.attorney_failed': 1 })
    assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
  }
})

test('decodeSubmitVerdict: key order is never read; steelman, label allowlist and citation shape still fail closed', () => {
  const offered = [
    'INSUFFICIENT_EVIDENCE',
    'EXPLICIT_RESTRICTION_VIOLATED',
    'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  ] as const
  const ok = decodeSubmitVerdict(
    {
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'INSUFFICIENT_EVIDENCE',
      citations: bothRoles(CITE),
      violationCase: 'v',
      steelmanDefense: 'Open by design.',
    },
    offerOf(offered),
  )
  assert.equal(ok.kind, 'parsed')
  const reasonOf = (raw: unknown): string => {
    const r = decodeSubmitVerdict(raw, offerOf(offered))
    return r.kind === 'malformed' ? r.reason : 'parsed'
  }
  assert.equal(
    reasonOf({ violationCase: 'v', label: 'INSUFFICIENT_EVIDENCE', citations: bothRoles(CITE) }),
    'steelman_not_string',
  )
  assert.equal(
    reasonOf({
      violationCase: 'v',
      steelmanDefense: '',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'INSUFFICIENT_EVIDENCE',
      citations: bothRoles(CITE),
    }),
    'steelman_not_string',
  )
  assert.equal(
    reasonOf({
      violationCase: 'v',
      steelmanDefense: 'x',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'NOPE',
      citations: bothRoles(CITE),
    }),
    'label_not_offered',
  )
  assert.equal(
    reasonOf({
      violationCase: 'v',
      steelmanDefense: 'x',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'INSUFFICIENT_EVIDENCE',
      citations: [{ path: 'a' }],
    }),
    'citation_malformed',
  )
})

test('a missing repo skips synchronously, an unpinnable one after its lazy seal; the live binder never binds without LLM, sandbox, or profile', async t => {
  const { session, events } = await fixture(t)
  assert.equal(runJudgedPass({ ...session, repoDir: null }, stub([])), null)
  // An unpinnable intake is only discovered by the lazy seal: the pass settles with the skip, no attorney bound.
  const missing = { ...session, repoDir: join(session.intakeSnapshotParent, 'missing') }
  await runJudgedPass(missing, () => assert.fail('an unpinned intake never binds'))
  const bindInput = {
    timeline: UNRECORDED_REVIEW,
    session,
    repo: await pinnedRepoOf(session),
    leadCount: 1,
    signal: livePhase2Signal(),
    deadlineMs: 0,
    expireWallIfDue: () => undefined,
    maxWallMs: 1,
  }
  const reasonOf = (s: JudgedPassSession, config: ReturnType<typeof buildTier2AttorneyConfig>) => {
    const b = bindLiveAttorney({ ...bindInput, session: s, config })
    return b.kind === 'unavailable' ? b.reason : 'bound'
  }
  assert.equal(reasonOf(session, { kind: 'off' }), 'attorney_off')
  assert.equal(reasonOf({ ...session, turnSource: 'null' }, { kind: 'run_pool' }), 'llm_disabled')
  assert.equal(reasonOf(session, { kind: 'run_pool' }), 'no_sandbox_backend')
  const withBackend = { ...session, graph: { ...session.graph, backend: {} as never } }
  assert.equal(
    reasonOf(withBackend, { kind: 'profile', profileId: 'absent' }),
    'attorney_profile_unavailable',
  )
  const [unmounted, unpinned, ...rest] = events
    .filter(e => e.kind === 'policy.tier2_judged.skipped')
    .map(e => e.detail)
  assert.deepEqual(rest, [])
  assert.deepEqual(unmounted, { reason: 'no_mounted_repo' })
  assert.equal(unpinned!.reason, 'repo_unpinned')
  assert.equal(unpinned!.sealAborted, false, 'a filesystem pin failure is not an abort')
  assert.match(String(unpinned!.detail), /ENOENT/)
})

test('a stale pinned attorney profile skips fail-closed with self-diagnosing detail', async t => {
  const { session, events } = await fixture(t)
  const withBackend = { ...session, graph: { ...session.graph, backend: {} as never } }
  const stale = bindLiveAttorney({
    timeline: UNRECORDED_REVIEW,
    session: withBackend,
    config: { kind: 'profile', profileId: 'stale-uuid' },
    repo: await pinnedRepoOf(session),
    leadCount: 1,
    signal: livePhase2Signal(),
    deadlineMs: 0,
    expireWallIfDue: () => undefined,
    maxWallMs: 1,
  })
  assert.deepEqual(stale, {
    kind: 'unavailable',
    reason: 'attorney_profile_unavailable',
    requestedProfileId: 'stale-uuid',
    availableProfiles: 0,
  })
  // The pass never falls back to another profile: it records the skip (with the diagnosis) and never starts.
  await runJudgedPass(session, () => stale)
  assert.equal(events.filter(e => e.kind === 'policy.tier2_judged.started').length, 0)
  const skipped = events.filter(e => e.kind === 'policy.tier2_judged.skipped')
  assert.deepEqual(
    skipped.map(e => e.detail),
    [
      {
        reason: 'attorney_profile_unavailable',
        requestedProfileId: 'stale-uuid',
        availableProfiles: 0,
      },
    ],
  )
  assert.equal(
    events.some(e => e.kind === 'policy.tier2_judged.started'),
    false,
  )
})

test('attorney config: unset is the run pool, `off` skips, anything else pins a profile of any family', () => {
  assert.deepEqual(buildTier2AttorneyConfig({}), { kind: 'run_pool' })
  assert.deepEqual(buildTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: '  ' }), {
    kind: 'run_pool',
  })
  assert.deepEqual(buildTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: 'off' }), {
    kind: 'off',
  })
  assert.deepEqual(buildTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: 'flash-v4' }), {
    kind: 'profile',
    profileId: 'flash-v4',
  })
})
