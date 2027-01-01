/**
 * Rung-1 (<5s, no network, no LLM, no container): Tier 2 BL Slice 2 — the uncaged pre-teardown Defense-Attorney.
 *   1. ordering: the Judged pass runs AFTER the review leads settle and BEFORE clones / refreshers / run status are torn
 *      down; a pass fault is recorded as `policy.tier2_judged.failed` and the close still completes (exit 0);
 *   2. the case file is blind by construction (no reject code, persona handle, tenant ref, slot name or host exchange
 *      id) and its `timeline:` block is the shared `kovo-run --prove` renderer's, byte for byte;
 *   3. citations resolve ONLY at the pinned intake commit (`git show <intakeHeadSha>:<path>`): dirty-tree edits and a
 *      `HEAD` moved mid-call never verify; comment / Markdown lines are rejected; code, YAML and annotations verify;
 *   4. a Judged verdict is persisted only to `policy_corroborated_assessments` with `ciExitPolicy === 0`.
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import { brandPhase1AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { bothRoles } from './helpers/review-offer.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { renderProveTimelineLines } from '../src/server/core/text/prove-timeline-text.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { type Tier2AttorneyBinder } from '../src/server/orchestration/run-session-judged.ts'
import { runJudgedPass, type JudgedPassSession } from './helpers/judged-pass.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { resolveTier2JudgedWallMs } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
  type SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import { placeRun } from './helpers/place-run.ts'

const ROTATE_TEMPLATE = '/api/orgs/{id}/api-keys/rotate'
const KEYS_JS = [
  'export function rotateKeys(req, res) {',
  '  // only owners may rotate keys',
  "  if (req.user.role !== 'owner') return res.status(403).end()",
  '  return res.json(rotate(req.params.org))',
  '}',
  '',
].join('\n')

function gitRepo(t: TestContext, files: Record<string, string>): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-tier2-attorney-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(repo, path, '..'), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  commit(repo, 'fixture')
  return repo
}

function commit(repo: string, message: string): void {
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  if (message === 'fixture') git('init', '-q')
  git('add', '.')
  git('commit', '-qm', message)
}

const pinned = async (repo: string): Promise<PinnedRepo> => {
  const pin = await pinRepoIntake(repo, tmpdir(), livePhase2Signal())
  assert.equal(pin.kind, 'pinned')
  return (pin as Extract<typeof pin, { kind: 'pinned' }>).repo
}

const verdictOf = (repo: PinnedRepo, cite: SpanCitation): string => {
  const [check] = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, [cite])
  return check!.kind === 'verified' ? 'verified' : check!.reason
}

/** A stub attorney that submits a violation citing `citations` (the live port runs an LLM in a sandbox). */
const stubPort = (citations: readonly SpanCitation[], seen: string[] = []): AttorneyPort => ({
  spanClaims: SCRIPTED_SPAN_CLAIMS,
  argue: async brief => {
    seen.push(brief.caseFile)
    return {
      kind: 'submitted',
      args: {
        violationCase: 'Key rotation may be admin-only.',
        steelmanDefense: 'Members may be intended to rotate keys.',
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
})

const boundBinder =
  (port: AttorneyPort): Tier2AttorneyBinder =>
  () => ({
    kind: 'bound',
    model: 'scripted',
    port,
    close: async () => undefined,
    spendUsd: () => 0,
  })

async function storeWithLead(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier2-store-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const snapshot = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  assert.ok(saveKernelInputSnapshot(storage, snapshot, { runId: run.id }).saved)
  settleRunSessionLeads(
    { storage, trace: createSeamTrace() },
    { id: run.id },
    evidenceOf({ storage, trace: createSeamTrace() }, run.id),
  )
  assert.equal(storage.listVerificationLeadsForRun(run.id, { disposition: 'open' }).length, 1)
  return { storage, runId: run.id }
}

/** `storage` with some methods overridden (every other member bound to the real store). */
function overlay(storage: Store, overrides: Partial<Record<keyof Store, unknown>>): Store {
  return new Proxy(storage, {
    get(target, prop) {
      if (Object.hasOwn(overrides, prop)) return overrides[prop as keyof Store]
      const value: unknown = Reflect.get(target, prop, target)
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
}

const countFindings = (storage: Store, runId: string): number =>
  Number(
    (
      storage.client.prepare('SELECT COUNT(*) AS n FROM findings WHERE run_id = ?').get(runId) as {
        n: number
      }
    ).n,
  )

function judgedSession(
  storage: Store,
  runId: string,
  repo: string | null,
  events: string[] = [],
): JudgedPassSession {
  return {
    run: storage.run(runId),
    assignment: { id: 'w-tier2' } as JudgedPassSession['assignment'],
    repoDir: repo,
    intakeSnapshotParent: tmpdir(),
    secrets: [],
    turnSource: 'llm',
    routes: [],
    personas: new Map(),
    maxDurationMs: 60_000,
    graph: {
      runtime: liveHostRuntime,
      trace: createSeamTrace(),
      storage: overlay(storage, {
        event: (id: string, kind: string, message: string, detail?: Record<string, unknown>) => {
          events.push(kind)
          return storage.event(id, kind, message, detail)
        },
      }),
      signal: brandPhase1AbortSignal(new AbortController().signal),
      backend: null,
      profiles: [],
    },
  }
}

describe('1. close ordering', () => {
  test('live targets are released before the pass, the run is settled after it', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tier2-order-'))
    const storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: ['https://order.example.test'],
      tier: 2,
      budgetRequests: 10,
    })
    placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
    t.after(() => {
      disposeRunScope(runId)
      storage.close()
      rmSync(dir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    const personaAuth = new PersonaAuthManager()
    const stops: string[] = []
    const stop = personaAuth.stopRunRefreshers.bind(personaAuth)
    personaAuth.stopRunRefreshers = (...args) => {
      stops.push(args[0])
      return stop(...args)
    }
    const graph = composeRun(
      {
        storage,
        broker: {
          runtime: liveHostRuntime,
          bindRunEgressSeal: () => undefined,
          bindRunHostExchanges: () => undefined,
          executeHttp: async () => Promise.reject(new Error('no network')),
        } as never,
        personaAuth,
        canaryBroker: new CanaryBroker({ storage }),
        profiles: [],
        signal: new AbortController().signal,
        maxDurationMs: 60_000,
        permitted: () => true,
      },
      storage.run(runId),
    )
    const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
    let clonesDisposed = false
    const seenDuringPass: Array<[boolean, number, string]> = []
    const pending = closeRunSession(
      session,
      {
        workerStatus: 'complete',
        workerOutcome: 'done',
        turnsUsed: 0,
        partialReport: false,
        runStatus: 'complete',
        threatModel: null,
        sweep: null,
      },
      () => {
        clonesDisposed = true
      },
      null,
      () =>
        new Promise<void>(resolve =>
          setImmediate(() => {
            seenDuringPass.push([clonesDisposed, stops.length, storage.run(runId).status])
            resolve()
          }),
        ),
    )
    assert.ok(pending !== null, 'a running pass defers the settlement of the run')
    assert.equal(clonesDisposed, true)
    await pending
    assert.deepEqual(seenDuringPass, [[true, 1, 'running']])
    assert.deepEqual(stops, [runId])
    assert.equal(storage.run(runId).status, 'complete')
  })

  test('a pass fault is policy.tier2_judged.failed; the promise still resolves (CI exit unaffected)', async t => {
    const { storage, runId } = await storeWithLead(t)
    const repo = gitRepo(t, { 'src/keys.js': KEYS_JS })
    const events: string[] = []
    const session = judgedSession(storage, runId, repo, events)
    const faulty: JudgedPassSession = {
      ...session,
      graph: {
        ...session.graph,
        storage: overlay(session.graph.storage, {
          recordPolicyCorroboratedAssessment: () => {
            throw new Error('store fault')
          },
        }),
      },
    }
    const pass = runJudgedPass(
      faulty,
      boundBinder(stubPort([{ path: 'src/keys.js', startLine: 3, endLine: 3 }])),
    )
    assert.ok(pass !== null)
    await pass
    assert.deepEqual(events, ['policy.tier2_judged.started', 'policy.tier2_judged.failed'])
    assert.equal(storage.listPolicyCorroboratedAssessmentsForRun(runId).length, 0)
  })
})

describe('2. blind case file', () => {
  const snapshot = (): KernelInputSnapshotV1 =>
    JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  const docOf = (seed: number) =>
    defenseCaseDocOf({
      lead: { method: 'post', pathTemplate: ROTATE_TEMPLATE },
      snapshot: snapshot(),
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed }),
      observedDenials: [],
    })

  test('hard-strips verifier hints and loaded labels; neutral slots; single-actor counterparty is none', () => {
    const text = projectDefenseCaseFile(docOf(1))
    assert.ok(text.startsWith('CLAIM UNDER REVIEW\n'))
    assert.match(text, /^contract: access_control\/unspecified$/m)
    assert.match(
      text,
      new RegExp(`^operation: POST ${ROTATE_TEMPLATE.replace(/[{}]/g, '\\$&')}$`, 'm'),
    )
    assert.match(text, /^actor: persona=P\d config_tenant=T1$/m)
    assert.match(text, /^counterparty: none$/m)
    const row = strippedSnapshotRow()
    for (const banned of [
      row.reasonCode!,
      'owner_a',
      'member_a',
      'viewer_a',
      'tenant-a',
      'owner_rotate',
      'prb',
      'privilegedControl',
      'anonControls',
      'victim',
      'attacker',
      'anchor',
      'why:',
      'fix:',
      'docs:',
      'hint',
      'repeatCount',
      'not_applicable',
      'no_round',
      'host_unarmed',
      'kernel_open',
      'severity',
      'kovo-board',
      'wire-index',
      '/kovo-scratch',
      'hypothesis',
    ])
      assert.ok(!text.includes(banned), `case file leaks ${banned}`)
    for (const slot of ['slot=probe', 'slot=before', 'slot=after', 'slot=control'])
      assert.ok(text.includes(slot), slot)
  })

  test('the timeline block is the shared prove renderer; exchange order is host-shuffled, never dropped', () => {
    const a = docOf(1),
      b = docOf(7)
    assert.ok(projectDefenseCaseFile(a).includes(renderProveTimelineLines(a.timeline).join('\n')))
    assert.deepEqual(a.timeline, b.timeline)
    assert.deepEqual(a.exchanges.map(r => r.step).sort(), b.exchanges.map(r => r.step).sort())
    assert.equal(
      projectDefenseCaseFile(docOf(1)),
      projectDefenseCaseFile(a),
      'a seeded draw replays exactly',
    )
  })
})

describe('3. citations resolve only at the pinned intake commit', () => {
  test('dirty-tree edits and a HEAD moved mid-call never verify; prose rejected; code/YAML/annotations verify', async t => {
    const repo = gitRepo(t, {
      'src/keys.js': KEYS_JS,
      'README.md': '# Keys\nOnly owners may rotate keys.\n',
      'config/policy.yaml': 'rotate:\n  allowed_roles: [owner]\n',
      'src/KeysController.java':
        '@PreAuthorize("hasRole(\'OWNER\')")\npublic void rotate() { svc.rotate(); }\n',
    })
    const pin = await pinned(repo)
    assert.equal(verdictOf(pin, { path: 'src/keys.js', startLine: 3, endLine: 4 }), 'verified')
    assert.equal(
      verdictOf(pin, { path: 'config/policy.yaml', startLine: 2, endLine: 2 }),
      'verified',
    )
    assert.equal(
      verdictOf(pin, { path: 'src/KeysController.java', startLine: 1, endLine: 1 }),
      'verified',
    )
    assert.equal(verdictOf(pin, { path: 'src/keys.js', startLine: 2, endLine: 2 }), 'prose_only')
    // A leading `//` comment above a live statement verifies: one executable line suffices.
    assert.equal(verdictOf(pin, { path: 'src/keys.js', startLine: 2, endLine: 3 }), 'verified')
    assert.equal(verdictOf(pin, { path: 'README.md', startLine: 2, endLine: 2 }), 'prose_only')
    assert.equal(verdictOf(pin, { path: 'src/keys.js', startLine: 6, endLine: 6 }), 'prose_only')
    // Dirty tree: the comment becomes code and an untracked file appears; only committed source counts.
    writeFileSync(
      join(repo, 'src/keys.js'),
      KEYS_JS.replace('  // only owners may rotate keys', '  guard(req)'),
    )
    writeFileSync(join(repo, 'src/untracked.js'), 'guard(req)\n')
    assert.equal(verdictOf(pin, { path: 'src/keys.js', startLine: 2, endLine: 2 }), 'prose_only')
    assert.equal(
      verdictOf(pin, { path: 'src/untracked.js', startLine: 1, endLine: 1 }),
      'not_a_committed_file',
    )
    // HEAD moves mid-call: lines committed after intake never verify against the pinned commit.
    writeFileSync(join(repo, 'src/later.js'), 'guard(req)\n')
    writeFileSync(
      join(repo, 'config/policy.yaml'),
      'rotate:\n  allowed_roles: [owner]\n  audit: true\n',
    )
    commit(repo, 'after intake')
    assert.equal(
      verdictOf(pin, { path: 'src/later.js', startLine: 1, endLine: 1 }),
      'not_a_committed_file',
    )
    assert.equal(
      verdictOf(pin, { path: 'config/policy.yaml', startLine: 3, endLine: 3 }),
      'prose_only',
    )
    assert.equal(
      verdictOf(pin, { path: 'config/policy.yaml', startLine: 4, endLine: 4 }),
      'line_range',
    )
    for (const path of ['../etc/passwd', '/etc/passwd', 'src/../src/keys.js', 'src\\keys.js', ''])
      assert.equal(verdictOf(pin, { path, startLine: 1, endLine: 1 }), 'path_escape', path)
  })

  test('multi-line spans verify when any cited line is executable; pure comment/prose/text-block spans fail closed', async t => {
    const repo = gitRepo(t, {
      'src/query.ts': [
        '/*',
        ' * Tenant scoping helpers.',
        ' */',
        '// every read is scoped to the caller tenant',
        '// (see the policy doc)',
        'export function listItems(db, user) {',
        '  // scope by tenant',
        '  const rows = db.select("items") /* tenant filter */',
        '    .where({ tenantId: user.tenantId })',
        '  return rows',
        '}',
        '',
      ].join('\n'),
      'src/Rules.java': [
        'class Rules {',
        '  // owners only:',
        '  // members are denied',
        '  void init() { rule("rotate", Role.OWNER); }',
        '}',
        '',
      ].join('\n'),
      'src/Resource.java': [
        'class Resource {',
        '  @Operation(description = """',
        '      Only owners may rotate keys.',
        '      Members get 403.',
        '      """)',
        '  public void rotate() { guard.requireOwner(); svc.rotate(); }',
        '}',
        '',
      ].join('\n'),
      'README.md': '# Keys\nOnly owners may rotate keys.\n',
    })
    const pin = await pinned(repo)
    assert.equal(verdictOf(pin, { path: 'src/query.ts', startLine: 1, endLine: 5 }), 'prose_only')
    assert.equal(verdictOf(pin, { path: 'src/query.ts', startLine: 6, endLine: 11 }), 'verified')
    assert.equal(verdictOf(pin, { path: 'src/Rules.java', startLine: 2, endLine: 4 }), 'verified')
    assert.equal(
      verdictOf(pin, { path: 'src/Resource.java', startLine: 2, endLine: 6 }),
      'verified',
    )
    assert.equal(
      verdictOf(pin, { path: 'src/Resource.java', startLine: 3, endLine: 4 }),
      'prose_only',
    )
    assert.equal(verdictOf(pin, { path: 'README.md', startLine: 1, endLine: 2 }), 'prose_only')
  })
})

describe('4. Judged persists only advisory corroboration', () => {
  test('a verified violation lands in policy_corroborated_assessments with ciExitPolicy 0, never findings', async t => {
    const { storage, runId } = await storeWithLead(t)
    const repo = gitRepo(t, { 'src/keys.js': KEYS_JS })
    const events: string[] = []
    const cases: string[] = []
    const findingsBefore = countFindings(storage, runId)
    const session = judgedSession(storage, runId, repo, events)
    const startedAtMs = Date.now()
    const pass = runJudgedPass(
      session,
      boundBinder(stubPort([{ path: 'src/keys.js', startLine: 3, endLine: 3 }], cases)),
    )
    await pass
    assert.equal(cases.length, 1)
    assert.deepEqual(events, [
      'policy.tier2_judged.started',
      'policy.tier2_judged.lead_judged',
      'policy.tier2_judged.settled',
    ])
    // The pass records its registered wall up front, so outer pollers extend their stop past it.
    const started = storage
      .eventsAfter(runId, 0)
      .find(e => e.kind === 'policy.tier2_judged.started')!
    const maxWallMs = resolveTier2JudgedWallMs(session.maxDurationMs, 1)
    assert.equal(started.detail['maxWallMs'], maxWallMs)
    const deadlineMs = started.detail['deadlineMs'] as number
    assert.ok(deadlineMs >= startedAtMs + maxWallMs && deadlineMs <= started.createdAt + maxWallMs)
    const [stored] = storage.listPolicyCorroboratedAssessmentsForRun(runId)
    assert.equal(stored!.ciExitPolicy, 0)
    assert.equal(stored!.label, 'EXPLICIT_RESTRICTION_VIOLATED')
    // Graded from the sealed attempt: a signed-in member's write inside its own tenant.
    assert.deepEqual(stored!.grade, {
      effectDataClass: 'metadata',
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N',
      calibratedSeverity: 'medium',
    })
    // One line cited for both roles: each citation is resolved and stored.
    const span = ['src/keys.js', 3, (await pinned(repo)).intakeHeadSha]
    assert.deepEqual(
      stored!.citedSpans.map(s => [s.path, s.startLine, s.commitSha]),
      [span, span],
    )
    assert.equal(countFindings(storage, runId), findingsBefore)
    const skipped: string[] = []
    assert.equal(
      runJudgedPass(judgedSession(storage, runId, null, skipped), boundBinder(stubPort([]))),
      null,
    )
    assert.deepEqual(skipped, ['policy.tier2_judged.skipped'])
  })
})
