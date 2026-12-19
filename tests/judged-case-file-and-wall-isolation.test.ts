/**
 * Rung-1 (<5s, no network, no LLM, no container): Tier 2 Judged case-file trim, per-lead settlement and wall isolation.
 *   1. the case file keeps every claim-referenced fact verbatim and drops `priorRunGrants`-only run-wide siblings;
 *   2. a lead still arguing at the wall (or one whose settlement throws) never erases a sibling's persisted verdict;
 *   3. the wrap-up `[host notice]` fires only inside the pass wall's wrap-up window (a raw fact, never a turn cap);
 *   4. Phase 2 opens a fresh run provider circuit (Phase 1 cooldowns are not inherited) and settles at its wall.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { DEAD_CODE_LIVENESS } from '../src/server/discovery/audit/dead-code-liveness.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import {
  bindLiveAttorney,
  startTier2JudgedPass,
  tier2WrapUpNoticeOf,
  type Tier2JudgedSession,
} from '../src/server/orchestration/run-session-judged.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const KEYS_JS = [
  'export function rotateKeys(req, res) {',
  "  if (req.user.role !== 'owner') return res.status(403).end()",
  '  return res.json(rotate(req.params.org))',
  '}',
  '',
].join('\n')

function pinnedRepo(t: TestContext): { dir: string; repo: PinnedRepo } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tier2-wall-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(join(root, 'src/keys.js'), KEYS_JS)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', root, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const pin = pinRepoIntake(root, join(dir, 'pins'))
  assert.equal(pin.kind, 'pinned')
  return { dir: root, repo: (pin as Extract<typeof pin, { kind: 'pinned' }>).repo }
}

const snapshot = (): KernelInputSnapshotV1 =>
  JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1

const lead = (id: string): StoredVerificationLead =>
  ({
    id,
    method: 'post',
    pathTemplate: '/api/orgs/{id}/api-keys/rotate',
    kisSnapshotId: `kis-${id}`,
  }) as StoredVerificationLead

const violation = {
  kind: 'submitted' as const,
  args: {
    steelmanDefense: 'Members may be intended to rotate keys.',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: [{ path: 'src/keys.js', startLine: 2, endLine: 2 }],
  },
}

test('1. case file drops priorRunGrants-only siblings and keeps every claim-referenced fact verbatim', () => {
  const base = snapshot()
  const probeFact = base.facts.find(f => f.exchangeId === base.claims.probe)!
  const grants: KisFact[] = Array.from({ length: 205 }, (_, i) => ({
    ...probeFact,
    exchangeId: `grant-${i}`,
    seq: 1000 + i,
    method: 'GET',
    path: `/api/run-wide/${i}`,
    responseBody: `{"sibling":${i}}`,
  }))
  // `before` is ALSO a run-wide grant: a claim slot cites it, so it stays.
  const bloated: KernelInputSnapshotV1 = {
    ...base,
    facts: [...base.facts, ...grants],
    claims: {
      ...base.claims,
      priorRunGrants: [...grants.map(g => g.exchangeId), base.claims.before!],
    },
  }
  const docOf = (s: KernelInputSnapshotV1) =>
    defenseCaseDocOf({
      lead: lead('a'),
      snapshot: s,
      secrets: [],
      draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
    })
  const trimmed = docOf(bloated)
  assert.equal(trimmed.timeline.length, base.facts.length)
  assert.deepEqual(
    trimmed,
    docOf(base),
    'claim-referenced facts are byte-identical to the untrimmed claim',
  )
  const text = projectDefenseCaseFile(trimmed)
  assert.ok(!text.includes('/api/run-wide/'))
  assert.ok(!text.includes('sibling'))
  for (const slot of ['slot=probe', 'slot=before', 'slot=after', 'slot=control'])
    assert.ok(text.includes(slot), slot)
})

test('2. a hanging lead and a faulted lead never erase a sibling verdict', async t => {
  const { repo } = pinnedRepo(t)
  const wall = new AbortController()
  const recorded: string[] = []
  const attorney: AttorneyPort = {
    // `hang` ignores its signal entirely: the pass must still settle at the wall.
    argue: brief =>
      brief.leadId === 'hang' ? new Promise(() => undefined) : Promise.resolve(violation),
  }
  const pass = runTier2JudgedPass({
    repo,
    leads: [lead('done'), lead('hang'), lead('fault')],
    snapshotOf: () => snapshot(),
    record: l => {
      if (l.id === 'fault') throw new Error('store fault')
      recorded.push(l.id)
      if (recorded.length === 1) setImmediate(() => wall.abort(new Error('wall')))
    },
    attorney,
    liveness: DEAD_CODE_LIVENESS,
    random: { kind: 'seeded', seed: 1 },
    secrets: [],
    signal: wall.signal,
  })
  const summary = await pass
  assert.deepEqual(recorded, ['done'])
  assert.equal(summary.leads, 3)
  assert.equal(summary.judged, 1)
  assert.equal(summary.wallExhausted, 1)
  assert.equal(summary.faulted, 1)
  assert.deepEqual(summary.outcomes, {
    judged: 1,
    'unsettled.wall_exhausted': 1,
    'faulted.lead_fault': 1,
  })
})

test('3. the wrap-up notice is a raw wall fact inside the wrap-up window only', () => {
  const maxWallMs = 729_000
  const deadlineMs = 1_000_000
  const at = (remainingMs: number) =>
    tier2WrapUpNoticeOf({ nowMs: deadlineMs - remainingMs, deadlineMs, maxWallMs })
  assert.equal(at(maxWallMs), null)
  assert.equal(at(110_000), null, '15% of a 729s wall is ~109s')
  const notice = at(100_000)!
  assert.match(notice, /^\[host notice\] wall=100s\/729s remaining\./)
  assert.match(notice, /submit_verdict now/)
  assert.match(at(-5_000)!, /wall=0s\/729s/)
  // A short wall keeps a one-minute floor.
  assert.equal(tier2WrapUpNoticeOf({ nowMs: 0, deadlineMs: 61_000, maxWallMs: 120_000 }), null)
  assert.ok(tier2WrapUpNoticeOf({ nowMs: 0, deadlineMs: 59_000, maxWallMs: 120_000 }) !== null)
})

test('4. Phase 2 starts on a fresh provider circuit and settles at its wall with sibling verdicts kept', async t => {
  const { dir, repo } = pinnedRepo(t)
  const runId = `tier2-wall-${process.pid}-${Date.now()}`
  t.after(() => disposeRunScope(runId))
  const phase1 = runProviderCircuit(runId)
  for (let strike = 0; strike < 2; strike++)
    phase1.recordFailure('flash', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      stallDurationMs: 600_000,
    })
  assert.equal(phase1.getProviderState('flash'), 'OPEN')

  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const recorded: string[] = []
  const storage = {
    event: (_: string, kind: string, __: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail }),
    listVerificationLeadsForRun: () => [lead('done'), lead('hang')],
    listKernelInputSnapshots: () => [],
    recordPolicyCorroboratedAssessment: (_: string, l: StoredVerificationLead) =>
      void recorded.push(l.id),
  }
  const flash = {
    id: 'flash',
    model: 'deepseek/deepseek-v4.1-flash-1017',
    endpoint: 'https://openrouter.ai/api/v1',
    protocol: 'responses',
    roleAffinity: 'any',
    priority: 0,
    enabled: true,
  } as unknown as ResolvedModelProfile
  const session = {
    run: { id: runId },
    assignment: { id: 'w-tier2' },
    repoDir: dir,
    repoIntake: { kind: 'pinned', repo },
    secrets: [],
    turnSource: 'llm',
    routes: [],
    maxDurationMs: 150,
    graph: { storage, signal: new AbortController().signal, backend: {}, profiles: [flash] },
  } as unknown as Tier2JudgedSession

  // The live binder resets the run circuit before any attorney turn: Phase 1's 729s cooldown is not inherited.
  const live = bindLiveAttorney({
    session,
    config: { kind: 'run_pool' },
    leadCount: 2,
    signal: new AbortController().signal,
    deadlineMs: Date.now() + 1_000,
    maxWallMs: 1_000,
  })
  assert.equal(live.kind, 'bound')
  const phase2 = runProviderCircuit(runId)
  assert.notEqual(phase2, phase1)
  assert.equal(phase2.getProviderState('flash'), 'CLOSED')
  if (live.kind === 'bound') await live.close()

  // A lead that never returns cannot hold the pass past its wall, nor erase the sibling's verdict.
  const attorney: AttorneyPort = {
    argue: brief =>
      brief.leadId === 'hang' ? new Promise(() => undefined) : Promise.resolve(violation),
  }
  const snap = snapshot()
  const withSnapshots = {
    ...session,
    graph: {
      ...session.graph,
      storage: {
        ...storage,
        listKernelInputSnapshots: () => [
          { id: 'kis-done', snapshotJson: JSON.stringify(snap) },
          { id: 'kis-hang', snapshotJson: JSON.stringify(snap) },
        ],
        createKisExchangeReader: () => ({ read: () => null, dispose: () => undefined }),
      },
    },
  } as unknown as Tier2JudgedSession
  const started = Date.now()
  const pending = startTier2JudgedPass(withSnapshots, () => ({
    kind: 'bound',
    port: attorney,
    close: async () => undefined,
    spendUsd: () => 0,
  }))
  assert.ok(pending !== null)
  await pending
  checkPerfBudget({
    file: import.meta.filename,
    name: 'settles-at-wall',
    ms: Date.now() - started,
    budgetMs: 2_000,
  })
  assert.deepEqual(recorded, ['done'])
  const end = events.find(e => e.kind === 'policy.tier2_judged.failed')!
  assert.equal(end.detail.errorName, 'Tier2JudgedWallBudgetExhausted')
  assert.equal(end.detail.judged, 1)
  assert.equal(end.detail.wallExhausted, 1)
})

test('5. a 3,000-byte redacted JSON body reaches the attorney verbatim (no preview clip)', () => {
  const base = snapshot()
  const rows = Array.from({ length: 60 }, (_, i) => ({ id: i, name: `widget-${i}`, color: 'blue' }))
  let body = JSON.stringify({ items: rows })
  body = JSON.stringify({ items: rows, pad: 'x'.repeat(3000 - body.length - 9) })
  assert.equal(Buffer.byteLength(body, 'utf8'), 3000)
  const probe = base.claims.probe
  const s: KernelInputSnapshotV1 = {
    ...base,
    facts: base.facts.map(f => (f.exchangeId === probe ? { ...f, responseBody: body } : f)),
  }
  const doc = defenseCaseDocOf({
    lead: lead('a'),
    snapshot: s,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 3 }),
  })
  const shown = doc.exchanges.filter(r => r.body.kind === 'full' && r.body.text === body)
  assert.equal(shown.length, 1, 'the probe body is carried whole')
  const text = projectDefenseCaseFile(doc)
  assert.ok(text.includes(`body: ${JSON.stringify(body)}`))
  assert.ok(!text.includes('bytes clipped'))
})
