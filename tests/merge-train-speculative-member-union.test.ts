/**
 * PARITY-PIN-SCOPE b: a speculative batch gate runs the union of each member's own selection (a `residual` request),
 * so a parity-pin member's kernel-metadata route (the always-on parity set) never rides along for a scripts-only
 * member of the same batch. A FULL member, an unplannable member, an empty union or the head gate (k = 0) keeps
 * today's whole-diff selection (DEFAULT_SHARD_REQUEST); a one-member stacked gate uses its own selection. `memberSelector` diffs each member from merge-base(onSha, member) in a real repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import {
  DEFAULT_SHARD_REQUEST,
  requestSelection,
  requestUnder,
  type ShardRequest,
} from '../scripts/lib/merge-batch-shard-request.mts'
import type { CriticalScope } from '../scripts/lib/merge-train-critical-scope.mts'
import type { TipPlans } from '../scripts/lib/merge-tip-plan.mts'
import type { ShardedGateRequest } from '../scripts/lib/remote-sharded-gate.mts'
import { dataFileRoute } from '../scripts/lib/test-impact.ts'
import {
  memberSelector,
  memberUnionRequest,
  type MemberSelection,
  type SelectMember,
} from '../scripts/lib/merge-train-speculative-member-union.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type GateRequest,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'

const PIN = 'agents/r305-close-pin'
const SCRIPTS = 'agents/train-scripts'
const pinRoute = dataFileRoute('tests/parity/corpus/synthetic-member-union-pin.json')
/** The pin route's always-on parity set (empty when the path is not a kernel-metadata route: the first test fails). */
const pinTests: readonly string[] = pinRoute?.mode === 'kernel-metadata' ? pinRoute.tests : []
const SCRIPTS_TESTS = [
  'tests/merge-train-plans-append.test.ts',
  'tests/merge-train-raw-git-widen.test.ts',
]

test('the pin path is a kernel-metadata route (the always-on parity set this lane scopes away)', () => {
  assert.equal(pinRoute?.mode, 'kernel-metadata')
  assert.ok(pinTests.length > 0)
  for (const f of SCRIPTS_TESTS) assert.ok(!pinTests.includes(f), f)
})

/**
 * One head pass (`agents/head`, always lands) then ONE speculative batch claimed as [pin, scripts]; `select` answers
 * each member's own selection. Returns the speculative gate's requests and the log. `critical`: the pin ticket is
 * critical, and claimable as an `emergency` (the critical lane takes it) or as `any` other one (a critical wave).
 */
async function runPipeline(
  t: TestContext,
  select: SelectMember,
  critical: CriticalScope | null = null,
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-spec-member-union-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const logs: string[] = []
  const claim = (branch: string): QueueClaim => ({
    branch,
    sha: branch.length.toString(16).repeat(40),
  })
  const pin: QueueClaim = critical ? { ...claim(PIN), priority: 'critical' } : claim(PIN)
  const waiting = critical === 'emergency' ? [pin] : [pin, claim(SCRIPTS)]
  const batches: QueueClaim[][] = [[claim('agents/head')], waiting]
  const specGates: GateRequest[] = []
  const asked: string[] = []
  let main = 'm0'
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      const gate = (deps.wrapGate as (g: Gate) => Gate)(async () => ({ ok: true }))
      const base = main
      const tipSha = `tip-${branches.join('+')}`
      const r = gate({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      // The head holds until its speculative batch gated (a pass that landed first would leave it unclaimed).
      while (branches[0] === 'agents/head' && !specGates.length) await delay(1)
      assert.equal((await r).ok, true)
      main = tipSha
      return {
        base: 'main',
        baseSha: base,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 0,
        results: branches.map(branch => ({ branch, status: 'merged' })),
        merged: branches,
        failed: [],
      } satisfies BatchSummary
    },
    gate: async req => {
      specGates.push(req)
      return { ok: true }
    },
    selectMember: at => {
      asked.push(`${at.member.name}@${at.onSha}->${at.gateTip}`)
      return select(at)
    },
    buildTip: (_repo, onSha, branches) => ({
      tip: `${onSha}+${branches.map(b => b.name).join('+')}`,
      included: branches,
    }),
    revParse: () => main,
    treeOf: (_repo, sha) => `tree:${sha}`,
    queue: {
      dequeueReadyBatch: () => batches.shift() ?? [],
      claimableTickets: () => batches.flat(),
      fitsNextBatch: () => batches.length <= 1,
      criticalClaimable: (_file, scope) =>
        batches.length > 0 && (critical === 'emergency' || critical === scope),
      batchPassRate: () => ({ p: 1, samples: 10 }),
      releaseClaims: claims => void batches.unshift([...claims]),
      applyBatchResults: claims => ({
        landed: claims.map(c => c.branch),
        requeued: [],
        failed: [],
        stale: [],
      }),
    },
    redLockPath: join(stateDir, 'main-red.lock'),
    codeFreshness: { check: () => ({ stale: false }) },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: ms => delay(ms),
    log: line => void logs.push(line),
  }
  await runSpeculativeBatches({ repo: stateDir, base: 'main' }, {}, {}, io)
  return { specGates, logs, asked }
}

const byMember =
  (answers: Record<string, MemberSelection>): SelectMember =>
  async at =>
    answers[at.member.name] ?? { kind: 'unavailable', reason: `no answer for ${at.member.name}` }

test('spec-2 behind a pin member gates the union of the pin and scripts members own selections', async t => {
  const r = await runPipeline(
    t,
    byMember({
      [PIN]: { kind: 'selected', files: pinTests, absent: 0 },
      [SCRIPTS]: { kind: 'selected', files: SCRIPTS_TESTS, absent: 0 },
    }),
  )
  assert.equal(r.specGates.length, 1, r.logs.join('\n'))
  const [spec] = r.specGates
  assert.deepEqual(spec!.branches, [PIN, SCRIPTS])
  const want: ShardRequest = {
    kind: 'residual',
    files: [...new Set([...pinTests, ...SCRIPTS_TESTS])].sort(),
  }
  assert.deepEqual(spec!.shardRequest, want)
  // Each member is planned against the gate's own base (the head candidate) and tip.
  const tip = `tip-agents/head+${PIN}+${SCRIPTS}`
  assert.deepEqual(r.asked, [
    `${PIN}@tip-agents/head->${tip}`,
    `${SCRIPTS}@tip-agents/head->${tip}`,
  ])
  const line = r.logs.find(l => l.startsWith('SPECULATIVE_MEMBER_UNION gate=2 '))
  assert.ok(line, r.logs.join('\n'))
  assert.match(
    line,
    new RegExp(` members=${PIN}:${pinTests.length},${SCRIPTS}:${SCRIPTS_TESTS.length} `),
  )
  assert.match(line, new RegExp(` union=${want.files.length} request=residual$`))
})

test('a FULL member falls back to the whole-diff selection (logged with the reason)', async t => {
  const r = await runPipeline(
    t,
    byMember({
      [PIN]: {
        kind: 'full',
        reason: 'touches code/config path: scripts/worker-gate.sh (hard-protected)',
      },
      [SCRIPTS]: { kind: 'selected', files: SCRIPTS_TESTS, absent: 0 },
    }),
  )
  assert.equal(r.specGates.length, 1, r.logs.join('\n'))
  assert.deepEqual(r.specGates[0]!.shardRequest, DEFAULT_SHARD_REQUEST)
  const line = r.logs.find(l => l.startsWith('SPECULATIVE_MEMBER_UNION gate=2 '))
  assert.ok(line, r.logs.join('\n'))
  assert.match(
    line,
    new RegExp(` members=${PIN}:FULL,${SCRIPTS}:2 request=default reason=member_full:${PIN} `),
  )
})

test("a critical ticket's stacked gate and its member plans never ask in the lane that yields", async t => {
  const run = async (critical: CriticalScope | null) => {
    const planned: string[] = []
    const select: SelectMember = async at => {
      planned.push(at.priorityLane)
      return { kind: 'selected', files: SCRIPTS_TESTS, absent: 0 }
    }
    const { specGates, logs } = await runPipeline(t, select, critical)
    return { gates: specGates.map(g => g.priorityLane), planned, log: logs.join('\n') }
  }
  const emergency = await run('emergency')
  assert.match(emergency.log, /CRITICAL_LANE stacked on=tip-agents\/head /)
  assert.deepEqual(emergency.gates, ['speculative_critical'], emergency.log)
  const wave = await run('any')
  assert.match(wave.log, /SPECULATIVE_CRITICAL_WAVE gate=2 /)
  assert.deepEqual(wave.gates, ['speculative_critical'], wave.log)
  assert.deepEqual(wave.planned, ['speculative_critical', 'speculative_critical'])
  const normal = await run(null)
  assert.deepEqual(normal.gates, ['speculative'], normal.log)
  assert.deepEqual(normal.planned, ['speculative', 'speculative'])
})

/** A batch the train never drops. */
const KEPT = new AbortController().signal

test('an unplannable or throwing member falls back to the whole-diff selection', async () => {
  const at = {
    k: 3,
    onSha: 'on',
    gateTip: 'tip',
    members: [
      { name: PIN, sha: 'a' },
      { name: SCRIPTS, sha: 'b' },
    ],
    priorityLane: 'speculative' as const,
    dropped: KEPT,
  }
  for (const select of [
    byMember({ [PIN]: { kind: 'selected', files: SCRIPTS_TESTS, absent: 0 } }),
    async () => Promise.reject(new Error('plan worktree vanished')),
  ] satisfies SelectMember[]) {
    const logs: string[] = []
    assert.deepEqual(
      await memberUnionRequest(at, select, l => void logs.push(l)),
      DEFAULT_SHARD_REQUEST,
    )
    assert.equal(logs.length, 1)
    assert.match(logs[0]!, /request=default reason=member_unavailable:/)
  }
})

test('a one-member stacked gate (k = 1) uses its own selection; the head gate (k = 0) keeps the default', async () => {
  const logs: string[] = []
  const asked: number[] = []
  const own: SelectMember = async at => {
    asked.push(1)
    return at.member.name === SCRIPTS
      ? { kind: 'selected', files: SCRIPTS_TESTS, absent: 0 }
      : { kind: 'unavailable', reason: 'unexpected member' }
  }
  const one = {
    k: 1,
    onSha: 'on',
    gateTip: 'tip',
    members: [{ name: SCRIPTS, sha: 'b' }],
    priorityLane: 'speculative' as const,
    dropped: KEPT,
  }
  assert.deepEqual(await memberUnionRequest(one, own, l => void logs.push(l)), {
    kind: 'residual',
    files: [...SCRIPTS_TESTS].sort(),
  } satisfies ShardRequest)
  assert.deepEqual(
    await memberUnionRequest({ ...one, k: 0 }, own, l => void logs.push(l)),
    DEFAULT_SHARD_REQUEST,
  )
  assert.equal(asked.length, 1, 'the head gate never plans its members')
  assert.equal(logs.length, 2)
  assert.match(
    logs[0]!,
    new RegExp(
      `^SPECULATIVE_MEMBER_UNION gate=1 .* members=${SCRIPTS}:2 union=2 request=residual$`,
    ),
  )
  assert.match(
    logs[1]!,
    /^SPECULATIVE_MEMBER_UNION gate=0 .* members=1 request=default reason=head_gate$/,
  )
  for (const l of logs) assert.doesNotMatch(l, /single_member/)
})

test('an empty union keeps the whole-diff selection (one member or two)', async () => {
  const logs: string[] = []
  const none: SelectMember = async () => ({ kind: 'selected', files: [], absent: 0 })
  const one = {
    k: 2,
    onSha: 'on',
    gateTip: 'tip',
    members: [{ name: SCRIPTS, sha: 'b' }],
    priorityLane: 'speculative' as const,
    dropped: KEPT,
  }
  assert.deepEqual(
    await memberUnionRequest(one, none, l => void logs.push(l)),
    DEFAULT_SHARD_REQUEST,
  )
  const two = { ...one, members: [...one.members, { name: PIN, sha: 'a' }] }
  assert.deepEqual(
    await memberUnionRequest(two, none, l => void logs.push(l)),
    DEFAULT_SHARD_REQUEST,
  )
  assert.match(
    logs[0]!,
    new RegExp(` members=${SCRIPTS}:0 union=0 request=default reason=empty_union$`),
  )
  assert.match(logs[1]!, /union=0 request=default reason=empty_union$/)
})

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

test('memberSelector plans each member from merge-base(onSha, member) and drops tests absent from the gate tip', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-member-selector-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.email', 'qa@example.invalid')
  git(repo, 'config', 'user.name', 'qa')
  mkdirSync(join(repo, 'tests'))
  writeFileSync(join(repo, 'tests/kept.test.ts'), '')
  writeFileSync(join(repo, 'tests/gone.test.ts'), '')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'base')
  const fork = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'checkout', '-qb', 'member')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts/x.mts'), '')
  git(repo, 'add', '.')
  git(repo, 'commit', '-qm', 'member')
  const member = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'checkout', '-q', 'main')
  git(repo, 'rm', '-q', 'tests/gone.test.ts')
  git(repo, 'commit', '-qm', 'main deletes a test')
  const onSha = git(repo, 'rev-parse', 'HEAD')

  const seen: ShardedGateRequest[] = []
  let lane: 'graph' | 'full' = 'graph'
  const plans: TipPlans = {
    open: () => ({ close: async () => {} }),
    selection: async req => {
      seen.push(req)
      const files = ['tests/gone.test.ts', 'tests/kept.test.ts']
      return { kind: 'selected', lane, reason: 'stub plan', files, total: 2 }
    },
  }
  const select = memberSelector(plans, repo, 'main')
  const at = {
    onSha,
    gateTip: onSha,
    member: { name: 'agents/member', sha: member },
    priorityLane: 'speculative_critical' as const,
    dropped: KEPT,
  }
  assert.deepEqual(await select(at), { kind: 'selected', files: ['tests/kept.test.ts'], absent: 1 })
  assert.equal(seen[0]!.baseSha, fork)
  assert.equal(seen[0]!.tipSha, member)
  assert.equal(seen[0]!.baseRef, 'main')
  assert.deepEqual(seen[0]!.shardRequest, DEFAULT_SHARD_REQUEST)
  assert.equal(seen[0]!.priorityLane, at.priorityLane, 'its pool pick asks in the lane of its gate')
  assert.equal(seen[0]!.dropped, KEPT, 'a dropped batch cancels its member plans')
  lane = 'full'
  assert.deepEqual(await select(at), { kind: 'full', reason: 'stub plan' })
  const bad = await select({ ...at, member: { name: 'agents/ghost', sha: '0'.repeat(40) } })
  assert.equal(bad.kind, 'unavailable')
  assert.match(bad.kind === 'unavailable' ? bad.reason : '', /^merge_base_/)
})

test('a member test the tip selection does not name still runs on the shards, where the build is', () => {
  const tip = {
    kind: 'selected',
    lane: 'graph',
    ...{ reason: 'r', total: 9 },
    files: ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'],
    buildConsumers: ['tests/b.test.ts', 'tests/c.test.ts'],
  } as const
  const files = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/only-the-member.test.ts']
  const got = requestSelection(tip, { kind: 'residual', files })
  assert.equal(got.kind, 'selected')
  if (got.kind !== 'selected') return
  assert.equal(got.lane, 'residual')
  assert.deepEqual([...got.files].sort(), files)
  assert.deepEqual([...(got.buildConsumers ?? [])].sort(), files.slice(1))
  const twice = requestSelection(tip, { kind: 'residual', files: [...files, files[0]!] })
  assert.equal(twice.kind, 'fallback')
})

test('the operator switch turns every request into the full one, so a plan on another machine gets it too', () => {
  const requests: readonly ShardRequest[] = [
    DEFAULT_SHARD_REQUEST,
    { kind: 'residual', files: SCRIPTS_TESTS },
    { kind: 'select_base', selectBaseRef: 'a'.repeat(40) },
  ]
  for (const asked of requests) {
    assert.deepEqual(requestUnder({ KOVO_GATE_FULL: '1' }, asked), { kind: 'full' })
    assert.equal(requestUnder({ KOVO_GATE_FULL: '0' }, asked), asked)
  }
})
