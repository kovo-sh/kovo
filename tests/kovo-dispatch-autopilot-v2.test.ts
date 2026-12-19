/**
 * Coordinator autopilot V2-A, hermetic and $0:
 *   - `softDependsOn` (kovo-dispatch-dag-order.mts): a lease-order-only edge folded into `leaseWait`; the node waits
 *     for ANY terminal upstream state and is never skipped for an upstream failure (`dependsOn` still skips). Real
 *     process: the actual CLI runs a cmd DAG whose upstream exits 1.
 *   - Unclassified merge bounces: the real `runAutoRepair` loop consults `classifyGateFailure`
 *     (kovo-dispatch-gate-repair.mts) -> one bounded Opus round with the rendered brief, then
 *     AUTO_REPAIR_STOP reason=<classifier reason>; hard stops (R3-05) never reach it.
 *   - DAG_LEASE_VIOLATION (preserved) -> one idempotent `lease-rebase-<stream>` coord-backlog row
 *     (kovo-dispatch-lease-rebase.mts) over the real lease gate's evidence, lint-clean for the drainer.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { briefLintSkip } from '../scripts/lib/coord-backlog-drainer-brief.mts'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { nodeReadiness, parseOrderEdges } from '../scripts/lib/kovo-dispatch-dag-order.mts'
import {
  type LeaseRebaseSubject,
  fileLeaseRebase,
  fileLeaseRebaseRows,
  leaseRebaseId,
  planLeaseRebase,
} from '../scripts/lib/kovo-dispatch-lease-rebase.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { normalizeJob } = (await import(lib('kovo-dispatch.mjs'))) as Record<string, Fn>
const dag = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn> & {
  DAG_SKIPPED: string
}
const { landWithLeaseGate } = (await import(lib('lib/kovo-dispatch-dag-lease.mjs'))) as Record<
  string,
  Fn
>
const TIMINGS = 'scripts/fast-test-timings.json'

function tempDir(t: TestContext, tag: string): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), `kovo-autopilot-v2-${tag}-`)))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

describe('softDependsOn: lease-order-only DAG edges', () => {
  it('parseOrderEdges folds softDependsOn into leaseWait and rejects strict+soft overlap', () => {
    assert.deepEqual(
      parseOrderEdges({ dependsOn: ['a', 'a'], leaseWait: ['b'], softDependsOn: ['c', 'b'] }, 'x'),
      { dependsOn: ['a'], leaseWait: ['b', 'c'] },
    )
    assert.deepEqual(parseOrderEdges({}, 'x'), { dependsOn: [], leaseWait: [] })
    assert.throws(
      () => parseOrderEdges({ dependsOn: ['a'], softDependsOn: ['a'] }, 'x'),
      /"a" is in both dependsOn and leaseWait/,
    )
    assert.throws(() => parseOrderEdges({ softDependsOn: 'a' }, 'x'), /softDependsOn must be/)
    assert.throws(() => parseOrderEdges({ softDependsOn: [''] }, 'x'), /softDependsOn must be/)
  })

  it('nodeReadiness: a failed soft upstream releases the node, a failed strict upstream skips it', () => {
    const results = new Map([['up', { status: 'failed' }]])
    assert.deepEqual(nodeReadiness({ dependsOn: [], leaseWait: ['up'] }, results), {
      kind: 'ready',
    })
    assert.deepEqual(nodeReadiness({ dependsOn: ['up'] }, results), {
      kind: 'skip',
      upstream: 'up',
    })
    assert.deepEqual(nodeReadiness({ dependsOn: [], leaseWait: ['pending'] }, results), {
      kind: 'waiting',
    })
    const skipped = new Map([['up', { status: dag.DAG_SKIPPED }]])
    assert.equal(nodeReadiness({ dependsOn: [], leaseWait: ['up'] }, skipped).kind, 'ready')
  })

  it('parseDagManifest + runDag: the softDependsOn node runs after a failed upstream', async t => {
    const dir = tempDir(t, 'parse')
    const prompt = join(dir, 'p.md')
    writeFileSync(prompt, 'Add a unit test for the parser seam and keep it deterministic.\n')
    const job = (stream: string, lease: string) => ({ stream, promptFile: prompt, lease: [lease] })
    const nodes = dag.parseDagManifest(
      [
        job('a', 'src/shared.ts'),
        { ...job('w', 'src/shared.ts'), softDependsOn: ['a'] },
        { ...job('s', 'src/other.ts'), dependsOn: ['a'] },
      ],
      { baseDir: dir, normalizeJob },
    )
    assert.deepEqual(nodes[1].leaseWait, ['a'], 'softDependsOn orders the overlapping leases')
    const results = await dag.runDag(nodes, {
      runNode: async (n: { id: string }) => ({ exit: n.id === 'a' ? 1 : 0 }),
    })
    assert.equal(results.get('w').status, 'ok')
    assert.equal(results.get('s').status, dag.DAG_SKIPPED)
  })

  it('real process: the CLI runs the softDependsOn cmd job after `exit 1`; dependsOn is skipped', t => {
    const root = tempDir(t, 'cli')
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const dagFile = join(root, 'dag.json')
    writeFileSync(
      dagFile,
      JSON.stringify([
        { id: 'A', cmd: 'exit 1' },
        { id: 'B', cmd: 'touch b-ran', softDependsOn: ['A'] },
        { id: 'C', cmd: 'touch c-ran', dependsOn: ['A'] },
      ]),
    )
    const state = join(root, 'state')
    const r = spawnSync(process.execPath, [SCRIPT, '--dag', dagFile, '--append-window-sec', '0'], {
      cwd: repo,
      env: {
        ...process.env,
        KOVO_STATE_DIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_WORKTREES_DIR: join(root, 'worktrees'),
        HOME: root,
        KOVO_POOL_OFF: '1',
        CI: '',
      },
      encoding: 'utf8',
      timeout: 20_000,
    })
    const out = `${r.stdout}\n${r.stderr}`
    assert.notEqual(r.status, 0, out)
    assert.ok(existsSync(join(repo, 'b-ran')), out)
    assert.ok(!existsSync(join(repo, 'c-ran')), out)
    assert.match(out, /DAG_START id=B lease_wait=A:failed/)
    assert.match(out, /^B \| cmd \| ok \| 0 /m)
    assert.match(out, /^C \| cmd \| skipped-upstream-failed \| - /m)
  })
})

/** The untyped dispatcher auto-repair loop. */
type RunAutoRepair = (row: object, deps: Record<string, unknown>) => Promise<Record<string, any>>
const runAutoRepair = dag.runAutoRepair as RunAutoRepair

describe('unclassified bounce -> classifyGateFailure in the auto-repair loop', () => {
  const LEASE = ['scripts/lib/widget.mts', 'tests/widget.test.ts']
  /** A merge-failed row whose bounce text names nothing mechanical (`unknown`); its full gate log at `logPath`. */
  function bounced(dir: string, log: string | null) {
    const logPath = join(dir, 'gate.log')
    if (log !== null) writeFileSync(logPath, log)
    return {
      stream: 's',
      mode: 'implement',
      model: 'sonnet',
      branch: 'agents/s',
      exit: 1,
      detail: 'merge-failed',
      merge: { exit: 1, status: 'GATE_FAILED', line: 'merge-train: GATE_FAILED agents/s', logPath },
    }
  }
  function loop(row: Record<string, any>, over: Record<string, unknown> = {}) {
    const log: string[] = []
    const dispatched: { prompt: string; opts: Record<string, unknown> }[] = []
    const run = runAutoRepair(row, {
      attempts: 3,
      rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main', head: null }),
      remerge: async () => assert.fail('a bounded repair never re-merges without a worker'),
      redispatch: async (
        _r: unknown,
        prompt: string,
        _k: number,
        opts: Record<string, unknown>,
      ) => {
        dispatched.push({ prompt, opts })
        return { exit: 1, detail: 'merge-failed', merge: row.merge } // the same bounce again
      },
      reformat: async () => null,
      kernelScope: { touchesKernel: false },
      branchFiles: () => ({ kind: 'known', files: LEASE }),
      mainRedLocked: () => false,
      lease: LEASE,
      say: (l: string) => log.push(l),
      ...over,
    })
    return run.then(result => ({ result, log, dispatched }))
  }

  it('1..2 failing tests: exactly one bounded Opus round, then round_budget_exhausted', async t => {
    const dir = tempDir(t, 'repair')
    const row = bounced(
      dir,
      'Fast-test summary: 1 failed\n  FAIL tests/widget.test.ts (1 unlisted / 0 listed)',
    )
    const { result, log, dispatched } = await loop(row)
    assert.equal(dispatched.length, 1, log.join('\n'))
    assert.equal(dispatched[0]!.opts.model, 'opus')
    assert.notEqual(dispatched[0]!.opts.opus, true, 'not the opus-review merge-batch lane')
    assert.match(dispatched[0]!.prompt, /Bounded merge-gate repair: s \(round 1 of 1\)/)
    assert.match(dispatched[0]!.prompt, /^- `tests\/widget\.test\.ts`$/m)
    assert.match(dispatched[0]!.prompt, /^- `scripts\/lib\/widget\.mts`$/m)
    assert.ok(
      log.includes(
        '[kovo-dispatch] AUTO_REPAIR job=s attempt=1/3 reason=bounded_unit_test_failure',
      ),
    )
    assert.ok(
      log.some(l =>
        l.startsWith('[kovo-dispatch] AUTO_REPAIR_STOP job=s reason=round_budget_exhausted'),
      ),
      log.join('\n'),
    )
    assert.equal(result.repaired, 1)
    assert.equal(result.detail, 'merge-failed')
  })

  it('a typecheck failure in 1..2 files gets the same single bounded round', async t => {
    const dir = tempDir(t, 'tsc')
    const log = [
      "tests/widget.test.ts(12,3): error TS2339: Property 'x' does not exist on type 'W'.",
      '  FAIL        20.0s  typecheck',
      'worker-gate: FAILED_PHASES=typecheck',
    ].join('\n')
    const { log: said, dispatched } = await loop(bounced(dir, log))
    assert.equal(dispatched.length, 1, said.join('\n'))
    assert.equal(dispatched[0]!.opts.model, 'opus')
    assert.match(dispatched[0]!.prompt, /^- `tests\/widget\.test\.ts\(12,3\) TS2339`$/m)
    assert.ok(
      said.includes(
        '[kovo-dispatch] AUTO_REPAIR job=s attempt=1/3 reason=bounded_typecheck_failure',
      ),
      said.join('\n'),
    )
  })

  it('escalations stop with the classifier reason and zero retries', async t => {
    const cases: Array<[string | null, Record<string, unknown>, RegExp]> = [
      [
        ['a', 'b', 'c'].map(x => `FAIL tests/${x}.test.ts`).join('\n'),
        {},
        /reason=too_many_failing_tests/,
      ],
      ['gate crashed before any test ran', {}, /reason=unknown_gate_failure/],
      [null, {}, /reason=unknown_gate_failure \(gate log .* unreadable: ENOENT\)/],
      ['FAIL tests/widget.test.ts', { lease: null }, /reason=unleased_branch/],
      [
        [
          '  FAIL         0.0s  static: Neon-only agent docs',
          'worker-gate: FAILED_PHASES=static: Neon-only agent docs',
          '-- FAIL static: Neon-only agent docs (last 12 log lines)',
          '   |   73030512a: "AGENTS.md"',
        ].join('\n'),
        {},
        /reason=static_check_failed \(static check "Neon-only agent docs" failed \(files: AGENTS\.md\)\)/,
      ],
    ]
    for (const [text, over, stop] of cases) {
      const dir = tempDir(t, 'stop')
      const { log, dispatched } = await loop(bounced(dir, text), over)
      assert.equal(dispatched.length, 0, log.join('\n'))
      const line = log.find(l => l.startsWith('[kovo-dispatch] AUTO_REPAIR_STOP job=s '))
      assert.match(line ?? '', stop, log.join('\n'))
    }
  })

  it('an R3-05 review block stays a hard stop and never reaches the bounded path', async t => {
    const dir = tempDir(t, 'r305')
    const row = bounced(dir, 'FAIL tests/widget.test.ts')
    row.merge.line = 'merge-stream: BLOCKED_KERNEL_REVIEW agents/s'
    const { log, dispatched } = await loop(row, { kernelScope: { touchesKernel: true } })
    assert.equal(dispatched.length, 0)
    assert.ok(
      log.some(l => l.includes('AUTO_REPAIR_STOP job=s reason=kernel-review')),
      log.join('\n'),
    )
  })
})

describe('DAG_LEASE_VIOLATION -> lease-rebase backlog row', () => {
  const subject = (over: Partial<LeaseRebaseSubject['violation']> = {}): LeaseRebaseSubject => ({
    stream: 'fx',
    branch: 'agents/fx',
    sha: '0123456789abcdef0123',
    lease: ['scripts/lib/a.mts', 'src/mine/**'],
    violation: {
      outOfLease: ['scripts/lib/b.mts', TIMINGS],
      touched: ['scripts/lib/a.mts', 'src/mine/x.ts', 'scripts/lib/b.mts', TIMINGS],
      reasons: [],
      ...over,
    },
  })

  it('files = concrete lease + glob-covered touched files + out-of-lease files, never the timings seed', () => {
    const plan = planLeaseRebase(subject())
    assert.equal(plan.kind, 'file')
    if (plan.kind !== 'file') return
    const { input } = plan
    assert.equal(input.id, 'lease-rebase-fx-0123456789ab')
    assert.deepEqual([input.track, input.priority, input.urgency], ['infra', 'p1', 'pull'])
    assert.deepEqual(input.files, ['scripts/lib/a.mts', 'scripts/lib/b.mts', 'src/mine/x.ts'])
    assert.ok(!input.summary.includes(TIMINGS))
    assert.match(input.summary, /agents\/fx \(head 0123456789ab\)/)
  })

  it('landing-fence refusals and a timings-only overrun are never filed', () => {
    for (const reason of ['kernel_boundary', 'kernel_manifest_unreadable', 'train_owned_generated'])
      assert.deepEqual(planLeaseRebase(subject({ reasons: [reason] })), {
        kind: 'refused',
        reason: 'fenced_overrun',
        detail: `refusal ${reason}`,
      })
    assert.equal(planLeaseRebase(subject({ reasons: ['admission_bound_lease'] })).kind, 'file')
    const timingsOnly = planLeaseRebase(subject({ outOfLease: [TIMINGS] }))
    assert.equal(timingsOnly.kind === 'refused' && timingsOnly.reason, 'no_out_of_lease_files')
  })

  it('ids follow the backlog grammar deterministically', () => {
    assert.equal(leaseRebaseId('c60.w2-a', null), 'lease-rebase-c60-w2-a')
    assert.equal(
      leaseRebaseId('c60.w2-a', 'abcdef0123456789'),
      'lease-rebase-c60-w2-a-abcdef012345',
    )
    const long = leaseRebaseId(`s${'x'.repeat(63)}`, null)
    assert.equal(long.length, 64)
    assert.match(long, /^lease-rebase-sx+-[0-9a-f]{10}$/)
    assert.equal(long, leaseRebaseId(`s${'x'.repeat(63)}`, null))
    assert.notEqual(long, leaseRebaseId(`s${'x'.repeat(63)}`, 'abcdef0123456789'))
  })

  it('the filed row is idempotent and lint-clean for the drainer (claude and non-claude jobs)', t => {
    const env = { KOVO_STATE_DIR: tempDir(t, 'backlog') }
    const first = fileLeaseRebase(subject(), { env, now: () => '2026-12-15T00:00:00.000Z' })
    assert.equal('action' in first && first.action, 'added')
    const again = fileLeaseRebase(subject({ outOfLease: ['scripts/lib/c.mts'] }), { env })
    assert.equal('action' in again && again.action, 'exists')
    const items = readBacklog(join(env.KOVO_STATE_DIR, 'coord-backlog.jsonl'))
    assert.equal(items.length, 1)
    const [item] = items
    assert.equal(item!.status, 'open')
    assert.equal(item!.source, 'kovo-dispatch')
    assert.equal(briefLintSkip(item!, true), null)
    assert.equal(briefLintSkip(item!, false), null)
  })

  it('real lease gate evidence -> fileLeaseRebaseRows writes the row and logs it', async t => {
    const env = { ...process.env, KOVO_STATE_DIR: tempDir(t, 'gate') }
    const said: string[] = []
    const head = execFileSync('git', ['-C', REPO_ROOT, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
    }).trim()
    // Optimistic leases: only a lease-bound admission (a docs-only Gemini implement) or a fence still refuses.
    const planJob = {
      ...{ stream: 'fx', mode: 'implement', model: 'neon', allowGeminiImplement: true },
      lease: ['AGENTS.md', '.agents/rules/a.md'],
    }
    const row = { stream: 'fx', branch: 'agents/fx', sha: head, exit: 0, detail: null }
    const touched = ['AGENTS.md', 'scripts/lib/b.mts']
    const gate = {
      say: (l: string) => said.push(l),
      env,
      touchedFiles: () => touched,
      overrun: null,
    }
    const refused = await landWithLeaseGate(
      row,
      planJob,
      { repoRoot: REPO_ROOT, baseSha: head },
      gate,
      () => assert.fail('an out-of-lease branch never lands'),
    )
    assert.equal(refused.exit, 1)
    assert.ok(
      said.some(l =>
        l.includes('DAG_LEASE_VIOLATION job=fx branch=agents/fx (preserved; not landed)'),
      ),
    )
    assert.deepEqual(refused.leaseViolation.outOfLease, ['scripts/lib/b.mts'])
    assert.deepEqual(refused.leaseViolation.reasons, ['admission_bound_lease'])
    const plain = { stream: 'other', branch: 'agents/other', exit: 1, detail: 'merge-failed' }
    fileLeaseRebaseRows([refused, plain], [planJob], { env, say: l => said.push(l) })
    fileLeaseRebaseRows([refused], [planJob], { env, say: l => said.push(l) })
    const filed = said.filter(l => l.startsWith('[kovo-dispatch] LEASE_REBASE_BACKLOG'))
    assert.deepEqual(filed, [
      `[kovo-dispatch] LEASE_REBASE_BACKLOG job=fx action=added id=lease-rebase-fx-${head.slice(0, 12)} status=open files=3`,
      `[kovo-dispatch] LEASE_REBASE_BACKLOG job=fx action=exists id=lease-rebase-fx-${head.slice(0, 12)} status=open files=3`,
    ])
    const text = readFileSync(join(env.KOVO_STATE_DIR, 'coord-backlog.jsonl'), 'utf8')
    const [item] = text
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    assert.deepEqual(item.files, ['.agents/rules/a.md', 'AGENTS.md', 'scripts/lib/b.mts'])
  })
})
