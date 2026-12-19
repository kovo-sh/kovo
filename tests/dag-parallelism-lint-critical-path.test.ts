// COUNCIL-WAVE-SPEED (a + b): critical-path analyzer + coarse-barrier lint over a parsed --dag.

import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  analyzeDagCriticalPath,
  formatCriticalPathSummary,
  lintDagParallelism,
  type DagLintNode,
} from '../scripts/lib/dag-parallelism-lint.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

const job = (
  id: string,
  dependsOn: string[] = [],
  extra: Partial<DagLintNode> = {},
): DagLintNode => ({
  id,
  kind: 'job',
  dependsOn,
  job: { stream: id, mode: 'implement' },
  ...extra,
})
const codes = (dag: DagLintNode[], cli: string[] = []) =>
  analyzeDagCriticalPath(dag, cli).warnings.map(h => h.code)
const waiters = (dag: DagLintNode[]) =>
  Object.fromEntries(analyzeDagCriticalPath(dag).jobs.map(j => [j.id, j.downstreamWaiterCount]))

describe('analyzeDagCriticalPath', () => {
  it('a clean <=3-hop parallel DAG has exact metrics and no warnings', () => {
    const dag = [
      job('contract'),
      job('ui', ['contract']),
      job('api', ['contract']),
      job('docs'),
      job('e2e', ['ui', 'api']),
    ]
    const a = analyzeDagCriticalPath(dag)
    assert.equal(a.criticalPathDepth, 3)
    assert.deepEqual(a.criticalPathIds, ['contract', 'ui', 'e2e'])
    assert.equal(a.maxFanOut, 2)
    assert.deepEqual(waiters(dag), { contract: 3, ui: 1, api: 1, docs: 0, e2e: 0 })
    assert.deepEqual(a.warnings, [])
    assert.deepEqual(lintDagParallelism(dag, { targetBranch: null }), [], 'legacy lint unchanged')
  })

  it('handles an empty and a single-node DAG', () => {
    const empty = analyzeDagCriticalPath([])
    assert.equal(empty.criticalPathDepth, 0)
    assert.deepEqual(empty.criticalPathIds, [])
    assert.equal(empty.maxFanOut, 0)
    const one = analyzeDagCriticalPath([job('a')])
    assert.equal(one.criticalPathDepth, 1)
    assert.deepEqual(one.criticalPathIds, ['a'])
  })

  it('leaseWait and in-DAG afterBranches (agents/<stream> or bare) are wait edges; external branches are not', () => {
    const dag = [
      job('a'),
      job('b', [], { leaseWait: ['a'] }),
      job('c', [], { afterBranches: ['agents/b', 'agents/elsewhere'] }),
      job('d', [], { afterBranches: ['c'] }),
    ]
    const a = analyzeDagCriticalPath(dag)
    assert.deepEqual(a.criticalPathIds, ['a', 'b', 'c', 'd'])
    assert.deepEqual(waiters(dag), { a: 3, b: 2, c: 1, d: 0 })
    assert.deepEqual(
      a.warnings.map(w => w.code),
      ['CRITICAL_PATH_TOO_DEEP'],
    )
  })

  it('is deterministic: input order breaks depth ties, and duplicate edges count once', () => {
    const dag = [job('x'), job('y'), job('z', ['y', 'x'], { leaseWait: ['x'] })]
    const a = analyzeDagCriticalPath(dag)
    assert.deepEqual(a.criticalPathIds, ['y', 'z'])
    assert.deepEqual(analyzeDagCriticalPath(dag), a)
    assert.equal(a.maxFanOut, 1)
  })

  it('fails fast on a wait-edge cycle formed through afterBranches', () => {
    assert.throws(
      () => analyzeDagCriticalPath([job('a', [], { afterBranches: ['b'] }), job('b', ['a'])]),
      /wait-edge cycle.*a, b/,
    )
  })

  it('CRITICAL_PATH_TOO_DEEP fires above 3 serial hops and advises a Wave 0 contract split', () => {
    const chain = [job('a'), job('b', ['a']), job('c', ['b']), job('d', ['c'])]
    const [h] = analyzeDagCriticalPath(chain).warnings
    assert.equal(h?.code, 'CRITICAL_PATH_TOO_DEEP')
    assert.deepEqual(h?.jobs, ['a', 'b', 'c', 'd'])
    assert.match(h?.hint ?? '', /4 serial hops.*Wave 0 contract.*Wave 1 consumers code in parallel/)
    assert.deepEqual(codes(chain.slice(0, 3)), [])
  })

  it('OVERSIZED_CRITICAL_BLOCKER fires on a >=2-waiter job leasing >5 production files', () => {
    const prod = [
      'src/a.ts',
      'src/b.ts',
      'src/c.ts',
      'scripts/d.mts',
      'scripts/lib/e.mts',
      'src/f/**',
    ]
    const dag = [job('big', [], { lease: prod }), job('u1', ['big']), job('u2', ['u1'])]
    const [h] = analyzeDagCriticalPath(dag).warnings
    assert.equal(h?.code, 'OVERSIZED_CRITICAL_BLOCKER')
    assert.deepEqual(h?.jobs, ['big'])
    assert.match(h?.hint ?? '', /blocks 2 downstream jobs while leasing 6 production files/)
    // Exactly 5 production files (tests/docs never count), or a single waiter, stays silent.
    const five = [...prod.slice(0, 5), 'tests/x.test.ts', 'plans/p.md', 'src/a.ts']
    assert.deepEqual(
      codes([job('big', [], { lease: five }), job('u1', ['big']), job('u2', ['u1'])]),
      [],
    )
    assert.deepEqual(codes([job('big', [], { lease: prod }), job('u1', ['big'])]), [])
  })

  it('COARSE_AFTER_BRANCH_BARRIER fires on >=2 CLI after-branches over a multi-job DAG', () => {
    const dag = [job('a'), job('b')]
    const [h] = analyzeDagCriticalPath(dag, ['agents/x', 'agents/y']).warnings
    assert.equal(h?.code, 'COARSE_AFTER_BRANCH_BARRIER')
    assert.deepEqual(h?.jobs, ['a', 'b'])
    assert.match(h?.hint ?? '', /per-node "afterBranches"/)
    assert.deepEqual(codes(dag, ['agents/x']), [], 'one CLI barrier is fine')
    assert.deepEqual(
      codes([job('a')], ['agents/x', 'agents/y']),
      [],
      'a one-job DAG has nothing to free',
    )
    assert.deepEqual(codes(dag, []), [])
  })

  it('formatCriticalPathSummary renders a compact table marking the critical path', () => {
    const dag = [job('contract'), job('ui', ['contract']), job('api', ['contract'])]
    const lines = formatCriticalPathSummary(analyzeDagCriticalPath(dag)).split('\n')
    assert.equal(
      lines[0],
      '[kovo-dispatch] DAG_CRITICAL_PATH depth=2 max_fan_out=2 path=contract -> ui',
    )
    assert.match(lines[1]!, /id\s+depth\s+waiters\s+prod_files$/)
    assert.match(lines[2]!, /\* contract\s+1\s+2\s+0$/)
    assert.match(lines[3]!, /\* ui\s+2\s+0\s+0$/)
    assert.match(lines[4]!, /^\[kovo-dispatch\] {5}api\s+2\s+0\s+0$/)
    assert.equal(lines.length, 5)
  })
})

/** Temp repo (real scripts/ symlinked) + DAG manifest; runs the real CLI with --dag --dry-run --json. */
function dryRunDag(nodes: Record<string, unknown>[], extraArgs: string[] = []) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dag-crit-'))
  dirs.push(root)
  const repo = join(root, 'repo')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  execFileSync('git', ['init', '-q', '-b', 'main', repo])
  writeFileSync(join(repo, 'README.md'), 'x\n')
  symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const manifest = join(root, 'dag.json')
  writeFileSync(manifest, JSON.stringify(nodes.map(n => ({ promptFile: brief, ...n }))))
  const r = spawnSync(
    process.execPath,
    [SCRIPT, '--dag', manifest, '--dry-run', '--json', ...extraArgs],
    {
      cwd: repo,
      encoding: 'utf8',
      env: {
        ...process.env,
        KOVO_POOL_OFF: '1',
        CI: '',
        KOVO_COMPUTE_POOL: 'local',
        KOVO_STATE_DIR: join(root, 'state'),
      },
    },
  )
  assert.equal(r.status, 0, r.stderr)
  return { plan: JSON.parse(r.stdout), stderr: r.stderr }
}

describe('real process: kovo-dispatch --dag --dry-run critical path', () => {
  it('prints the summary table and carries the new hints in the JSON plan', () => {
    const { plan, stderr } = dryRunDag(
      [
        { stream: 'a' },
        { stream: 'b', dependsOn: ['a'] },
        { stream: 'c', leaseWait: ['b'] },
        { stream: 'd', afterBranches: ['agents/c'] },
      ],
      ['--after-branch', 'agents/x', '--after-branch', 'agents/y'],
    )
    assert.match(
      stderr,
      /\[kovo-dispatch\] DAG_CRITICAL_PATH depth=4 max_fan_out=1 path=a -> b -> c -> d\n/,
    )
    assert.match(stderr, /DAG_PARALLELISM_HINT code=CRITICAL_PATH_TOO_DEEP jobs=a,b,c,d /)
    assert.match(stderr, /DAG_PARALLELISM_HINT code=COARSE_AFTER_BRANCH_BARRIER jobs=a,b,c,d /)
    assert.deepEqual(
      plan.dagParallelismHints.map((h: { code: string }) => h.code),
      ['CRITICAL_PATH_TOO_DEEP', 'COARSE_AFTER_BRANCH_BARRIER'],
    )
  })

  it('a clean parallel DAG prints the table with no hints', () => {
    const { plan, stderr } = dryRunDag([{ stream: 'a' }, { stream: 'b' }])
    assert.match(stderr, /DAG_CRITICAL_PATH depth=1 max_fan_out=0 path=a\n/)
    assert.deepEqual(plan.dagParallelismHints, [])
    assert.doesNotMatch(stderr, /DAG_PARALLELISM_HINT/)
  })
})
