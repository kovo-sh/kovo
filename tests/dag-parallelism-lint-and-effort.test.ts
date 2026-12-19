// ENCODE-DAG-SPEED-POLICY: advisory --dag parallelism lint + the medium effort default for non-kernel Claude implement jobs.

import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { lintDagParallelism, type DagLintNode } from '../scripts/lib/dag-parallelism-lint.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

const job = (
  id: string,
  dependsOn: string[] = [],
  lease?: string[],
  mode = 'implement',
): DagLintNode => ({
  id,
  kind: 'job',
  dependsOn,
  ...(lease ? { lease } : {}),
  job: { stream: id, mode },
})
const lint = (dag: DagLintNode[], targetBranch: string | null = null) =>
  lintDagParallelism(dag, { targetBranch })
const codes = (dag: DagLintNode[], targetBranch: string | null = null) =>
  lint(dag, targetBranch).map(h => h.code)

describe('lintDagParallelism', () => {
  it('stays silent on a clean parallel DAG with disjoint leases', () => {
    const dag = [
      job('a', [], ['src/a/**']),
      job('b', [], ['src/b/**']),
      job('c', ['a', 'b'], ['tests/c.test.ts']),
    ]
    assert.deepEqual(lint(dag), [])
  })

  it('SHARED_BROAD_GLOB_SERIALIZATION fires on a dependsOn edge sharing (or nesting) a broad glob', () => {
    const [h] = lint([job('a', [], ['src/x/**']), job('b', ['a'], ['src/x/**'])])
    assert.equal(h?.code, 'SHARED_BROAD_GLOB_SERIALIZATION')
    assert.deepEqual(h?.jobs, ['a', 'b'])
    assert.deepEqual(codes([job('a', [], ['src/x/**']), job('b', ['a'], ['src/x/y/*'])]), [
      'SHARED_BROAD_GLOB_SERIALIZATION',
    ])
    // Exact files, siblings sharing only a prefix string, and unchained jobs stay silent.
    assert.deepEqual(codes([job('a', [], ['src/x.ts']), job('b', ['a'], ['src/x.ts'])]), [])
    assert.deepEqual(codes([job('a', [], ['src/x/**']), job('b', ['a'], ['src/xy/**'])]), [])
    assert.deepEqual(codes([job('a', [], ['src/x/**']), job('b', [], ['src/z/**'])]), [])
  })

  it('REDUNDANT_TRANSITIVE_DEP fires when a direct edge is implied by another', () => {
    const [h] = lint([job('a'), job('b', ['a']), job('c', ['b']), job('d', ['a', 'c'])])
    assert.equal(h?.code, 'REDUNDANT_TRANSITIVE_DEP')
    assert.deepEqual(h?.jobs, ['d', 'a', 'c'])
    assert.deepEqual(codes([job('a'), job('b', ['a']), job('c', ['b'])]), [])
  })

  it('UNCOALESCED_CUTOVER_CHAIN fires on a 2..4 cutover/deletion chain without --target-branch', () => {
    const chain = [
      job('c9-cutover-a'),
      job('c9-delete-b', ['c9-cutover-a']),
      job('c9-retire-c', ['c9-delete-b']),
    ]
    const [h] = lint(chain)
    assert.equal(h?.code, 'UNCOALESCED_CUTOVER_CHAIN')
    assert.deepEqual(h?.jobs, ['c9-cutover-a', 'c9-delete-b', 'c9-retire-c'])
    assert.deepEqual(codes(chain, 'agents/c9-int'), [], 'already coalesced onto a target branch')
    assert.deepEqual(codes([job('c9-cutover-a')]), [], 'a lone cutover is not a chain')
    const five = ['c1', 'c2', 'c3', 'c4', 'c5'].map((s, i, a) =>
      job(`${s}-cutover`, i ? [`${a[i - 1]}-cutover`] : []),
    )
    assert.deepEqual(codes(five), [], 'chains longer than 4 are out of scope')
    assert.deepEqual(
      codes([job('feat-a'), job('feat-b', ['feat-a'])]),
      [],
      'non-cutover chains stay silent',
    )
    assert.deepEqual(
      codes([job('x-cutover', [], undefined, 'research'), job('y-cutover', ['x-cutover'])]),
      [],
    )
  })
})

/** Temp repo (real scripts/ symlinked) + a DAG manifest; runs the real CLI with --dag --dry-run --json. */
function dryRunDag(nodes: Record<string, unknown>[], extraArgs: string[] = []) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dag-speed-'))
  dirs.push(root)
  const repo = join(root, 'repo')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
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
  const plan = JSON.parse(r.stdout)
  const byStream = new Map<string, Record<string, unknown>>(
    plan.jobs.map((j: Record<string, unknown>) => [j.stream, j]),
  )
  return { plan, byStream, stderr: r.stderr }
}

const workerEffort = (j: Record<string, unknown> | undefined) => {
  const argv = (j?.worker as { argv: string[] }).argv
  const i = argv.indexOf('--effort')
  return i < 0 ? null : argv[i + 1]
}

describe('real process: kovo-dispatch --dag --dry-run --json', () => {
  it('defaults non-kernel Claude implement jobs to medium; explicit, kernel and codex/agy jobs are unchanged', () => {
    const { byStream } = dryRunDag([
      { stream: 'plain' },
      { stream: 'explicit', effort: 'high' },
      { stream: 'kern', allowKernel: true },
      { stream: 'kreview', kernelReview: true },
      { stream: 'research-q', mode: 'research', out: 'o.md' },
      { stream: 'codex-q', mode: 'research', model: 'sol', out: 'c.md' },
      { stream: 'agy-q', mode: 'research', model: 'neon', out: 'g.md', allowGeminiResearch: true },
    ])
    assert.equal(byStream.get('plain')?.effort, 'medium')
    assert.equal(workerEffort(byStream.get('plain')), 'medium')
    assert.equal(byStream.get('explicit')?.effort, 'high')
    assert.equal(workerEffort(byStream.get('explicit')), 'high')
    for (const s of ['kern', 'kreview', 'research-q', 'codex-q', 'agy-q']) {
      assert.equal(byStream.get(s)?.effort, undefined, s)
      // AgY pins its own `--effort high` CLI argv (dispatch-agy.mts); the DAG default must never reach it.
      assert.notEqual(workerEffort(byStream.get(s)), 'medium', s)
    }
    for (const s of ['kern', 'kreview', 'research-q'])
      assert.equal(workerEffort(byStream.get(s)), null, s)
  })

  it('a CLI --effort wins over the DAG default', () => {
    const { byStream } = dryRunDag(
      [{ stream: 'plain' }, { stream: 'explicit', effort: 'high' }],
      ['--effort', 'low'],
    )
    assert.equal(workerEffort(byStream.get('plain')), 'low')
    assert.equal(workerEffort(byStream.get('explicit')), 'high')
  })

  it('emits DAG_PARALLELISM_HINT lines on stderr and carries them in the JSON plan', () => {
    const { plan, stderr } = dryRunDag([
      { stream: 'a', lease: ['src/x/**'] },
      { stream: 'b', dependsOn: ['a'], lease: ['src/x/**'] },
    ])
    assert.match(
      stderr,
      /\[kovo-dispatch\] DAG_PARALLELISM_HINT code=SHARED_BROAD_GLOB_SERIALIZATION jobs=a,b /,
    )
    assert.deepEqual(
      plan.dagParallelismHints.map((h: { code: string }) => h.code),
      ['SHARED_BROAD_GLOB_SERIALIZATION'],
    )
    const clean = dryRunDag([{ stream: 'a' }, { stream: 'b' }])
    assert.deepEqual(clean.plan.dagParallelismHints, [])
    assert.doesNotMatch(clean.stderr, /DAG_PARALLELISM_HINT/)
  })
})
