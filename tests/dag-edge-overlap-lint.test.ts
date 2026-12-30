/**
 * Advisory `--dag` edge hints: ZERO_OVERLAP_EDGE / LEASE_OVERLAP_UNKNOWN over the real symbol-map import graph, and the
 * fold extension of UNCOALESCED_CUTOVER_CHAIN. The last case spawns the real dispatcher (`--dry-run --json`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type DagImportGraph,
  type DagLintNode,
  type DagParallelismHint,
  lintDagParallelism,
} from '../scripts/lib/dag-parallelism-lint.mts'
import { resolveHeadSha } from '../scripts/lib/symbol-map.mts'
import { buildRepoSymbolMap } from '../scripts/lib/symbol-map-op.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const dir = mkdtempSync(join(tmpdir(), 'dag-edge-overlap-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const fixture = join(dir, 'repo')
const write = (rel: string, text: string): void => {
  mkdirSync(dirname(join(fixture, rel)), { recursive: true })
  writeFileSync(join(fixture, rel), text)
}
write('src/a/types.ts', 'export type T = string\n')
write('src/b/user.ts', "import type { T } from '../a/types.ts'\nexport const u: T = 'u'\n")
write('src/c/alone.ts', 'export const alone = 1\n')
for (const args of [
  ['init', '-q'],
  ['add', '.'],
  ['-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'init'],
]) {
  const r = spawnSync('git', args, { cwd: fixture, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
}
const map = buildRepoSymbolMap(fixture, resolveHeadSha(fixture))
const loadImportGraph = (): DagImportGraph => ({ kind: 'loaded', map })

const job = (id: string, lease: string[] | null, more: Partial<DagLintNode> = {}): DagLintNode => ({
  id,
  kind: 'job',
  dependsOn: [],
  job: { stream: `s-${id}`, mode: 'implement' },
  ...(lease ? { lease } : {}),
  ...more,
})
const lint = (dag: DagLintNode[], load = loadImportGraph): DagParallelismHint[] =>
  lintDagParallelism(dag, { targetBranch: null, loadImportGraph: load })
const of = (hints: DagParallelismHint[], code: DagParallelismHint['code']) =>
  hints.filter(h => h.code === code)
const TYPES = 'src/a/types.ts'
const USER = 'src/b/user.ts'
const ALONE = 'src/c/alone.ts'

describe('zero-overlap DAG edges', () => {
  it('flags a dependsOn and an afterBranches edge, naming the edge and the field to edit', () => {
    const dep = of(
      lint([job('up', [TYPES]), job('down', [ALONE], { dependsOn: ['up'] })]),
      'ZERO_OVERLAP_EDGE',
    )
    assert.deepEqual(
      dep.map(h => h.jobs),
      [['up', 'down']],
    )
    assert.match(dep[0]!.hint, /drop up from down's dependsOn, or state in down's brief/)
    const branch = lint([
      job('up', [TYPES]),
      job('down', [ALONE], { afterBranches: ['agents/s-up'] }),
    ])
    assert.match(of(branch, 'ZERO_OVERLAP_EDGE')[0]!.hint, /drop up from down's afterBranches/)
  })

  it('does not flag a type-only import (either direction) or a shared file', () => {
    for (const [a, b] of [
      [[TYPES], [USER]],
      [[USER], [TYPES]],
      [[ALONE, TYPES], [`./${ALONE}`]],
    ] as const) {
      const hints = lint([job('up', [...a]), job('down', [...b], { dependsOn: ['up'] })])
      assert.deepEqual(of(hints, 'ZERO_OVERLAP_EDGE'), [])
      assert.deepEqual(of(hints, 'LEASE_OVERLAP_UNKNOWN'), [])
    }
  })

  it('names leased source files the graph does not know yet', () => {
    const [h] = of(
      lint([job('up', ['src/a/new.ts']), job('down', [ALONE], { dependsOn: ['up'] })]),
      'ZERO_OVERLAP_EDGE',
    )
    assert.match(h!.hint, /not in the import graph yet: src\/a\/new\.ts/)
  })

  it('reports a missing lease, a glob lease, an external branch and an unreadable graph as unknown', () => {
    const cases: [DagLintNode[], RegExp, (() => DagImportGraph)?][] = [
      [[job('up', null), job('down', [ALONE], { dependsOn: ['up'] })], /up has no lease/],
      [[job('up', [TYPES]), job('down', ['src/c/**'], { dependsOn: ['up'] })], /glob src\/c\/\*\*/],
      [[job('down', [ALONE], { afterBranches: ['agents/other'] })], /outside this DAG/],
      [
        [job('up', [TYPES]), job('down', [ALONE], { dependsOn: ['up'] })],
        /import graph unavailable: boom/,
        () => ({ kind: 'unavailable', message: 'boom' }),
      ],
    ]
    for (const [dag, want, load] of cases) {
      const hints = lint(dag, load)
      assert.deepEqual(of(hints, 'ZERO_OVERLAP_EDGE'), [])
      assert.match(of(hints, 'LEASE_OVERLAP_UNKNOWN')[0]!.hint, want)
    }
  })
})

describe('folding a small step into its upstream', () => {
  const up = job('up', [TYPES])
  const folds = (dag: DagLintNode[]) => of(lint(dag), 'UNCOALESCED_CUTOVER_CHAIN').map(h => h.jobs)
  const step = job('step', [TYPES, 'src/a/next.ts'], { dependsOn: ['up'] })

  it('suggests the fold for one upstream, one purpose and an adjacent lease', () => {
    assert.deepEqual(folds([up, step]), [['up', 'step']])
    assert.match(
      of(lint([up, step]), 'UNCOALESCED_CUTOVER_CHAIN')[0]!.hint,
      /fold step into up's branch agents\/s-up as one PR/,
    )
  })

  it('stays quiet for a second upstream, a second waiter, a far lease or an oversized result', () => {
    const other = job('other', [ALONE])
    assert.deepEqual(folds([up, other, { ...step, dependsOn: ['up', 'other'] }]), [])
    assert.deepEqual(folds([up, { ...step, afterBranches: ['agents/elsewhere'] }]), [])
    const waits = (id: string) => job(id, [ALONE], { dependsOn: ['step'] })
    assert.deepEqual(folds([up, step, waits('w1'), waits('w2')]), [])
    assert.deepEqual(folds([up, job('far', [TYPES, USER], { dependsOn: ['up'] })]), [])
    const many = [1, 2, 3, 4, 5].map(i => `src/a/n${i}.ts`)
    assert.deepEqual(folds([up, job('big', [TYPES, ...many], { dependsOn: ['up'] })]), [])
  })

  it('reports a cutover pair once', () => {
    const cut = (n: DagLintNode, stream: string) => ({ ...n, job: { stream, mode: 'implement' } })
    assert.deepEqual(folds([cut(up, 'c1-cutover'), cut(step, 'c2-cutover')]), [['up', 'step']])
  })
})

it('real process: --dry-run --json carries the hint and still exits 0', () => {
  for (const id of ['up', 'down'])
    writeFileSync(
      join(dir, `${id}.md`),
      `# Task ${id}\n\nAdd a small helper and one focused test.\n`,
    )
  const jobs = [
    { id: 'up', stream: 'edge-up', promptFile: 'up.md', lease: [TYPES] },
    { id: 'down', stream: 'edge-down', promptFile: 'down.md', lease: [ALONE], dependsOn: ['up'] },
  ]
  writeFileSync(join(dir, 'dag.json'), JSON.stringify(jobs))
  const r = spawnSync(
    process.execPath,
    [
      join(REPO, 'scripts/kovo-dispatch.mjs'),
      ...['--dag', join(dir, 'dag.json'), '--repo', fixture, '--dry-run', '--json'],
    ],
    {
      cwd: REPO,
      env: { PATH: process.env.PATH ?? '', HOME: dir, KOVO_POOL_OFF: '1' },
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const plan = JSON.parse(r.stdout) as { dagParallelismHints: DagParallelismHint[] }
  assert.deepEqual(
    plan.dagParallelismHints.map(h => [h.code, h.jobs]),
    [['ZERO_OVERLAP_EDGE', ['up', 'down']]],
  )
  assert.match(r.stderr, /DAG_PARALLELISM_HINT code=ZERO_OVERLAP_EDGE jobs=up,down/)
})
